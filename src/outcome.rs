//! Reads avocadoctl's last update outcome and health trial from the JSON of
//! `avocadoctl --output json update status`, and builds the `update_outcome`
//! event Connect receives.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Value, json};

/// Longest `reason` sent. It can hold a tool's whole stderr and goes out on
/// every connection, and an event over the MQTT packet limit ends the
/// connection each time.
const MAX_REASON_CHARS: usize = 1024;

/// The last recorded outcome, limited to what the event carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub update_id: String,
    pub outcome: String,
    pub runtime_id: String,
    pub recorded_at: u64,
    /// The deployment avocadoctl read from the signed update metadata.
    pub deployment_id: Option<String>,
    pub reason: Option<String>,
    pub previous_runtime_id: Option<String>,
    pub kind: Option<String>,
}

/// A runtime in its health trial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trial {
    pub runtime_id: String,
    pub update_id: String,
    /// As in [`Record`].
    pub deployment_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub record: Option<Record>,
    pub trial: Option<Trial>,
}

#[derive(Deserialize)]
struct RawStatus {
    outcome: Option<String>,
    update_id: Option<String>,
    runtime_id: Option<String>,
    recorded_at_unix: Option<u64>,
    deployment_id: Option<String>,
    reason: Option<String>,
    previous_runtime_id: Option<String>,
    kind: Option<String>,
    trial: Option<RawTrial>,
}

#[derive(Deserialize)]
struct RawTrial {
    runtime_id: Option<String>,
    update_id: Option<String>,
    deployment_id: Option<String>,
}

/// Parse the JSON `update status` prints. A missing outcome, or a record
/// without a runtime id (written by an older avocadoctl), gives no record.
pub fn parse_status(json: &str) -> Result<Status> {
    let raw: RawStatus =
        serde_json::from_str(json).context("cannot parse avocadoctl update status output")?;

    let record = match (
        raw.outcome,
        raw.update_id,
        raw.runtime_id,
        raw.recorded_at_unix,
    ) {
        (Some(outcome), Some(update_id), Some(runtime_id), Some(recorded_at)) => Some(Record {
            update_id,
            outcome,
            runtime_id,
            recorded_at,
            deployment_id: raw.deployment_id,
            reason: raw.reason,
            previous_runtime_id: raw.previous_runtime_id,
            kind: raw.kind,
        }),
        _ => None,
    };
    let trial = raw.trial.and_then(|t| match (t.runtime_id, t.update_id) {
        (Some(runtime_id), Some(update_id)) => Some(Trial {
            runtime_id,
            update_id,
            deployment_id: t.deployment_id,
        }),
        _ => None,
    });
    Ok(Status { record, trial })
}

impl Record {
    /// The `update_outcome` event body; optional fields appear only when set.
    pub fn event(&self) -> Value {
        let mut event = json!({
            "type": "update_outcome",
            "update_id": self.update_id,
            "outcome": self.outcome,
            "runtime_id": self.runtime_id,
            "recorded_at": self.recorded_at,
        });
        let obj = event.as_object_mut().expect("event is an object");
        let reason = self
            .reason
            .as_ref()
            .map(|r| r.chars().take(MAX_REASON_CHARS).collect());
        for (key, value) in [
            ("deployment_id", &self.deployment_id),
            ("reason", &reason),
            ("previous_runtime_id", &self.previous_runtime_id),
            ("kind", &self.kind),
        ] {
            if let Some(value) = value {
                obj.insert(key.into(), json!(value));
            }
        }
        event
    }
}

/// Whether a new event is due: the update id or the outcome differs.
pub fn changed(prev: &Option<Record>, next: &Option<Record>) -> bool {
    match (prev, next) {
        (Some(a), Some(b)) => a.update_id != b.update_id || a.outcome != b.outcome,
        (None, None) => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROLLED_BACK: &str = r#"{
        "format_version": 2,
        "outcome": "rolled_back",
        "reason": "app.service not active",
        "update_id": "u-1",
        "runtime_id": "R2",
        "previous_runtime_id": "R1",
        "kind": "runtime",
        "recorded_at_unix": 1700000000,
        "boot_id": "b",
        "future_key": 5
    }"#;

    #[test]
    fn outcome_parse_rolled_back_gives_the_full_event() {
        let status = parse_status(ROLLED_BACK).unwrap();
        let record = status.record.unwrap();
        assert_eq!(
            record.event(),
            json!({
                "type": "update_outcome",
                "update_id": "u-1",
                "outcome": "rolled_back",
                "runtime_id": "R2",
                "recorded_at": 1700000000u64,
                "reason": "app.service not active",
                "previous_runtime_id": "R1",
                "kind": "runtime",
            })
        );
        assert!(status.trial.is_none());
    }

    #[test]
    fn outcome_parse_optional_fields_are_absent_when_not_recorded() {
        let status = parse_status(
            r#"{"outcome":"verified","update_id":"u-2","runtime_id":"R3","recorded_at_unix":5}"#,
        )
        .unwrap();
        let event = status.record.unwrap().event();
        assert_eq!(
            event,
            json!({
                "type": "update_outcome",
                "update_id": "u-2",
                "outcome": "verified",
                "runtime_id": "R3",
                "recorded_at": 5,
            })
        );
        let obj = event.as_object().unwrap();
        assert!(!obj.contains_key("reason"));
        assert!(!obj.contains_key("previous_runtime_id"));
        assert!(!obj.contains_key("kind"));
    }

    fn event_reason(reason: &str) -> Value {
        let mut record = parse_status(ROLLED_BACK).unwrap().record.unwrap();
        record.reason = Some(reason.to_string());
        record.event()["reason"].clone()
    }

    #[test]
    fn outcome_event_a_long_reason_is_cut_to_1024_characters() {
        // Two bytes each, so a cut that counts bytes gives another length.
        assert_eq!(event_reason(&"é".repeat(1025)), json!("é".repeat(1024)));
    }

    #[test]
    fn outcome_event_a_reason_of_1024_characters_is_sent_whole() {
        let reason = format!("{}z", "é".repeat(1023));
        assert_eq!(event_reason(&reason), json!(reason));
    }

    #[test]
    fn outcome_parse_no_runtime_id_gives_no_record() {
        let status =
            parse_status(r#"{"outcome":"rolled_back","update_id":"u-1","recorded_at_unix":5}"#)
                .unwrap();
        assert!(status.record.is_none());
    }

    #[test]
    fn outcome_parse_outcome_null_gives_no_record() {
        let status = parse_status(r#"{"outcome":null}"#).unwrap();
        assert!(status.record.is_none());
        assert!(status.trial.is_none());
    }

    #[test]
    fn outcome_parse_a_trial_parses() {
        let status = parse_status(
            r#"{"outcome":null,"trial":{"runtime_id":"R2","update_id":"u-3","kind":"os"}}"#,
        )
        .unwrap();
        assert!(status.record.is_none());
        assert_eq!(
            status.trial,
            Some(Trial {
                runtime_id: "R2".into(),
                update_id: "u-3".into(),
                deployment_id: None,
            })
        );
    }

    #[test]
    fn outcome_parse_a_trial_beside_a_record_parses_both() {
        let status = parse_status(
            r#"{"outcome":"verified","update_id":"u-1","runtime_id":"R1","recorded_at_unix":5,
                "trial":{"runtime_id":"R2","update_id":"u-3"}}"#,
        )
        .unwrap();
        assert_eq!(status.record.unwrap().update_id, "u-1");
        assert_eq!(status.trial.unwrap().runtime_id, "R2");
    }

    #[test]
    fn outcome_event_carries_the_deployment_id_of_the_record() {
        let status = parse_status(
            r#"{"outcome":"rolled_back","update_id":"u-2","runtime_id":"R3",
                "recorded_at_unix":5,"deployment_id":"dep-1"}"#,
        )
        .unwrap();

        assert_eq!(
            status.record.unwrap().event(),
            json!({
                "type": "update_outcome",
                "update_id": "u-2",
                "outcome": "rolled_back",
                "runtime_id": "R3",
                "recorded_at": 5,
                "deployment_id": "dep-1",
            })
        );
    }

    #[test]
    fn outcome_parse_garbage_is_an_error() {
        assert!(parse_status("not json").is_err());
        assert!(parse_status("").is_err());
        assert!(parse_status("[1,2]").is_err());
        assert!(parse_status(r#"{"outcome":7,"runtime_id":"R"}"#).is_err());
    }

    #[test]
    fn outcome_parse_an_identical_record_is_not_changed() {
        let a = parse_status(ROLLED_BACK).unwrap().record;
        let b = parse_status(ROLLED_BACK).unwrap().record;
        assert!(!changed(&a, &b));
        assert!(!changed(&None, &None));
    }

    #[test]
    fn outcome_parse_a_new_update_id_or_outcome_is_changed() {
        let base = parse_status(ROLLED_BACK).unwrap().record;
        let other_outcome = parse_status(&ROLLED_BACK.replace("rolled_back", "verified"))
            .unwrap()
            .record;
        let other_id = parse_status(&ROLLED_BACK.replace("u-1", "u-9"))
            .unwrap()
            .record;
        assert!(changed(&base, &other_outcome));
        assert!(changed(&base, &other_id));
        assert!(changed(&None, &base));
        assert!(changed(&base, &None));
    }
}
