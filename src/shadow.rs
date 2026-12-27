//! The device shadow. Every shadow conn sends is built here, so each one has
//! the same fields. See `docs/device-shadow.md`.

use crate::config::RuntimeConfig;
use crate::mqtt::{varlink_get_active_runtime, varlink_get_root_version};
use crate::os_release;

/// Build a shadow. The target comes from os-release. `extensions` are the
/// sorted keys of the extensions with a socket, and the field is always there
/// (`[]` with none). Another field that has no value is left out.
pub fn build_shadow(
    tunnels: bool,
    keepalive_secs: u64,
    extensions: &[String],
    runtime: Option<&RuntimeConfig>,
    root_version: Option<u64>,
) -> serde_json::Value {
    let mut shadow = serde_json::json!({
        "type": "shadow",
        "tunnels": tunnels,
        "keepalive_secs": keepalive_secs,
        "extensions": extensions,
    });
    os_release::add_target(&mut shadow, os_release::target());
    if let Some(rt) = runtime {
        shadow["runtime_id"] = serde_json::json!(rt.id);
        shadow["runtime_name"] = serde_json::json!(rt.name);
        shadow["runtime_version"] = serde_json::json!(rt.version);
    }
    if let Some(v) = root_version {
        shadow["root_version"] = serde_json::json!(v);
    }
    shadow
}

/// Build a shadow with the root version and active runtime that avocadoctl
/// gives now. If avocadoctl does not give a runtime, `fallback` is used.
pub async fn current_shadow(
    avocadoctl_socket: &str,
    tunnels: bool,
    keepalive_secs: u64,
    extensions: &[String],
    fallback: Option<&RuntimeConfig>,
) -> serde_json::Value {
    let root_version = varlink_get_root_version(avocadoctl_socket).await;
    let runtime = varlink_get_active_runtime(avocadoctl_socket).await;
    build_shadow(
        tunnels,
        keepalive_secs,
        extensions,
        runtime.as_ref().or(fallback),
        root_version,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_release::TEST_TARGET;

    fn runtime() -> RuntimeConfig {
        RuntimeConfig {
            id: Some("rt-id".into()),
            name: Some("dev".into()),
            version: None,
        }
    }

    fn keys() -> Vec<String> {
        vec!["logging".into(), "observability".into()]
    }

    #[test]
    fn a_shadow_has_every_field_it_is_given() {
        let shadow = build_shadow(true, 30, &keys(), Some(&runtime()), Some(3));
        assert_eq!(
            shadow,
            serde_json::json!({
                "type": "shadow",
                "tunnels": true,
                "keepalive_secs": 30,
                "extensions": ["logging", "observability"],
                "target": TEST_TARGET,
                "runtime_id": "rt-id",
                "runtime_name": "dev",
                "runtime_version": null,
                "root_version": 3,
            })
        );
    }

    #[test]
    fn a_shadow_without_runtime_or_root_version_still_has_the_target() {
        let shadow = build_shadow(false, 10, &[], None, None);
        assert_eq!(
            shadow,
            serde_json::json!({
                "type": "shadow",
                "tunnels": false,
                "keepalive_secs": 10,
                "extensions": [],
                "target": TEST_TARGET,
            })
        );
    }

    fn no_avocadoctl() -> String {
        let dir = std::env::temp_dir().join(format!("conn-shadow-{}", std::process::id()));
        format!("unix:{}", dir.join("missing.sock").display())
    }

    /// The shadow after a runtime update and after a rat change.
    #[tokio::test]
    async fn without_avocadoctl_the_current_shadow_uses_the_fallback_runtime() {
        let shadow = current_shadow(&no_avocadoctl(), true, 30, &keys(), Some(&runtime())).await;
        assert_eq!(
            shadow,
            serde_json::json!({
                "type": "shadow",
                "tunnels": true,
                "keepalive_secs": 30,
                "extensions": ["logging", "observability"],
                "target": TEST_TARGET,
                "runtime_id": "rt-id",
                "runtime_name": "dev",
                "runtime_version": null,
            })
        );
    }

    #[tokio::test]
    async fn without_avocadoctl_or_a_fallback_the_current_shadow_still_has_the_target() {
        let shadow = current_shadow(&no_avocadoctl(), false, 30, &[], None).await;
        assert_eq!(
            shadow,
            serde_json::json!({
                "type": "shadow",
                "tunnels": false,
                "keepalive_secs": 30,
                "extensions": [],
                "target": TEST_TARGET,
            })
        );
    }

    /// Every shadow must come from `build_shadow`, so that each one has the
    /// target and the extension keys. A shadow built with `json!` in another
    /// file would not.
    #[test]
    fn no_shadow_is_built_outside_this_file() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(&src).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("shadow.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            // The test module is at the end of each file.
            let code = text.split("mod tests {").next().unwrap();
            let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            assert!(
                !code.contains(r#""type":"shadow""#),
                "{} builds a shadow; use crate::shadow::build_shadow",
                path.display()
            );
        }
    }
}
