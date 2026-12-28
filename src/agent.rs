use anyhow::Result;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::time::Duration;
use tracing::{info, warn};

use crate::config::{IntervalConfig, MqttConfig, RuntimeConfig, TunnelConfig};
use crate::mqtt;
use crate::outcome::Trial;

/// Fast re-probes after a missed startup probe; a device without the tunnels
/// extension spends about 10 s on these, then settles into the 30 s cadence.
const FAST_RAT_PROBES: u32 = 5;

/// Delay before the next rat probe: 2 s while fast probes remain, else 30 s.
fn next_rat_probe_delay(fast_left: &mut u32) -> Duration {
    if *fast_left > 0 {
        *fast_left -= 1;
        Duration::from_secs(2)
    } else {
        Duration::from_secs(30)
    }
}

async fn probe_rat(socket_path: &str) -> bool {
    tokio::net::UnixStream::connect(socket_path).await.is_ok()
}

/// How often the update outcome is re-read while connected.
const OUTCOME_CHECK_SECS: u64 = 15;

/// Build the device shadow from the live avocadoctl state. `trial` is passed
/// in from the shared outcome state, so no status read runs here. The listing
/// goes into `outcome`, which keeps the pending runtime when it is unreadable.
async fn current_shadow(
    rat: bool,
    keepalive_secs: u64,
    avocadoctl_socket: &str,
    config_runtime: Option<&RuntimeConfig>,
    outcome: &mqtt::SharedOutcome,
    trial: Option<&Trial>,
) -> serde_json::Value {
    let root_version = mqtt::varlink_get_root_version(avocadoctl_socket).await;
    let ticket = mqtt::start_listing(outcome);
    let state = mqtt::varlink_get_runtime_state(avocadoctl_socket).await;
    outcome.lock().unwrap().note_listing(ticket, state.as_ref());
    mqtt::build_shadow(
        rat,
        keepalive_secs,
        root_version,
        state
            .as_ref()
            .and_then(|st| st.active.as_ref())
            .or(config_runtime),
        mqtt::cached_pending(outcome).as_ref(),
        trial,
    )
}

/// Every `period`, run `check` and queue what `state` says is new: a shadow
/// when the trial appeared or ended, then the `update_outcome` event. The
/// connection does its own first read, so none runs here at once. `state` is
/// shared with every other publisher, so a trial or record another path
/// already sent is not sent again, and a failed check proves nothing and
/// changes nothing.
async fn outcome_loop<C, CF, S, SF>(
    period: Duration,
    state: mqtt::SharedOutcome,
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    mut check: C,
    shadow: S,
) where
    C: FnMut() -> CF,
    CF: std::future::Future<Output = (mqtt::Observation, bool)>,
    S: Fn(Option<Trial>) -> SF,
    SF: std::future::Future<Output = serde_json::Value>,
{
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (seen, failed) = check().await;
        let update = state.lock().unwrap().apply(seen, failed);
        if let Some(trial) = update.trial
            && tx.send(shadow(trial).await.to_string()).is_err()
        {
            return;
        }
        if let Some(event) = update.event
            && tx.send(event.to_string()).is_err()
        {
            return;
        }
    }
}

/// Aborts the task when dropped, so it cannot outlive its scope.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run `checks` for exactly as long as `connection` runs.
async fn while_connected<T>(
    checks: impl std::future::Future<Output = ()> + Send + 'static,
    connection: impl std::future::Future<Output = T>,
) -> T {
    let _checks = AbortOnDrop(tokio::spawn(checks));
    connection.await
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    mqtt_cfg: MqttConfig,
    intervals: IntervalConfig,
    tunnel_config: TunnelConfig,
    api_url: String,
    tuf_url: Option<String>,
    artifacts_url: Option<String>,
    runtime: Option<RuntimeConfig>,
    avocadoctl_socket: String,
    avocadoctl_bin: String,
    local_handler_socket: Option<String>,
) -> Result<()> {
    let initial = probe_rat(&tunnel_config.rat_socket_path).await;
    let rat_available = Arc::new(AtomicBool::new(initial));
    info!(rat_available = initial, "rat probe complete");

    // Shared active-tunnel map: tunnel_id -> (expiry_unix_secs, tunnel_prn).
    // Created once and shared across all reconnects so the watchdog continues
    // to guard tunnels even while the MQTT connection is down.
    let active_tunnels: mqtt::ActiveTunnels = Arc::new(Mutex::new(HashMap::new()));

    // Channel for the expiry watchdog to queue outbound MQTT messages
    // (e.g. tunnel_close notifications) to be sent by the MQTT loop.
    let (outbox_tx, mut outbox_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    // Shutdown signal: agent sends `true` after closing all tunnels, MQTT loop
    // drains remaining outbox messages and exits cleanly.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let rat_socket_path = tunnel_config.rat_socket_path.clone();

    // What the device last reported about its update outcome, shared by every
    // task that publishes a shadow or an outcome and kept across reconnects.
    let outcome = mqtt::SharedOutcome::default();
    // Read the trial before anything can publish a shadow: conn restarts on
    // the updates that open a trial, and a shadow without one says it is over.
    mqtt::refresh_trial(&outcome, &avocadoctl_bin).await;

    // Optional local handler bridge; None leaves message handling unchanged.
    // Its events get their own bounded queue so a chatty handler can't grow
    // memory or crowd out conn's own events during an MQTT outage. Without a
    // handler the sender is just held, so the queue never yields.
    let (handler_events_tx, mut handler_events_rx) =
        tokio::sync::mpsc::channel::<String>(crate::local_handler::EVENTS);
    let local_handler = local_handler_socket.map(|socket| {
        let (tx, rx) = tokio::sync::mpsc::channel(crate::local_handler::QUEUE);
        tokio::spawn(crate::local_handler::run(
            socket,
            rx,
            handler_events_tx.clone(),
        ));
        tx
    });

    // Expiry watchdog — independent of MQTT connection state.
    {
        let tunnels = active_tunnels.clone();
        let cfg = tunnel_config.clone();
        let tx = outbox_tx.clone();
        tokio::spawn(async move {
            mqtt::expiry_watchdog(tunnels, cfg, tx).await;
        });
    }

    // Rat availability watchdog — re-probes the rat socket every 30s and
    // publishes an updated shadow if the value changes. This handles both
    // boot races (rat starts after conn) and runtime restarts of rat. If the
    // startup probe missed rat, the first few re-probes come fast: after an OTA
    // activation conn can start before rat binds its socket.
    {
        let rat = rat_available.clone();
        let socket_path = rat_socket_path.clone();
        let tx = outbox_tx.clone();
        let keepalive = intervals.keepalive_secs;
        let avocadoctl = avocadoctl_socket.clone();
        let outcome = outcome.clone();
        let rt_cfg = runtime.clone();
        let mut fast_left = if initial { 0 } else { FAST_RAT_PROBES };
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(next_rat_probe_delay(&mut fast_left)).await;
                let now_available = probe_rat(&socket_path).await;
                if now_available {
                    fast_left = 0;
                }
                let was_available = rat.load(Ordering::Relaxed);
                if now_available != was_available {
                    info!(
                        was = was_available,
                        now = now_available,
                        "rat availability changed"
                    );
                    rat.store(now_available, Ordering::Relaxed);
                    // Publish updated shadow so the server knows immediately.
                    let trial = mqtt::cached_trial(&outcome);
                    let shadow = current_shadow(
                        now_available,
                        keepalive,
                        &avocadoctl,
                        rt_cfg.as_ref(),
                        &outcome,
                        trial.as_ref(),
                    )
                    .await;
                    let _ = tx.send(shadow.to_string());
                }
            }
        });
    }

    // MQTT connect loop with auto-reconnect.
    let mqtt_handle = tokio::spawn({
        let tunnels = active_tunnels.clone();
        let tunnel_config = tunnel_config.clone();
        let mut shutdown_rx = shutdown_rx;
        let outbox_tx_loop = outbox_tx.clone();
        async move {
            loop {
                let connection = mqtt::connect_and_run(
                    &mqtt_cfg,
                    intervals.keepalive_secs,
                    tunnel_config.clone(),
                    tunnels.clone(),
                    &mut outbox_rx,
                    &mut handler_events_rx,
                    &outbox_tx_loop,
                    &mut shutdown_rx,
                    rat_available.clone(),
                    &api_url,
                    tuf_url.as_deref(),
                    artifacts_url.as_deref(),
                    runtime.clone(),
                    &avocadoctl_socket,
                    &avocadoctl_bin,
                    &outcome,
                    local_handler.as_ref(),
                );
                // Outcome checks live only as long as the connection and start
                // over, with their own watch, on every reconnect.
                let checks = {
                    let bin = avocadoctl_bin.clone();
                    let socket = avocadoctl_socket.clone();
                    let rat = rat_available.clone();
                    let cfg_runtime = runtime.clone();
                    let keepalive = intervals.keepalive_secs;
                    let state = outcome.clone();
                    let checked = outcome.clone();
                    let listed = outcome.clone();
                    outcome_loop(
                        Duration::from_secs(OUTCOME_CHECK_SECS),
                        state,
                        outbox_tx_loop.clone(),
                        move || {
                            let bin = bin.clone();
                            let checked = checked.clone();
                            async move { mqtt::check_shared(&checked, &bin).await }
                        },
                        move |trial: Option<Trial>| {
                            let socket = socket.clone();
                            let rat = rat.clone();
                            let cfg_runtime = cfg_runtime.clone();
                            let listed = listed.clone();
                            async move {
                                current_shadow(
                                    rat.load(Ordering::Relaxed),
                                    keepalive,
                                    &socket,
                                    cfg_runtime.as_ref(),
                                    &listed,
                                    trial.as_ref(),
                                )
                                .await
                            }
                        },
                    )
                };
                let result = while_connected(checks, connection).await;
                match result {
                    Ok(()) => {
                        info!("MQTT connection closed cleanly");
                    }
                    Err(e) => {
                        warn!("MQTT disconnected: {e}");
                    }
                }

                if *shutdown_rx.borrow() {
                    info!("shutdown signaled — not reconnecting");
                    break;
                }

                info!("reconnecting in 5s...");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    _ = shutdown_rx.changed() => {
                        info!("shutdown signaled during reconnect delay — exiting");
                        break;
                    }
                }
            }
        }
    });

    // Wait for SIGTERM or SIGINT.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => { r?; info!("received SIGINT"); }
            _ = sigterm.recv() => { info!("received SIGTERM"); }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        info!("received SIGINT");
    }

    info!("shutting down — closing active tunnels");

    mqtt::shutdown_tunnels(&active_tunnels, &tunnel_config, &outbox_tx).await;

    let _ = shutdown_tx.send(true);

    match tokio::time::timeout(Duration::from_secs(10), mqtt_handle).await {
        Ok(Ok(())) => info!("MQTT loop exited cleanly"),
        Ok(Err(e)) => warn!("MQTT loop task failed: {e}"),
        Err(_) => warn!("MQTT loop did not exit within 10s, forcing shutdown"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missed_startup_probe_retries_fast_then_settles() {
        let mut fast_left = FAST_RAT_PROBES;
        let delays: Vec<u64> = (0..7)
            .map(|_| next_rat_probe_delay(&mut fast_left).as_secs())
            .collect();
        assert_eq!(delays, [2, 2, 2, 2, 2, 30, 30]);
        // rat found at startup: straight to the normal cadence.
        assert_eq!(next_rat_probe_delay(&mut 0).as_secs(), 30);
    }

    use crate::outcome::Trial;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    fn trial(runtime: &str, update: &str) -> Trial {
        Trial {
            runtime_id: runtime.to_string(),
            update_id: update.to_string(),
            deployment_id: None,
        }
    }

    fn event(update_id: &str) -> serde_json::Value {
        serde_json::json!({"type": "update_outcome", "update_id": update_id})
    }

    fn seen(event: Option<serde_json::Value>, trial: Option<Trial>) -> (mqtt::Observation, bool) {
        (
            mqtt::Observation {
                event,
                trial,
                newly_failed: false,
            },
            false,
        )
    }

    /// Spawns the check loop on a script of results; the last result repeats.
    /// `initial` is the trial the connection already published, as in the
    /// shared state `connect_outcome` fills. Returns the receiver of what the
    /// loop published and the number of checks run.
    fn spawn_loop_from(
        initial: Option<Trial>,
        script: Vec<(mqtt::Observation, bool)>,
    ) -> (
        tokio::sync::mpsc::UnboundedReceiver<String>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let checks = Arc::new(AtomicUsize::new(0));
        let queue = Arc::new(Mutex::new(VecDeque::from(script)));
        let counter = checks.clone();
        let state = mqtt::SharedOutcome::default();
        state.lock().unwrap().trial = initial;
        let handle = tokio::spawn(outcome_loop(
            Duration::from_secs(OUTCOME_CHECK_SECS),
            state,
            tx,
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut q = queue.lock().unwrap();
                let next = if q.len() > 1 {
                    q.pop_front().unwrap()
                } else {
                    // The last result repeats, its event only once.
                    let (o, f) = q.front_mut().unwrap();
                    (
                        mqtt::Observation {
                            event: o.event.take(),
                            trial: o.trial.clone(),
                            newly_failed: false,
                        },
                        *f,
                    )
                };
                async move { next }
            },
            |trial: Option<Trial>| async move {
                serde_json::json!({
                    "type": "shadow",
                    "trial": trial.map(|t| t.update_id),
                })
            },
        ));
        (rx, checks, handle)
    }

    fn spawn_loop(
        script: Vec<(mqtt::Observation, bool)>,
    ) -> (
        tokio::sync::mpsc::UnboundedReceiver<String>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        spawn_loop_from(None, script)
    }

    /// Lets spawned tasks run without moving the paused clock.
    async fn settle() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    fn drain(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        while let Ok(m) = rx.try_recv() {
            out.push(serde_json::from_str(&m).unwrap());
        }
        out
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_a_changed_record_is_published_within_15_seconds() {
        let (mut rx, _checks, handle) = spawn_loop(vec![seen(Some(event("u-9")), None)]);
        settle().await;
        tokio::time::advance(Duration::from_secs(14)).await;
        settle().await;
        assert!(drain(&mut rx).is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(drain(&mut rx), vec![event("u-9")]);
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_an_unchanged_record_publishes_nothing() {
        let (mut rx, checks, handle) = spawn_loop_from(
            Some(trial("R2", "u-3")),
            vec![seen(None, Some(trial("R2", "u-3")))],
        );
        settle().await;
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(15)).await;
            settle().await;
        }
        assert_eq!(
            checks.load(Ordering::SeqCst),
            4,
            "one check every 15 s, none at connect"
        );
        assert!(drain(&mut rx).is_empty());
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_an_ended_trial_produces_a_shadow_without_trial() {
        let (mut rx, _checks, handle) =
            spawn_loop_from(Some(trial("R2", "u-3")), vec![seen(None, None)]);
        settle().await;
        tokio::time::advance(Duration::from_secs(15)).await;
        settle().await;
        assert_eq!(
            drain(&mut rx),
            vec![serde_json::json!({"type": "shadow", "trial": null})]
        );
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_a_new_trial_produces_a_shadow_with_it_before_the_event() {
        let (mut rx, _checks, handle) =
            spawn_loop(vec![seen(Some(event("u-3")), Some(trial("R2", "u-3")))]);
        settle().await;
        tokio::time::advance(Duration::from_secs(15)).await;
        settle().await;
        assert_eq!(
            drain(&mut rx),
            vec![
                serde_json::json!({"type": "shadow", "trial": "u-3"}),
                event("u-3")
            ]
        );
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_a_failed_check_does_not_end_the_trial() {
        let failed = {
            let (o, _) = seen(None, None);
            (o, true)
        };
        let (mut rx, _checks, handle) = spawn_loop_from(Some(trial("R2", "u-3")), vec![failed]);
        settle().await;
        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(15)).await;
            settle().await;
        }
        assert!(drain(&mut rx).is_empty());
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_state_a_trial_another_path_started_has_its_end_published_once() {
        // The post-update path or the connection put the trial in the shared
        // state; the loop never saw it start but must still report its end.
        let (mut rx, _checks, handle) =
            spawn_loop_from(Some(trial("R2", "u-3")), vec![seen(None, None)]);
        settle().await;
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(15)).await;
            settle().await;
        }
        assert_eq!(
            drain(&mut rx),
            vec![serde_json::json!({"type": "shadow", "trial": null})],
            "one shadow for the end, nothing on the later checks"
        );
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_state_a_trial_another_path_already_sent_is_not_sent_again() {
        let (mut rx, _checks, handle) = spawn_loop_from(
            Some(trial("R2", "u-3")),
            vec![seen(None, Some(trial("R2", "u-3")))],
        );
        settle().await;
        tokio::time::advance(Duration::from_secs(15)).await;
        settle().await;
        assert!(drain(&mut rx).is_empty());
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_a_hung_varlink_socket_does_not_hold_back_the_event() {
        let dir = std::env::temp_dir().join(format!("conn-varlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("avocadoctl.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        // Accept and hold every connection without ever answering.
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(listener.accept().await.unwrap());
            }
        });
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let state = mqtt::SharedOutcome::default();
        state.lock().unwrap().trial = Some(trial("R2", "u-3"));
        let socket = sock.to_string_lossy().to_string();
        let listed = state.clone();
        let handle = tokio::spawn(outcome_loop(
            Duration::from_secs(OUTCOME_CHECK_SECS),
            state,
            tx,
            || async { seen(Some(event("u-3")), None) },
            move |trial: Option<Trial>| {
                let (socket, listed) = (socket.clone(), listed.clone());
                async move { current_shadow(false, 30, &socket, None, &listed, trial.as_ref()).await }
            },
        ));
        let mut next = async || {
            let m = tokio::time::timeout(Duration::from_secs(60), rx.recv())
                .await
                .expect("published although the socket hangs")
                .expect("channel open");
            serde_json::from_str::<serde_json::Value>(&m).unwrap()
        };
        assert_eq!(
            next().await,
            serde_json::json!({"type": "shadow", "tunnels": false, "keepalive_secs": 30})
        );
        assert_eq!(next().await, event("u-3"));
        handle.abort();
        hold.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_no_check_runs_before_or_after_the_connection() {
        let checks = Arc::new(AtomicUsize::new(0));
        let counter = checks.clone();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let checking = outcome_loop(
            Duration::from_secs(OUTCOME_CHECK_SECS),
            mqtt::SharedOutcome::default(),
            tx,
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { seen(None, None) }
            },
            |_t: Option<Trial>| async { serde_json::json!({}) },
        );
        // Not connected yet: the loop has not been started.
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(checks.load(Ordering::SeqCst), 0);

        let during = while_connected(checking, async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            checks.load(Ordering::SeqCst)
        })
        .await;
        assert_eq!(during, 1, "one tick at 15 s, none at connect");

        // Connection over: nothing may run, however long it stays down.
        tokio::time::advance(Duration::from_secs(120)).await;
        settle().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1);
    }

    /// An avocadoctl socket that answers each call with the next of `replies`
    /// and closes the connection unanswered on `None`.
    fn scripted_avocadoctl(
        dir: &std::path::Path,
        replies: Vec<Option<&'static str>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = dir.join("avocadoctl.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let task = tokio::spawn(async move {
            for reply in replies {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                conn.read_to_end(&mut request).await.unwrap();
                if let Some(reply) = reply {
                    conn.write_all(reply.as_bytes()).await.unwrap();
                }
            }
        });
        (sock.to_string_lossy().to_string(), task)
    }

    #[tokio::test]
    async fn pending_reboot_stays_in_the_shadow_until_a_listing_without_it() {
        const PENDING: &str = r#"{"parameters":{"runtimes":[{"id":"R1","active":true},{"id":"R2","pendingReboot":true,"runtime":{"name":"app","version":"2.0.0"}}]}}"#;
        const DONE: &str = r#"{"parameters":{"runtimes":[{"id":"R2","active":true}]}}"#;
        let dir = std::env::temp_dir().join(format!("conn-pending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Each shadow asks for the root version, then for the listing.
        let (socket, server) = scripted_avocadoctl(
            &dir,
            vec![None, Some(PENDING), None, None, None, Some(DONE)],
        );
        let state = mqtt::SharedOutcome::default();
        let mut shadows = Vec::new();
        for _ in 0..3 {
            shadows.push(current_shadow(false, 30, &socket, None, &state, None).await);
        }
        server.await.unwrap();
        let r2 = serde_json::json!({
            "runtime_id": "R2", "runtime_name": "app", "runtime_version": "2.0.0"
        });
        assert_eq!(shadows[0]["pending_reboot"], r2);
        assert_eq!(shadows[1]["pending_reboot"], r2, "the failed List kept it");
        assert!(
            !shadows[2]
                .as_object()
                .unwrap()
                .contains_key("pending_reboot")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn pending_reboot_is_not_cleared_by_a_slower_older_listing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("conn-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("avocadoctl.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let socket = sock.to_string_lossy().to_string();
        let state = mqtt::SharedOutcome::default();
        let shared = state.clone();
        let shadow =
            tokio::spawn(
                async move { current_shadow(false, 30, &socket, None, &shared, None).await },
            );
        // The root version goes unanswered; the listing is held.
        drop(listener.accept().await.unwrap());
        let (mut held, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        held.read_to_end(&mut request).await.unwrap();
        // A listing asked for later, after an update, names a pending runtime.
        let ticket = mqtt::start_listing(&state);
        let newer = mqtt::RuntimeState {
            active: None,
            pending: Some(RuntimeConfig {
                id: Some("R2".into()),
                name: None,
                version: None,
            }),
        };
        state.lock().unwrap().note_listing(ticket, Some(&newer));
        held.write_all(br#"{"parameters":{"runtimes":[{"id":"R1","active":true}]}}"#)
            .await
            .unwrap();
        drop(held);
        let shadow = shadow.await.unwrap();
        assert_eq!(shadow["runtime_id"], "R1");
        assert_eq!(shadow["pending_reboot"]["runtime_id"], "R2");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
