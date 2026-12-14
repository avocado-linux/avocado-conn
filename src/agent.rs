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
/// in because each caller already has it from its own status read.
async fn current_shadow(
    rat: bool,
    keepalive_secs: u64,
    avocadoctl_socket: &str,
    config_runtime: Option<&RuntimeConfig>,
    trial: Option<&Trial>,
) -> serde_json::Value {
    let root_version = mqtt::varlink_get_root_version(avocadoctl_socket).await;
    let state = mqtt::varlink_get_runtime_state(avocadoctl_socket).await;
    mqtt::build_shadow(
        rat,
        keepalive_secs,
        root_version,
        state
            .as_ref()
            .and_then(|st| st.active.as_ref())
            .or(config_runtime),
        state.as_ref().and_then(|st| st.pending.as_ref()),
        trial,
    )
}

/// Every `period`, run `check` and queue what changed: a shadow when the trial
/// appeared or ended, then the `update_outcome` event. The first check runs
/// at once and publishes nothing, since the connection already sent the
/// current shadow and record. A failed check proves nothing about the trial,
/// so it changes nothing.
async fn outcome_loop<C, CF, S, SF>(
    period: Duration,
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    mut check: C,
    shadow: S,
) where
    C: FnMut() -> CF,
    CF: std::future::Future<Output = (mqtt::Observation, bool)>,
    S: Fn(Option<Trial>) -> SF,
    SF: std::future::Future<Output = serde_json::Value>,
{
    let mut last_trial = check().await.0.trial;
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (seen, failed) = check().await;
        if failed {
            continue;
        }
        if seen.trial != last_trial {
            last_trial = seen.trial.clone();
            if tx.send(shadow(seen.trial).await.to_string()).is_err() {
                return;
            }
        }
        if let Some(event) = seen.event
            && tx.send(event.to_string()).is_err()
        {
            return;
        }
    }
}

/// Aborts the task when dropped, so it cannot outlive its scope.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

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
        let bin = avocadoctl_bin.clone();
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
                    let trial = mqtt::read_trial(&bin).await;
                    let shadow = current_shadow(
                        now_available,
                        keepalive,
                        &avocadoctl,
                        rt_cfg.as_ref(),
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
                // Outcome checks live only as long as the connection and start
                // over, with their own watch, on every reconnect.
                let checks = {
                    let bin = avocadoctl_bin.clone();
                    let socket = avocadoctl_socket.clone();
                    let rat = rat_available.clone();
                    let cfg_runtime = runtime.clone();
                    let keepalive = intervals.keepalive_secs;
                    let watch = Arc::new(tokio::sync::Mutex::new(mqtt::OutcomeWatch::default()));
                    outcome_loop(
                        Duration::from_secs(OUTCOME_CHECK_SECS),
                        outbox_tx_loop.clone(),
                        move || {
                            let bin = bin.clone();
                            let watch = watch.clone();
                            async move {
                                let mut watch = watch.lock().await;
                                let seen = mqtt::check_outcome(&mut watch, &bin).await;
                                (seen, watch.failing())
                            }
                        },
                        move |trial: Option<Trial>| {
                            let socket = socket.clone();
                            let rat = rat.clone();
                            let cfg_runtime = cfg_runtime.clone();
                            async move {
                                current_shadow(
                                    rat.load(Ordering::Relaxed),
                                    keepalive,
                                    &socket,
                                    cfg_runtime.as_ref(),
                                    trial.as_ref(),
                                )
                                .await
                            }
                        },
                    )
                };
                match while_connected(
                    checks,
                    mqtt::connect_and_run(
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
                        local_handler.as_ref(),
                    ),
                )
                .await
                {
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
    /// Returns the receiver of what it published and the number of checks run.
    fn spawn_loop(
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
        let handle = tokio::spawn(outcome_loop(
            Duration::from_secs(OUTCOME_CHECK_SECS),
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
        let (mut rx, _checks, handle) =
            spawn_loop(vec![seen(None, None), seen(Some(event("u-9")), None)]);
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
        let (mut rx, checks, handle) = spawn_loop(vec![seen(None, Some(trial("R2", "u-3")))]);
        settle().await;
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(15)).await;
            settle().await;
        }
        assert_eq!(
            checks.load(Ordering::SeqCst),
            5,
            "primed once, then every 15 s"
        );
        assert!(drain(&mut rx).is_empty());
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_an_ended_trial_produces_a_shadow_without_trial() {
        let (mut rx, _checks, handle) =
            spawn_loop(vec![seen(None, Some(trial("R2", "u-3"))), seen(None, None)]);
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
        let (mut rx, _checks, handle) = spawn_loop(vec![
            seen(None, None),
            seen(Some(event("u-3")), Some(trial("R2", "u-3"))),
        ]);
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
        let (mut rx, _checks, handle) =
            spawn_loop(vec![seen(None, Some(trial("R2", "u-3"))), failed]);
        settle().await;
        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(15)).await;
            settle().await;
        }
        assert!(drain(&mut rx).is_empty());
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn outcome_agent_no_check_runs_before_or_after_the_connection() {
        let checks = Arc::new(AtomicUsize::new(0));
        let counter = checks.clone();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let checking = outcome_loop(
            Duration::from_secs(OUTCOME_CHECK_SECS),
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
        assert_eq!(during, 2, "primed at connect, one tick at 15 s");

        // Connection over: nothing may run, however long it stays down.
        tokio::time::advance(Duration::from_secs(120)).await;
        settle().await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);
    }
}
