use anyhow::Result;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::time::Duration;
use tracing::{info, warn};

use crate::config::{IntervalConfig, MqttConfig, RuntimeConfig, TunnelConfig};
use crate::mqtt;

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

/// Whether a re-read root version is news worth a shadow. An unreadable
/// root (avocadoctl restarting, `None`) is not: the last known value stands.
fn root_changed(last: Option<u64>, now: Option<u64>) -> bool {
    now.is_some() && now != last
}

/// The root version Connect now knows: the one in the shadow just sent. If
/// that shadow's own re-read failed it carries none, so keep the old value
/// and the next poll sees the change again and retries.
fn next_reported_root(last: Option<u64>, sent: Option<u64>) -> Option<u64> {
    sent.or(last)
}

/// Delay before the next MQTT connect: 5 s after a session ended, doubling
/// with each connect in a row that never got a ConnAck up to 60 s (±20%), so
/// a broker that's down or has no TLS listener isn't hit every 5 s.
fn reconnect_delay(failed_connects: u32) -> Duration {
    use rand::Rng;
    let base = 5u64 << failed_connects.saturating_sub(1).min(4);
    let secs = base.min(60) as f64 * rand::thread_rng().gen_range(0.8..=1.2);
    Duration::from_secs_f64(secs.max(1.0))
}

async fn probe_rat(socket_path: &str) -> bool {
    tokio::net::UnixStream::connect(socket_path).await.is_ok()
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
    local_handler_socket: Option<String>,
    tls_post_quantum: bool,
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

    // Shadow watchdog — every 30s re-probes the rat socket and re-reads the
    // TUF root version, and publishes an updated shadow when either changed.
    // Rat: boot races (rat starts after conn) and rat restarts; if the
    // startup probe missed rat, the first few re-probes come fast, since after
    // an OTA activation conn can start before rat binds its socket. Root: a
    // root walk conn didn't drive (a local avocadoctl run) or one that
    // happened while MQTT was down still reaches Connect without a restart.
    {
        let rat = rat_available.clone();
        let socket_path = rat_socket_path.clone();
        let tx = outbox_tx.clone();
        let keepalive = intervals.keepalive_secs;
        let avocadoctl = avocadoctl_socket.clone();
        let rt_cfg = runtime.clone();
        let mut fast_left = if initial { 0 } else { FAST_RAT_PROBES };
        // Nothing reported yet as far as the watchdog knows: if the ConnAck
        // shadow's read failed, the first successful poll still reports.
        let mut last_root: Option<u64> = None;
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
                }
                let now_root = mqtt::varlink_get_root_version(&avocadoctl).await;
                let root_moved = root_changed(last_root, now_root);
                if root_moved {
                    info!(was = ?last_root, now = ?now_root, "TUF root version changed");
                }
                if now_available != was_available || root_moved {
                    let (shadow, sent_root) =
                        mqtt::current_shadow(&avocadoctl, now_available, keepalive, &rt_cfg).await;
                    let _ = tx.send(shadow.to_string());
                    last_root = next_reported_root(last_root, sent_root);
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
            let mut pq = crate::tls::PqFallback::new(tls_post_quantum);
            // Connect attempts in a row that never reached ConnAck.
            let mut failed_connects: u32 = 0;
            loop {
                let use_pq = pq.use_pq(std::time::Instant::now());
                crate::tls::set_pq_active(use_pq && mqtt_cfg.wants_tls());
                let mut connacked = false;
                let result = mqtt::connect_and_run(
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
                    local_handler.as_ref(),
                    use_pq,
                    &mut connacked,
                )
                .await;
                match &result {
                    Ok(()) => info!("MQTT connection closed cleanly"),
                    Err(e) => warn!("MQTT disconnected: {e:#}"),
                }

                if connacked {
                    // The handshake worked, whatever ended the session.
                    pq.connected();
                    failed_connects = 0;
                } else {
                    failed_connects += 1;
                    let probe = use_pq
                        && mqtt_cfg.wants_tls()
                        && result
                            .as_ref()
                            .err()
                            .and_then(|e| e.downcast_ref())
                            .is_some_and(mqtt::worth_pq_probe);
                    if probe {
                        let roots = crate::tls::webpki_roots();
                        let blocked = tokio::select! {
                            b = crate::tls::pq_handshake_blocked(&mqtt_cfg.host, mqtt_cfg.port, &roots) => b,
                            _ = shutdown_rx.changed() => false,
                        };
                        if blocked {
                            pq.handshake_failed(std::time::Instant::now());
                        } else {
                            // Not confirmed: the streak must be consecutive.
                            pq.connected();
                        }
                    }
                }

                if *shutdown_rx.borrow() {
                    info!("shutdown signaled — not reconnecting");
                    break;
                }

                let delay = reconnect_delay(failed_connects);
                info!(delay_secs = delay.as_secs(), "reconnecting...");
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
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

    #[test]
    fn failed_connects_back_off_to_a_minute() {
        let secs = |n| reconnect_delay(n).as_secs_f64();
        for (n, base) in [
            (0, 5.0),
            (1, 5.0),
            (2, 10.0),
            (3, 20.0),
            (4, 40.0),
            (5, 60.0),
            (50, 60.0),
        ] {
            let s = secs(n);
            assert!(s >= base * 0.8 - 1e-9 && s <= base * 1.2 + 1e-9, "{n}: {s}");
        }
    }

    #[test]
    fn a_new_root_version_is_news_but_an_unreadable_one_is_not() {
        assert!(root_changed(Some(1), Some(2)));
        assert!(root_changed(None, Some(1)));
        assert!(!root_changed(Some(2), Some(2)));
        assert!(!root_changed(Some(2), None));
        assert!(!root_changed(None, None));
    }

    #[test]
    fn a_root_change_is_retried_until_a_shadow_carries_it() {
        // Poll sees 2, but the shadow's re-read failed: Connect wasn't told.
        let last = next_reported_root(Some(1), None);
        assert_eq!(last, Some(1));
        assert!(
            root_changed(last, Some(2)),
            "the next poll must report it again"
        );
        // This time the shadow carries 2: done.
        let last = next_reported_root(last, Some(2));
        assert!(!root_changed(last, Some(2)));
    }
}
