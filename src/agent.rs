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

async fn probe_rat(socket_path: &str) -> bool {
    tokio::net::UnixStream::connect(socket_path).await.is_ok()
}

/// Publish an updated shadow on `tx` when rat's availability or the set of
/// extension sockets changes.
#[allow(clippy::too_many_arguments)]
async fn watch_shadow(
    rat: Arc<AtomicBool>,
    socket_path: String,
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    keepalive: u64,
    avocadoctl: String,
    rt_cfg: Option<RuntimeConfig>,
    mut fast_left: u32,
    mut keys: tokio::sync::watch::Receiver<Vec<String>>,
) {
    let probe = tokio::time::sleep(next_rat_probe_delay(&mut fast_left));
    tokio::pin!(probe);
    let mut keys_open = true;
    loop {
        tokio::select! {
            _ = &mut probe => {
                probe
                    .as_mut()
                    .reset(tokio::time::Instant::now() + next_rat_probe_delay(&mut fast_left));
                let now_available = probe_rat(&socket_path).await;
                if now_available {
                    fast_left = 0;
                }
                let was_available = rat.load(Ordering::Relaxed);
                if now_available == was_available {
                    continue;
                }
                info!(
                    was = was_available,
                    now = now_available,
                    "rat availability changed"
                );
                rat.store(now_available, Ordering::Relaxed);
            }
            changed = keys.changed(), if keys_open => {
                if changed.is_err() {
                    keys_open = false;
                    continue;
                }
                info!(extensions = ?*keys.borrow_and_update(), "extension sockets changed");
            }
        }
        // Publish updated shadow so the server knows immediately.
        let extension_keys = keys.borrow().clone();
        let shadow = crate::shadow::current_shadow(
            &avocadoctl,
            rat.load(Ordering::Relaxed),
            keepalive,
            &extension_keys,
            rt_cfg.as_ref(),
        )
        .await;
        let _ = tx.send(shadow.to_string());
    }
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
) -> Result<()> {
    match crate::os_release::target() {
        Some(target) => info!(target, "Avocado target from os-release"),
        None => info!("no AVOCADO_TARGET in os-release; the shadow has no target"),
    }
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
    // memory or crowd out conn's own events during an MQTT outage. Extension
    // control events use the same queue. Without a handler or an extension the
    // queue never yields.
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

    // Extension sockets in /run/avocado/extension-sockets. With none there,
    // nothing runs.
    let mut extensions =
        crate::extensions::Extensions::start(mqtt_cfg.username.clone(), handler_events_tx.clone());

    // Expiry watchdog: independent of MQTT connection state.
    {
        let tunnels = active_tunnels.clone();
        let cfg = tunnel_config.clone();
        let tx = outbox_tx.clone();
        tokio::spawn(async move {
            mqtt::expiry_watchdog(tunnels, cfg, tx).await;
        });
    }

    // Rat availability watchdog: re-probes the rat socket every 30s and
    // publishes an updated shadow if the value changes. This handles both
    // boot races (rat starts after conn) and runtime restarts of rat. If the
    // startup probe missed rat, the first few re-probes come fast: after an OTA
    // activation conn can start before rat binds its socket. A change in the
    // set of extension sockets also publishes an updated shadow.
    {
        let mut keys = extensions.keys();
        keys.borrow_and_update();
        tokio::spawn(watch_shadow(
            rat_available.clone(),
            rat_socket_path.clone(),
            outbox_tx.clone(),
            intervals.keepalive_secs,
            avocadoctl_socket.clone(),
            runtime.clone(),
            if initial { 0 } else { FAST_RAT_PROBES },
            keys,
        ));
    }

    // MQTT connect loop with auto-reconnect.
    let mqtt_handle = tokio::spawn({
        let tunnels = active_tunnels.clone();
        let tunnel_config = tunnel_config.clone();
        let mut shutdown_rx = shutdown_rx;
        let outbox_tx_loop = outbox_tx.clone();
        async move {
            loop {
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
                    &mut extensions,
                )
                .await;
                extensions.set_connected(false);
                match result {
                    Ok(()) => {
                        info!("MQTT connection closed cleanly");
                    }
                    Err(e) => {
                        warn!("MQTT disconnected: {e}");
                    }
                }

                if *shutdown_rx.borrow() {
                    info!("shutdown signaled: not reconnecting");
                    break;
                }

                info!("reconnecting in 5s...");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    _ = shutdown_rx.changed() => {
                        info!("shutdown signaled during reconnect delay: exiting");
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

    info!("shutting down: closing active tunnels");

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

    #[tokio::test]
    async fn a_change_in_the_extension_sockets_publishes_a_shadow() {
        let (keys_tx, keys) = tokio::sync::watch::channel(Vec::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(watch_shadow(
            Arc::new(AtomicBool::new(false)),
            "/nonexistent/rat.sock".into(),
            tx,
            30,
            "/nonexistent/avocadoctl.sock".into(),
            None,
            0,
            keys,
        ));
        keys_tx
            .send(vec!["logging".into(), "observability".into()])
            .unwrap();
        let shadow = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a shadow")
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&shadow).unwrap();
        assert_eq!(v["type"], "shadow");
        assert_eq!(
            v["extensions"],
            serde_json::json!(["logging", "observability"])
        );
        task.abort();
    }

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
}
