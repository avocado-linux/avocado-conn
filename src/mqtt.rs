use anyhow::{Result, bail};
use rumqttc::{AsyncClient, Event, MqttOptions, Packet, QoS};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tracing::{error, info, warn};

use crate::agent::AbortOnDrop;
use crate::config::{MqttConfig, RuntimeConfig, TunnelConfig};
use crate::outcome::{self, Record, Status, Trial};

const DEVICE_PORT_LO: u16 = 49_152;
const DEVICE_PORT_HI: u16 = 65_535;

/// Serialises runtime updates: one runs at a time, and a nudge that arrives
/// while one is running buys exactly one more pass after it.
///
/// Process-wide rather than threaded through `connect_and_run`: the update runs
/// on a detached task and has to outlive the MQTT connection that received the
/// nudge, so a reconnect mid-update does not start a second one.
static UPDATES: UpdateGate = UpdateGate::new();

/// Waits between attempts of a failed update. Connect re-nudges no sooner than
/// ten minutes, so without these a moment of no DNS costs that long.
const RETRY_DELAYS: [Duration; 4] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
];

/// Only a failed fetch is worth asking again. Everything else (a refusal, a
/// bad signature or hash) gets the same answer, and a hash mismatch would
/// download the image again each time. The text is avocadoctl's FetchFailed.
fn is_retryable(error: &str) -> bool {
    error.contains("Failed to fetch")
}

struct UpdateGate {
    in_flight: AtomicBool,
    requested: AtomicBool,
    /// The slot holder is between attempts, so nothing is being applied.
    waiting: AtomicBool,
    wake: Notify,
}

impl UpdateGate {
    const fn new() -> Self {
        Self {
            in_flight: AtomicBool::new(false),
            requested: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
            wake: Notify::const_new(),
        }
    }

    /// The slot is taken and its holder is not sitting out a retry delay.
    /// This still covers the time between a successful reply and the pass
    /// recording what it left behind.
    fn applying(&self) -> bool {
        self.in_flight.load(Ordering::SeqCst) && !self.waiting.load(Ordering::SeqCst)
    }

    /// Run `attempt` until it succeeds, is refused, or the delays run out.
    /// `None` when a nudge arrived while waiting: the next pass takes over.
    async fn with_retry<T, F, Fut>(&self, mut attempt: F) -> Option<anyhow::Result<T>>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        let mut delays = RETRY_DELAYS.into_iter();
        loop {
            let result = attempt().await;
            let delay = match &result {
                Err(e) if is_retryable(&e.to_string()) => delays.next(),
                _ => None,
            };
            let Some(delay) = delay else {
                return Some(result);
            };
            if let Err(e) = &result {
                warn!("runtime update failed, will retry: {e}");
            }
            self.waiting.store(true, Ordering::SeqCst);
            let nudged = tokio::select! {
                _ = tokio::time::sleep(delay) => false,
                _ = self.nudged() => true,
            };
            self.waiting.store(false, Ordering::SeqCst);
            if nudged {
                return None;
            }
        }
    }

    /// Resolves once a nudge is waiting. The flag is the truth: `wake` may hold
    /// a permit from a nudge an earlier pass already served.
    async fn nudged(&self) {
        while !self.requested.load(Ordering::SeqCst) {
            self.wake.notified().await;
        }
    }

    /// Record a nudge. Returns the slot when no update is running; otherwise
    /// the running one sees `requested` and does another pass.
    fn nudge(&'static self) -> Option<UpdateSlot> {
        self.requested.store(true, Ordering::SeqCst);
        self.wake.notify_one();
        self.claim()
    }

    fn claim(&'static self) -> Option<UpdateSlot> {
        self.in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
            .then(|| UpdateSlot(self))
    }

    /// Run `pass` until no nudge arrived during the last one, then release
    /// the slot. A pass that ends without activating anything doesn't restart
    /// conn, and Connect won't re-nudge, so a dropped nudge would be lost.
    async fn drain<F, Fut>(&'static self, slot: UpdateSlot, mut pass: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let mut slot = Some(slot);
        while let Some(held) = slot {
            while self.requested.swap(false, Ordering::SeqCst) {
                pass().await;
            }
            drop(held);
            // A nudge landing between the last swap and the release found the
            // slot taken and returned; pick it up here.
            slot = if self.requested.load(Ordering::SeqCst) {
                self.claim()
            } else {
                None
            };
        }
    }
}

/// Held while updates run; releases the slot on drop, including on a panic,
/// so a failed update can never disable updates for the process lifetime.
struct UpdateSlot(&'static UpdateGate);

impl Drop for UpdateSlot {
    fn drop(&mut self) {
        self.0.in_flight.store(false, Ordering::SeqCst);
    }
}

/// True while conn is applying a runtime update. False during the wait before
/// a retry, when nothing is being downloaded or written.
#[expect(dead_code, reason = "for the add-on sockets code")]
pub(crate) fn update_applying() -> bool {
    UPDATES.applying()
}

/// Shared map from tunnel_id to (expiry_unix_secs, tunnel_prn).
/// Lives across MQTT reconnects so the watchdog can close expired tunnels
/// even if the tunnel_closed message was never received.
pub type ActiveTunnels = Arc<Mutex<HashMap<String, (u64, String)>>>;

/// Prepared WireGuard state stored between tunnel_request and tunnel_established.
struct TunnelPrep {
    private_key: String,
    listen_port: u16,
    iface_name: String,
    expires_at: String,
    tunnel_prn: String,
}

/// The `tunnel_ack` + `tunnel_configure` pair for a prepared tunnel.
fn tunnel_ack_and_configure(tunnel_id: &str, prep: &TunnelPrep, cfg: &TunnelConfig) -> Vec<String> {
    let ack = serde_json::json!({"type": "tunnel_ack", "tunnel_id": tunnel_id}).to_string();
    let configure = serde_json::json!({
        "type": "tunnel_configure",
        "tunnel_id": tunnel_id,
        "tunnel_prn": prep.tunnel_prn,
        "device_public_key": derive_public_key(&prep.private_key).unwrap_or_default(),
        "device_endpoint_ip": outbound_ip(),
        "device_endpoint_port": prep.listen_port,
        "device_proxy_port": cfg.device_proxy_port,
        "cidr_blocks": cfg.cidr_blocks,
    })
    .to_string();
    vec![ack, configure]
}

/// Largest MQTT packet accepted or sent. Fits both brokers Connect runs:
/// EMQX's default `max_packet_size` (1 MiB) and RabbitMQ's far larger
/// authenticated limit. rumqttc grows its read buffer on demand, so this is
/// a ceiling, not an allocation; steady-state memory is unchanged.
pub(crate) const MAX_PACKET: usize = 1 << 20;

#[allow(clippy::too_many_arguments)]
pub async fn connect_and_run(
    cfg: &MqttConfig,
    keepalive_secs: u64,
    tunnel_cfg: TunnelConfig,
    active_tunnels: ActiveTunnels,
    outbox: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    handler_events: &mut tokio::sync::mpsc::Receiver<String>,
    outbox_tx: &tokio::sync::mpsc::UnboundedSender<String>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    rat_available: Arc<AtomicBool>,
    api_url: &str,
    tuf_url: Option<&str>,
    artifacts_url: Option<&str>,
    runtime: Option<RuntimeConfig>,
    avocadoctl_socket: &str,
    avocadoctl_bin: &str,
    outcome: &SharedOutcome,
    local_handler: Option<&tokio::sync::mpsc::Sender<String>>,
) -> Result<()> {
    // Read root version from avocadoctl (best-effort, don't fail if unavailable)
    let root_version = varlink_get_root_version(avocadoctl_socket).await;
    if let Some(v) = root_version {
        info!(root_version = v, "read root.json version from avocadoctl");
    }
    // Query active runtime from avocadoctl (overrides config if available)
    let ticket = start_listing(outcome);
    let listed = varlink_get_runtime_state(avocadoctl_socket).await;
    outcome
        .lock()
        .unwrap()
        .note_listing(ticket, listed.as_ref());
    let runtime = match listed {
        Some(RuntimeState { active, .. }) => {
            if let Some(rt) = &active {
                info!(runtime_name = ?rt.name, runtime_version = ?rt.version, "read active runtime from avocadoctl");
            }
            active.or(runtime)
        }
        None => {
            if runtime.is_some() {
                info!("using runtime from config");
            }
            runtime
        }
    };
    let device_id = &cfg.username;
    let cmd_topic = format!("cmd/{device_id}");
    let event_topic = format!("event/{device_id}");
    let presence_topic = format!("presence/{device_id}");

    let mut options = MqttOptions::new(&cfg.client_id, &cfg.host, cfg.port);
    options.set_credentials(&cfg.username, &cfg.password);
    options.set_keep_alive(Duration::from_secs(keepalive_secs.max(10)));
    // rumqttc defaults to 10 KiB each way and drops the connection on a
    // bigger packet; with a persistent session the broker then redelivers
    // the same QoS1 message forever.
    options.set_max_packet_size(MAX_PACKET, MAX_PACKET);
    // Persistent session — EMQX queues cmd/+ messages while device is offline.
    options.set_clean_session(false);
    // LWT: broker publishes 0x00 to presence/{device_id} on unexpected disconnect.
    options.set_last_will(rumqttc::LastWill::new(
        &presence_topic,
        [0x00u8],
        QoS::AtMostOnce,
        false,
    ));

    // TLS: explicit from claim response, or auto-detect by port (8883 = TLS).
    let use_tls = cfg.tls.unwrap_or(cfg.port == 8883);
    if use_tls {
        use rumqttc::tokio_rustls::rustls;
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        options.set_transport(rumqttc::Transport::tls_with_config(
            rumqttc::TlsConfiguration::Rustls(Arc::new(tls_config)),
        ));
        info!("MQTT TLS enabled");
    }

    let (client, mut eventloop) = AsyncClient::new(options, 64);

    // Poll the eventloop in a background task — rumqttc requires continuous polling
    // to process both outgoing publishes and incoming packets.
    // Unbounded so el_task never stops polling: a full channel here stalled
    // the eventloop, which stopped draining the request queue that
    // client.publish waits on. It carries only what `forwarded` lets through,
    // so it holds at most the broker's queued backlog.
    let (evt_tx, mut evt_rx) =
        tokio::sync::mpsc::unbounded_channel::<Result<Event, rumqttc::ConnectionError>>();
    let el_task = tokio::spawn(async move {
        loop {
            let result = eventloop.poll().await;
            let is_err = result.is_err();
            // Forward only what the loop acts on. Forwarding every publish's
            // Outgoing/PubAck events let a burst fill evt_tx while the loop
            // sat in client.publish, deadlocking both sides.
            if !forwarded(&result) {
                continue;
            }
            if evt_tx.send(result).is_err() {
                break;
            }
            if is_err {
                break;
            }
        }
    });

    info!(host = %cfg.host, port = cfg.port, tls = use_tls, client_id = %cfg.client_id, "connecting to MQTT...");

    let mut pending: HashMap<String, TunnelPrep> = HashMap::new();
    // The connection's status read; aborted when the connection ends.
    let mut _outcome_check: Option<AbortOnDrop> = None;

    loop {
        tokio::select! {
            result = evt_rx.recv() => {
                match result {
                    None => {
                        // el_task exited — connection dropped or send channel closed.
                        bail!("MQTT eventloop exited unexpectedly");
                    }
                    Some(Ok(Event::Incoming(Packet::ConnAck(_)))) => {
                        info!("MQTT connected");
                        client.subscribe(&cmd_topic, QoS::AtLeastOnce).await?;
                        // Publish online presence.
                        client
                            .publish(&presence_topic, QoS::AtMostOnce, false, [0x01u8])
                            .await?;
                        // Send device shadow: capabilities + config + runtime + tuf
                        // reported on every connect, with the cached trial. The
                        // status read runs on a task that queues what it finds
                        // after this shadow, so a slow avocadoctl cannot hold
                        // up commands or shutdown.
                        let (shadow, guard) = {
                            let (rat, runtime, state) =
                                (rat_available.clone(), runtime.clone(), outcome.clone());
                            connect_outcome(
                                outcome,
                                avocadoctl_bin,
                                outbox_tx.clone(),
                                move |trial| {
                                    build_shadow(
                                        rat.load(Ordering::Relaxed),
                                        keepalive_secs,
                                        root_version,
                                        runtime.as_ref(),
                                        cached_pending(&state).as_ref(),
                                        trial,
                                    )
                                },
                            )
                            .await
                        };
                        _outcome_check = Some(guard);
                        client
                            .publish(&event_topic, QoS::AtLeastOnce, false, shadow.to_string())
                            .await?;
                        info!(topic = %cmd_topic, "MQTT subscribed");
                    }
                    Some(Ok(Event::Incoming(Packet::Publish(publish)))) => {
                        let text = match std::str::from_utf8(&publish.payload) {
                            Ok(s) => s.to_string(),
                            Err(_) => {
                                warn!("received non-UTF8 MQTT payload, ignoring");
                                continue;
                            }
                        };
                        let replies = handle_server_message(
                            &text,
                            &mut pending,
                            &tunnel_cfg,
                            &active_tunnels,
                            &rat_available,
                            api_url,
                            &cfg.password,
                            tuf_url,
                            artifacts_url,
                            &runtime,
                            avocadoctl_socket,
                            avocadoctl_bin,
                            outbox_tx,
                            keepalive_secs,
                            outcome,
                            local_handler,
                        )
                        .await;
                        for reply in replies {
                            if let Err(e) = client
                                .publish(&event_topic, QoS::AtLeastOnce, false, reply)
                                .await
                            {
                                error!("failed to publish reply: {e}");
                            }
                        }
                    }
                    Some(Ok(Event::Incoming(Packet::Disconnect))) => {
                        info!("MQTT disconnected by broker");
                        el_task.abort();
                        return Ok(());
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        error!("MQTT connection error: {e}");
                        el_task.abort();
                        bail!("MQTT connection error: {e}");
                    }
                }
            }
            Some(event) = handler_events.recv() => {
                if let Err(e) = client
                    .publish(&event_topic, QoS::AtLeastOnce, false, event)
                    .await
                {
                    error!("failed to publish local handler event: {e}");
                    el_task.abort();
                    bail!("handler event publish failed: {e}");
                }
            }
            Some(queued) = outbox.recv() => {
                if let Err(e) = client
                    .publish(&event_topic, QoS::AtLeastOnce, false, queued)
                    .await
                {
                    error!("failed to publish outbox message: {e}");
                    el_task.abort();
                    bail!("outbox publish failed: {e}");
                }
            }
            _ = shutdown.changed() => {
                info!("graceful shutdown — draining outbox and disconnecting MQTT");
                // Drain tunnel_close notifications queued by shutdown_tunnels.
                while let Ok(msg) = outbox.try_recv() {
                    if let Err(e) = client
                        .publish(&event_topic, QoS::AtLeastOnce, false, msg)
                        .await
                    {
                        warn!("failed to flush outbox during shutdown: {e}");
                        break;
                    }
                }
                // Publish offline presence explicitly (clean disconnect won't trigger LWT).
                let _ = client
                    .publish(&presence_topic, QoS::AtMostOnce, false, [0x00u8])
                    .await;
                let _ = client.disconnect().await;
                el_task.abort();
                return Ok(());
            }
        }
    }
}

/// Eventloop results the connection loop acts on; everything else is dropped
/// in the eventloop task so it can never back up the channel.
fn forwarded(result: &Result<Event, rumqttc::ConnectionError>) -> bool {
    matches!(
        result,
        Err(_)
            | Ok(Event::Incoming(
                Packet::ConnAck(_) | Packet::Publish(_) | Packet::Disconnect
            ))
    )
}

/// Build a `tunnel_close` server notification for a tunnel.
///
/// The server route matches `%{"type" => "tunnel_close", "tunnel_id" => id}`
/// and uses the value for `Relay.get_tunnel(id)`, the same `tunnel_id` key
/// every other tunnel_* event uses. The value is the tunnel id, not the prn.
fn tunnel_close_msg(tunnel_id: &str) -> String {
    serde_json::json!({"type": "tunnel_close", "tunnel_id": tunnel_id}).to_string()
}

/// Close all active tunnels via rat and enqueue `tunnel_close` server
/// notifications into the outbox. Called during graceful shutdown before
/// signaling the MQTT loop to exit.
pub async fn shutdown_tunnels(
    active_tunnels: &ActiveTunnels,
    tunnel_cfg: &TunnelConfig,
    outbox: &tokio::sync::mpsc::UnboundedSender<String>,
) {
    // Drain the map atomically so the watchdog won't also try to close these.
    let tunnels: Vec<String> = {
        let mut map = active_tunnels.lock().unwrap();
        map.drain().map(|(id, _)| id).collect()
    };

    for tunnel_id in tunnels {
        info!(tunnel_id, "graceful shutdown — closing tunnel via rat");
        let req = serde_json::json!({"command": "close", "id": tunnel_id});
        match rat_call(tunnel_cfg, &req).await {
            Ok(_) => info!(tunnel_id, "graceful shutdown closed tunnel"),
            Err(e) => warn!(tunnel_id, "graceful shutdown rat close failed: {e:#}"),
        }
        // Queue server notification — MQTT loop drains these before closing.
        let msg = tunnel_close_msg(&tunnel_id);
        let _ = outbox.send(msg);
    }
}

/// Expiry watchdog — runs independently of the MQTT connection.
///
/// Every 30 seconds, checks the active tunnel map for any tunnels whose
/// `expires_at` has passed and closes them via rat. This is the fallback
/// for missed `tunnel_closed` messages due to flaky connections or reconnects.
pub async fn expiry_watchdog(
    active_tunnels: ActiveTunnels,
    tunnel_cfg: TunnelConfig,
    outbox: tokio::sync::mpsc::UnboundedSender<String>,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;

        let now = unix_now_secs();

        let expired: Vec<String> = {
            let map = active_tunnels.lock().unwrap();
            for (id, (exp, _)) in map.iter() {
                let remaining = (*exp).saturating_sub(now);
                info!(tunnel_id = %id, expiry_unix = exp, now, remaining_secs = remaining, "watchdog tick — active tunnel");
            }
            if map.is_empty() {
                info!(now, "watchdog tick — no active tunnels");
            }
            map.iter()
                .filter(|&(_, (exp, _))| *exp <= now)
                .map(|(id, _)| id.clone())
                .collect()
        };

        for tunnel_id in expired {
            warn!(tunnel_id, "tunnel TTL elapsed locally — closing interface");
            let req = serde_json::json!({"command": "close", "id": tunnel_id});
            match rat_call(&tunnel_cfg, &req).await {
                Ok(_) => info!(tunnel_id, "expiry watchdog closed tunnel"),
                Err(e) => warn!(tunnel_id, "expiry watchdog rat close failed: {e:#}"),
            }
            let msg = tunnel_close_msg(&tunnel_id);
            if outbox.send(msg).is_err() {
                warn!(
                    tunnel_id,
                    "expiry watchdog: outbox closed, server notification dropped"
                );
            }
            active_tunnels.lock().unwrap().remove(&tunnel_id);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_message(
    text: &str,
    pending: &mut HashMap<String, TunnelPrep>,
    cfg: &TunnelConfig,
    active_tunnels: &ActiveTunnels,
    rat_available: &Arc<AtomicBool>,
    _api_url: &str,
    jwt: &str,
    tuf_url: Option<&str>,
    artifacts_url: Option<&str>,
    _runtime: &Option<RuntimeConfig>,
    avocadoctl_socket: &str,
    avocadoctl_bin: &str,
    outbox_tx: &tokio::sync::mpsc::UnboundedSender<String>,
    keepalive_secs: u64,
    outcome: &SharedOutcome,
    local_handler: Option<&tokio::sync::mpsc::Sender<String>>,
) -> Vec<String> {
    let msg: serde_json::Value = match serde_json::from_str(text) {
        Ok(m) => m,
        Err(_) => return vec![],
    };

    // Integer type codes: minimal payload for cellular/metered devices.
    // type=0 → runtime update available. TUF and artifact URLs come from device
    // config (set during provisioning) — the API is not in the runtime fetch path.
    if msg["type"].as_u64() == Some(0) {
        match (tuf_url, artifacts_url) {
            (Some(tuf), Some(artifacts)) => {
                // A nudge carries no target — it just means "fetch whatever your
                // TUF repo now serves". Running two at once would duplicate the
                // download and race on the runtime directory and active symlink,
                // so a nudge mid-update queues one more pass instead.
                let Some(slot) = UPDATES.nudge() else {
                    info!("runtime update in progress — will check again after it");
                    return vec![];
                };

                info!(
                    tuf_url = tuf,
                    artifacts_url = artifacts,
                    "runtime update available — calling avocadoctl via varlink"
                );
                let tuf = tuf.to_string();
                let artifacts = artifacts.to_string();
                let jwt = jwt.to_string();
                let socket = avocadoctl_socket.to_string();
                let bin = avocadoctl_bin.to_string();
                let tx = outbox_tx.clone();
                let runtime_clone = _runtime.clone();
                let keepalive = keepalive_secs;
                let rat = rat_available.clone();
                let outcome = outcome.clone();
                tokio::spawn(UPDATES.drain(slot, move || {
                    let (socket, bin, tuf, jwt, artifacts) = (
                        socket.clone(),
                        bin.clone(),
                        tuf.clone(),
                        jwt.clone(),
                        artifacts.clone(),
                    );
                    let (tx, runtime_clone, rat) = (tx.clone(), runtime_clone.clone(), rat.clone());
                    let outcome = outcome.clone();
                    async move {
                    let Some(result) = UPDATES
                        .with_retry(|| {
                            varlink_add_from_url(&socket, &tuf, &jwt, Some(&artifacts))
                        })
                        .await
                    else {
                        return;
                    };
                    let event = update_result_event(&result);
                    match &result {
                        Ok(reply) => {
                            info!(
                                reboot_required = reply.reboot_required,
                                "runtime update applied successfully"
                            );
                            // Re-read root version and active runtime after update, send updated shadow
                            let new_rv = varlink_get_root_version(&socket).await;
                            let ticket = start_listing(&outcome);
                            let new_state = varlink_get_runtime_state(&socket).await;
                            if let Some(v) = new_rv {
                                info!(root_version = v, "re-read root version after update");
                            }
                            if let Some(rt) = new_state.as_ref().and_then(|st| st.active.as_ref()) {
                                info!(runtime_name = ?rt.name, runtime_version = ?rt.version, "re-read active runtime after update");
                            }
                            let trial = after_update(
                                &outcome,
                                &bin,
                                reply.reboot_required,
                                ticket,
                                new_state.as_ref(),
                            )
                            .await;
                            let shadow = build_shadow(
                                rat.load(Ordering::Relaxed),
                                keepalive,
                                new_rv,
                                new_state
                                    .as_ref()
                                    .and_then(|st| st.active.as_ref())
                                    .or(runtime_clone.as_ref()),
                                cached_pending(&outcome).as_ref(),
                                trial.as_ref(),
                            );
                            let _ = tx.send(shadow.to_string());
                        }
                        Err(e) => {
                            warn!("runtime update failed: {e}");
                        }
                    }
                    let _ = tx.send(event.to_string());
                    }
                }));
            }
            _ => warn!(
                "runtime update available but tuf_url/artifacts_url not set in config; \
                 add them to config.toml to enable runtime updates"
            ),
        }
        return vec![];
    }

    match msg["type"].as_str() {
        Some("tunnel_request") => {
            if !rat_available.load(Ordering::Relaxed) {
                warn!("received tunnel_request but rat is unavailable, sending nack");
                return vec![
                    serde_json::json!({
                        "type": "tunnel_nack",
                        "tunnel_id": msg["tunnel_id"],
                        "reason": "tunnels_not_supported"
                    })
                    .to_string(),
                ];
            }

            let tunnel_id = msg["tunnel_id"].as_str().unwrap_or("").to_string();
            let tunnel_prn = msg["tunnel_prn"].as_str().unwrap_or("").to_string();
            let expires_at = msg["expires_at"].as_str().unwrap_or("").to_string();
            info!(tunnel_id, "received tunnel_request");

            // A repeat (the server re-sends until the state moves) gets the same
            // answer. Preparing again would pick a new key and port that the
            // server, already past `requested`, would never learn.
            if let Some(prep) = pending.get(&tunnel_id) {
                info!(
                    tunnel_id,
                    "repeated tunnel_request; re-sending the same ack + configure"
                );
                return tunnel_ack_and_configure(&tunnel_id, prep, cfg);
            }

            match prepare_tunnel(&tunnel_id, cfg).await {
                Ok(prep) => {
                    let prep = TunnelPrep {
                        expires_at,
                        tunnel_prn,
                        ..prep
                    };
                    let replies = tunnel_ack_and_configure(&tunnel_id, &prep, cfg);
                    info!(tunnel_id, "sent tunnel_ack + tunnel_configure");
                    pending.insert(tunnel_id, prep);
                    replies
                }
                Err(e) => {
                    // Tell the server, or the tunnel sits at "requested"
                    // until it expires with no reason anywhere but here.
                    error!(tunnel_id, "failed to prepare tunnel: {e:#}");
                    vec![
                        serde_json::json!({
                            "type": "tunnel_nack",
                            "tunnel_id": tunnel_id,
                            "reason": format!("prepare_failed: {e:#}"),
                        })
                        .to_string(),
                    ]
                }
            }
        }

        Some("tunnel_established") => {
            if !rat_available.load(Ordering::Relaxed) {
                warn!("received tunnel_established but rat is unavailable, ignoring");
                return vec![];
            }

            let tunnel_id = msg["tunnel_id"].as_str().unwrap_or("").to_string();
            info!(tunnel_id, "tunnel_established received");

            let Some(prep) = pending.remove(&tunnel_id) else {
                warn!(tunnel_id, "got tunnel_established for unknown tunnel");
                return vec![];
            };

            let device_tunnel_ip = msg["device_tunnel_ip"].as_str().unwrap_or("");
            let server_public_key = msg["server_public_key"].as_str().unwrap_or("");
            let server_tunnel_ip = msg["server_tunnel_ip"].as_str().unwrap_or("");
            let relay_node_address = msg["relay_node_address"].as_str().unwrap_or("");
            let server_listen_port = msg["server_listen_port"].as_u64().unwrap_or(0) as u16;

            let ttl_secs = remaining_ttl_secs(&prep.expires_at);

            let open_req = serde_json::json!({
                "command": "open",
                "id": tunnel_id,
                "interface": {
                    "id": prep.iface_name,
                    "address": format!("{}/32", device_tunnel_ip),
                    "listen_port": prep.listen_port,
                    "private_key": prep.private_key,
                    "table": "auto"
                },
                "peer": {
                    "public_key": server_public_key,
                    "allowed_ips": [format!("{}/32", server_tunnel_ip)],
                    "endpoint": relay_node_address,
                    "endpoint_port": server_listen_port,
                    "persistent_keepalive": 25
                },
                "ttl_secs": ttl_secs,
            });

            if let Err(e) = rat_call(cfg, &open_req).await {
                error!(tunnel_id, "rat open failed: {e:#}");
            } else {
                info!(tunnel_id, iface = %prep.iface_name, "WireGuard interface up");
                let expiry = parse_expiry_unix(&prep.expires_at);
                info!(tunnel_id, expires_at = %prep.expires_at, expiry_unix = expiry, "tracking tunnel in watchdog map");
                active_tunnels
                    .lock()
                    .unwrap()
                    .insert(tunnel_id, (expiry, prep.tunnel_prn));
            }
            vec![]
        }

        Some("tunnel_closed") => {
            if !rat_available.load(Ordering::Relaxed) {
                warn!("received tunnel_closed but rat is unavailable, ignoring");
                return vec![];
            }

            let tunnel_id = msg["tunnel_id"].as_str().unwrap_or("").to_string();
            pending.remove(&tunnel_id);
            active_tunnels.lock().unwrap().remove(&tunnel_id);
            info!(tunnel_id, "tunnel_closed — tearing down interface");
            let req = serde_json::json!({"command": "close", "id": tunnel_id});
            if let Err(e) = rat_call(cfg, &req).await {
                warn!(tunnel_id, "rat close failed (may already be down): {e:#}");
            }
            vec![]
        }

        Some("tunnel_extended") => {
            if !rat_available.load(Ordering::Relaxed) {
                warn!("received tunnel_extended but rat is unavailable, ignoring");
                return vec![];
            }

            let tunnel_id = msg["tunnel_id"].as_str().unwrap_or("").to_string();
            let expires_at = msg["expires_at"].as_str().unwrap_or("");
            let secs = remaining_ttl_secs(expires_at);
            info!(tunnel_id, secs, "tunnel_extended");
            let expiry = parse_expiry_unix(expires_at);
            {
                let mut map = active_tunnels.lock().unwrap();
                let prn = map
                    .get(&tunnel_id)
                    .map(|(_, p)| p.clone())
                    .unwrap_or_default();
                map.insert(tunnel_id.clone(), (expiry, prn));
            }
            let req = serde_json::json!({"command": "extend", "id": tunnel_id, "secs": secs});
            if let Err(e) = rat_call(cfg, &req).await {
                warn!(tunnel_id, "rat extend failed: {e:#}");
            }
            vec![]
        }

        // Not ours: hand it to the local handler, if one is configured.
        Some(ty) => {
            if let Some(tx) = local_handler
                && tx.try_send(msg.to_string()).is_err()
            {
                warn!(ty, "local handler queue full or closed, message dropped");
            }
            vec![]
        }
        None => vec![],
    }
}

/// How long one varlink read from avocadoctl may take before it counts as
/// unavailable.
const VARLINK_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Run one varlink read, giving up after `VARLINK_READ_TIMEOUT`.
async fn bounded_read<T>(
    what: &str,
    read: impl std::future::Future<Output = Option<T>>,
) -> Option<T> {
    match tokio::time::timeout(VARLINK_READ_TIMEOUT, read).await {
        Ok(value) => value,
        Err(_) => {
            warn!("varlink {what}: avocadoctl did not answer in time");
            None
        }
    }
}

/// Query the device's root.json version via avocadoctl's varlink Show method.
///
/// Returns `Some(version)` if root.json exists, `None` if unavailable.
/// Best-effort — failures are logged but don't prevent startup.
pub async fn varlink_get_root_version(socket_addr: &str) -> Option<u64> {
    bounded_read("root version", read_root_version(socket_addr)).await
}

async fn read_root_version(socket_addr: &str) -> Option<u64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let path = socket_addr.strip_prefix("unix:").unwrap_or(socket_addr);

    let mut stream = match tokio::net::UnixStream::connect(path).await {
        Ok(s) => s,
        Err(e) => {
            warn!("varlink root version: failed to connect to {path}: {e}");
            return None;
        }
    };

    let request = serde_json::json!({
        "method": "org.avocado.RootAuthority.Show",
        "parameters": {}
    });
    let mut payload = serde_json::to_vec(&request).ok()?;
    payload.push(0u8);
    if stream.write_all(&payload).await.is_err() {
        return None;
    }
    let _ = stream.shutdown().await;

    let mut buf = Vec::new();
    if stream.read_to_end(&mut buf).await.is_err() {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let resp: serde_json::Value = serde_json::from_slice(&buf[..end]).ok()?;

    resp.get("parameters")
        .and_then(|p| p.get("authority"))
        .and_then(|a| a.get("version"))
        .and_then(|v| v.as_u64())
}

/// The runtimes avocadoctl reports: the running one (none on a device that has
/// not booted a runtime yet) and, when a reboot is waiting, the one it will
/// boot into.
pub struct RuntimeState {
    pub active: Option<RuntimeConfig>,
    pub pending: Option<RuntimeConfig>,
}

fn runtime_from_entry(entry: &serde_json::Value) -> RuntimeConfig {
    let id = entry.get("id").and_then(|v| v.as_str()).map(String::from);
    let runtime_info = entry.get("runtime");
    let name = runtime_info
        .and_then(|r| r.get("name"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let version = runtime_info
        .and_then(|r| r.get("version"))
        .and_then(|v| v.as_str())
        .map(String::from);
    RuntimeConfig { id, name, version }
}

/// Read the active and the pending-reboot runtime from a `Runtimes.List`
/// response. `None` when the response has no runtime list.
fn parse_runtime_listing(resp: &serde_json::Value) -> Option<RuntimeState> {
    let runtimes = resp
        .get("parameters")
        .and_then(|p| p.get("runtimes"))
        .and_then(|r| r.as_array())?;

    let flagged = |key: &str| {
        runtimes
            .iter()
            .find(|rt| rt.get(key).and_then(|a| a.as_bool()).unwrap_or(false))
            .map(runtime_from_entry)
    };

    Some(RuntimeState {
        active: flagged("active"),
        pending: flagged("pendingReboot"),
    })
}

/// Query the active and pending runtimes via avocadoctl's varlink List method.
///
/// Returns `None` if unavailable. Best-effort — failures are logged but don't
/// prevent startup.
pub async fn varlink_get_runtime_state(socket_addr: &str) -> Option<RuntimeState> {
    bounded_read("active runtime", read_runtime_state(socket_addr)).await
}

async fn read_runtime_state(socket_addr: &str) -> Option<RuntimeState> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let path = socket_addr.strip_prefix("unix:").unwrap_or(socket_addr);

    let mut stream = match tokio::net::UnixStream::connect(path).await {
        Ok(s) => s,
        Err(e) => {
            warn!("varlink active runtime: failed to connect to {path}: {e}");
            return None;
        }
    };

    let request = serde_json::json!({
        "method": "org.avocado.Runtimes.List",
        "parameters": {}
    });
    let mut payload = serde_json::to_vec(&request).ok()?;
    payload.push(0u8);
    if stream.write_all(&payload).await.is_err() {
        return None;
    }
    let _ = stream.shutdown().await;

    let mut buf = Vec::new();
    if stream.read_to_end(&mut buf).await.is_err() {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let resp: serde_json::Value = serde_json::from_slice(&buf[..end]).ok()?;

    parse_runtime_listing(&resp)
}

/// Build the device shadow. `runtime_*` always name the active runtime;
/// `pending_reboot` is added only while another runtime waits for a reboot,
/// and `trial` only while avocadoctl reports a runtime in its health trial.
pub fn build_shadow(
    tunnels: bool,
    keepalive_secs: u64,
    root_version: Option<u64>,
    active: Option<&RuntimeConfig>,
    pending: Option<&RuntimeConfig>,
    trial: Option<&Trial>,
) -> serde_json::Value {
    let mut shadow = serde_json::json!({
        "type": "shadow",
        "tunnels": tunnels,
        "keepalive_secs": keepalive_secs,
    });
    if let Some(v) = root_version {
        shadow["root_version"] = serde_json::json!(v);
    }
    if let Some(rt) = active {
        shadow["runtime_id"] = serde_json::json!(rt.id);
        shadow["runtime_name"] = serde_json::json!(rt.name);
        shadow["runtime_version"] = serde_json::json!(rt.version);
    }
    if let Some(rt) = pending {
        shadow["pending_reboot"] = serde_json::json!({
            "runtime_id": rt.id,
            "runtime_name": rt.name,
            "runtime_version": rt.version,
        });
    }
    if let Some(t) = trial {
        shadow["trial"] = serde_json::json!({
            "runtime_id": t.runtime_id,
            "update_id": t.update_id,
        });
        if let Some(id) = &t.deployment_id {
            shadow["trial"]["deployment_id"] = serde_json::json!(id);
        }
    }
    shadow
}

/// How long one `update status` run may take before it counts as failed.
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Run `<bin> --output json update status` and parse its output.
async fn read_status(bin: &str) -> Result<Status> {
    let run = tokio::process::Command::new(bin)
        .args(["--output", "json", "update", "status"])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(STATUS_TIMEOUT, run)
        .await
        .map_err(|_| anyhow::anyhow!("{bin} update status timed out"))?
        .map_err(|e| anyhow::anyhow!("cannot run {bin}: {e}"))?;
    if !output.status.success() {
        bail!(
            "{bin} update status exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    outcome::parse_status(&String::from_utf8_lossy(&output.stdout))
}

/// What one look at avocadoctl's update status found.
#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    /// The `update_outcome` event to publish, when one is due.
    pub event: Option<serde_json::Value>,
    /// The runtime in its health trial, for the shadow.
    pub trial: Option<Trial>,
    /// The check failed and the previous one had not: the caller logs it.
    pub newly_failed: bool,
}

/// Remembers the last published record and whether a failure was logged, so
/// a repeat publishes nothing and a persistent failure logs once.
#[derive(Debug, Default)]
pub struct OutcomeWatch {
    published: Option<Record>,
    failing: bool,
}

impl OutcomeWatch {
    /// The last check failed, so its `trial` of `None` means unknown.
    pub fn failing(&self) -> bool {
        self.failing
    }

    pub fn observe(&mut self, result: Result<Status>) -> Observation {
        match result {
            Err(_) => {
                let newly_failed = !self.failing;
                self.failing = true;
                Observation {
                    event: None,
                    trial: None,
                    newly_failed,
                }
            }
            Ok(status) => {
                self.failing = false;
                let event = status
                    .record
                    .as_ref()
                    .filter(|_| outcome::changed(&self.published, &status.record))
                    .map(Record::event);
                if event.is_some() {
                    self.published = status.record;
                }
                Observation {
                    event,
                    trial: status.trial,
                    newly_failed: false,
                }
            }
        }
    }
}

/// What the device last told Connect about its update outcome, shared by
/// every publisher so each change goes out exactly once. `trial` is the last
/// trial a read reported; an unreadable status leaves it alone, because
/// dropping `trial` from a shadow tells Connect the trial is over. `pending`
/// follows the same rule for the runtime that waits for a reboot.
#[derive(Debug, Default)]
pub struct OutcomeState {
    watch: OutcomeWatch,
    pub(crate) trial: Option<Trial>,
    /// The runtime that waits for a reboot, as of the newest readable listing
    /// or update reply. Its fields are empty when only a reply reported it.
    pending: Option<RuntimeConfig>,
    /// The ticket of the last listing started, and of the newest one noted.
    listings: u64,
    noted: u64,
}

/// What a check adds to what was already published.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Update {
    /// The new trial (`Some(None)` for "ended") when it differs from the
    /// cached one, so a shadow is due.
    pub trial: Option<Option<Trial>>,
    /// The `update_outcome` event to publish after that shadow.
    pub event: Option<serde_json::Value>,
}

impl OutcomeState {
    /// Fold in one check. A failed check proves nothing, so it changes nothing.
    pub fn apply(&mut self, seen: Observation, failed: bool) -> Update {
        if failed {
            return Update::default();
        }
        let trial = (seen.trial != self.trial).then(|| {
            self.trial = seen.trial.clone();
            seen.trial
        });
        Update {
            trial,
            event: seen.event,
        }
    }

    /// Note the runtime a listing shows waiting for a reboot, if any. An
    /// unreadable listing proves nothing, so it changes nothing, and neither
    /// does one asked for before the newest noted: it may predate an update.
    pub fn note_listing(&mut self, ticket: u64, listed: Option<&RuntimeState>) {
        if let Some(listed) = listed
            && ticket >= self.noted
        {
            self.noted = ticket;
            self.pending = listed.pending.clone();
        }
    }
}

/// The state shared by the connection, the rat probe, the update task and the
/// outcome loop. Locked only for the instant of a read or write, never across
/// a subprocess.
pub type SharedOutcome = Arc<Mutex<OutcomeState>>;

/// The trial in the cached state, for a shadow that must not run avocadoctl.
pub fn cached_trial(state: &SharedOutcome) -> Option<Trial> {
    state.lock().unwrap().trial.clone()
}

/// The ticket for a listing that is about to be read. Take it before the read:
/// it orders the answers by when they were asked for.
pub fn start_listing(state: &SharedOutcome) -> u64 {
    let mut state = state.lock().unwrap();
    state.listings += 1;
    state.listings
}

/// The runtime last known to wait for a reboot, for a shadow.
pub fn cached_pending(state: &SharedOutcome) -> Option<RuntimeConfig> {
    state.lock().unwrap().pending.clone()
}

/// True while a runtime waits for a reboot or is in its health trial, so
/// other traffic can give way to the update. Only locks, so it is cheap to
/// call often. It does not cover the apply itself, which is
/// `update_applying()`, or an update applied without conn since the last
/// connection.
#[cfg_attr(not(test), expect(dead_code, reason = "for the add-on sockets code"))]
pub fn update_hold(state: &SharedOutcome) -> bool {
    let state = state.lock().unwrap();
    state.pending.is_some() || state.trial.is_some()
}

/// Bring `state` up to date after conn applied an update, and return the
/// trial for the shadow. The reply's `reboot_required` counts even when the
/// listing, asked for with `ticket` after the reply, could not be read.
async fn after_update(
    state: &SharedOutcome,
    bin: &str,
    reboot_required: bool,
    ticket: u64,
    listed: Option<&RuntimeState>,
) -> Option<Trial> {
    {
        let mut state = state.lock().unwrap();
        state.note_listing(ticket, listed);
        if reboot_required {
            state.noted = state.noted.max(ticket);
            state.pending.get_or_insert(RuntimeConfig {
                id: None,
                name: None,
                version: None,
            });
        }
    }
    refresh_trial(state, bin).await
}

/// Read avocadoctl's update status and report what is new since the last
/// call on the shared watch, and whether the read failed. A failure is logged
/// the first time and never returned as an error, so it cannot end the
/// connection. The subprocess runs outside the lock; the caller applies the
/// observation with `OutcomeState::apply` and publishes the result.
pub async fn check_shared(state: &SharedOutcome, bin: &str) -> (Observation, bool) {
    let result = read_status(bin).await;
    let failure = result.as_ref().err().map(|e| e.to_string());
    let mut state = state.lock().unwrap();
    let seen = state.watch.observe(result);
    if let (true, Some(e)) = (seen.newly_failed, failure) {
        warn!("cannot read the update outcome: {e}");
    }
    (seen, state.watch.failing())
}

/// Re-read the trial into `state` and return it. A failed read keeps the
/// cached trial. The record is left for the outcome check to publish.
pub async fn refresh_trial(state: &SharedOutcome, bin: &str) -> Option<Trial> {
    let read = read_status(bin).await;
    let mut state = state.lock().unwrap();
    if let Ok(status) = read {
        state.trial = status.trial;
    }
    state.trial.clone()
}

/// Start a connection's outcome reporting without waiting on avocadoctl: the
/// returned shadow carries the cached trial and goes out first. The status
/// read runs on a task that queues a shadow, if the trial turned out
/// different, then the `update_outcome` event on `tx`, and ends with the guard.
/// `shadow` may lock `state`, so it is never called with the lock held.
pub async fn connect_outcome(
    state: &SharedOutcome,
    bin: &str,
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    shadow: impl Fn(Option<&Trial>) -> serde_json::Value + Send + 'static,
) -> (serde_json::Value, AbortOnDrop) {
    // A new connection publishes the current record again; the trial is kept.
    let trial = {
        let mut state = state.lock().unwrap();
        state.watch = OutcomeWatch::default();
        state.trial.clone()
    };
    let first = shadow(trial.as_ref());
    let (state, bin) = (state.clone(), bin.to_string());
    let task = tokio::spawn(async move {
        let (seen, failed) = check_shared(&state, &bin).await;
        let update = state.lock().unwrap().apply(seen, failed);
        if let Some(trial) = update.trial
            && tx.send(shadow(trial.as_ref()).to_string()).is_err()
        {
            return;
        }
        if let Some(event) = update.event {
            let _ = tx.send(event.to_string());
        }
    });
    (first, AbortOnDrop(task))
}

/// Call avocadoctl's varlink AddFromUrl over the Unix socket.
///
/// The varlink wire protocol: send a NUL-terminated JSON request, read a
/// NUL-terminated JSON response.  The socket address uses the `unix:` prefix
/// (e.g. `unix:/run/avocado/avocadoctl.sock`).
async fn varlink_add_from_url(
    socket_addr: &str,
    url: &str,
    auth_token: &str,
    artifacts_url: Option<&str>,
) -> anyhow::Result<AddReply> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let path = socket_addr.strip_prefix("unix:").unwrap_or(socket_addr);

    let mut stream = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|e| anyhow::anyhow!("failed to connect to avocadoctl socket {path}: {e}"))?;

    let mut params = serde_json::json!({ "url": url, "authToken": auth_token });
    if let Some(art_url) = artifacts_url {
        params["artifactsUrl"] = serde_json::json!(art_url);
    }
    let request = serde_json::json!({
        "method": "org.avocado.Runtimes.AddFromUrl",
        "parameters": params
    });
    let mut payload = serde_json::to_vec(&request)?;
    payload.push(0u8); // varlink message delimiter
    stream.write_all(&payload).await?;
    stream.shutdown().await?;

    // Read response (NUL-terminated)
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let resp: serde_json::Value = serde_json::from_slice(&buf[..end])
        .map_err(|e| anyhow::anyhow!("invalid varlink response: {e}"))?;

    parse_add_reply(&resp)
}

/// What avocadoctl said about a successful AddFromUrl.
#[derive(Debug, PartialEq, Eq)]
struct AddReply {
    /// The update needs a reboot to take effect, whichever the reboot setting is.
    reboot_required: bool,
}

/// Read an AddFromUrl varlink reply. A missing or non-boolean `rebootRequired`
/// (an older avocadoctl) means false. A `RebootPending` or `RuntimeRejected`
/// error keeps its name at the start of the text so Connect can recognise it.
fn parse_add_reply(resp: &serde_json::Value) -> anyhow::Result<AddReply> {
    if let Some(err) = resp.get("error") {
        let name = err.as_str().unwrap_or("error");
        if name.ends_with("RebootPending") {
            let runtime = resp["parameters"]["runtime"].as_str().unwrap_or("");
            anyhow::bail!("RebootPending: {runtime}");
        }
        if name.ends_with("RuntimeRejected") {
            let runtime = resp["parameters"]["runtime"].as_str().unwrap_or("");
            anyhow::bail!("RuntimeRejected: {runtime}");
        }
        let reason = resp["parameters"]["reason"]
            .as_str()
            .unwrap_or("unknown error");
        anyhow::bail!("{}: {}", name, reason);
    }
    let reboot_required = resp["parameters"]["rebootRequired"]
        .as_bool()
        .unwrap_or(false);
    Ok(AddReply { reboot_required })
}

/// The `update_result` event for an AddFromUrl outcome. `reboot_required` is
/// present only when true, so Connect sees no new field from an older device.
fn update_result_event(result: &anyhow::Result<AddReply>) -> serde_json::Value {
    match result {
        Ok(reply) => {
            let mut event = serde_json::json!({"type": "update_result", "success": true});
            if reply.reboot_required {
                event["reboot_required"] = serde_json::json!(true);
            }
            event
        }
        Err(e) => {
            serde_json::json!({"type": "update_result", "success": false, "error": e.to_string()})
        }
    }
}

/// Call rat over Unix socket, return the response JSON.
/// Send one request to `rat`, giving up after `rat_timeout_secs`.
async fn rat_call(cfg: &TunnelConfig, request: &serde_json::Value) -> Result<serde_json::Value> {
    let limit = Duration::from_secs(cfg.rat_timeout_secs);
    tokio::time::timeout(limit, rat_exchange(&cfg.rat_socket_path, request))
        .await
        .map_err(|_| anyhow::anyhow!("rat did not answer within {limit:?}"))?
}

async fn rat_exchange(socket_path: &str, request: &serde_json::Value) -> Result<serde_json::Value> {
    let stream = UnixStream::connect(socket_path).await?;
    let (reader, mut writer) = stream.into_split();
    let mut payload = serde_json::to_string(request)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.shutdown().await?;

    let mut lines = BufReader::new(reader).lines();
    let line = lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow::anyhow!("rat returned no response"))?;
    let resp: serde_json::Value = serde_json::from_str(&line)?;
    if resp["ok"].as_bool() != Some(true) {
        bail!("rat error: {}", resp["error"].as_str().unwrap_or("unknown"));
    }
    Ok(resp)
}

/// Prepare a tunnel: find an available UDP port, generate a WireGuard keypair.
async fn prepare_tunnel(tunnel_id: &str, cfg: &TunnelConfig) -> Result<TunnelPrep> {
    let lo = cfg.wg_port_lo.unwrap_or(DEVICE_PORT_LO);
    let hi = cfg.wg_port_hi.unwrap_or(DEVICE_PORT_HI);
    let req = serde_json::json!({
        "command": "find_port",
        "lo": lo,
        "hi": hi,
    });
    let resp = rat_call(cfg, &req).await?;
    let listen_port = resp["data"]["port"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("rat find_port returned no port"))?
        as u16;

    let private_key = generate_wg_private_key();

    let stripped: String = tunnel_id.chars().filter(|c| *c != '-').collect();
    let suffix = if stripped.len() >= 12 {
        stripped[stripped.len() - 12..].to_string()
    } else {
        stripped
    };
    let iface_name = format!("avo{suffix}");

    Ok(TunnelPrep {
        private_key,
        listen_port,
        iface_name,
        expires_at: String::new(),
        tunnel_prn: String::new(),
    })
}

fn generate_wg_private_key() -> String {
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn derive_public_key(private_key: &str) -> Result<String> {
    use base64::Engine;
    use x25519_dalek::{PublicKey, StaticSecret};
    let bytes = base64::engine::general_purpose::STANDARD.decode(private_key.trim())?;
    let secret: StaticSecret = StaticSecret::from(
        <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| anyhow::anyhow!("private key must be 32 bytes"))?,
    );
    let public: PublicKey = PublicKey::from(&secret);
    Ok(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()))
}

fn outbound_ip() -> String {
    use std::net::UdpSocket;
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return "0.0.0.0".to_string();
    };
    let _ = socket.connect("8.8.8.8:80");
    socket
        .local_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "0.0.0.0".to_string())
}

fn remaining_ttl_secs(expires_at: &str) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(expires_at) {
        let exp = dt.timestamp() as u64;
        if exp > now + 60 {
            return exp - now;
        }
    }
    3600
}

fn parse_expiry_unix(expires_at: &str) -> u64 {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(expires_at) {
        return dt.timestamp().max(0) as u64;
    }
    unix_now_secs() + 3600
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_hung_rat_times_out() {
        let dir = std::env::temp_dir().join(format!("conn-rat-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("rat.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        // Accept and hold the connection without ever answering.
        let _hold = tokio::spawn(async move {
            let (_conn, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await
        });
        let cfg = TunnelConfig {
            rat_socket_path: sock.to_string_lossy().into(),
            rat_timeout_secs: 1,
            ..Default::default()
        };
        let err = rat_call(&cfg, &serde_json::json!({"op": "x"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not answer"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn handle(text: &str, lh: Option<&tokio::sync::mpsc::Sender<String>>) -> Vec<String> {
        let (out_tx, _out_rx) = tokio::sync::mpsc::unbounded_channel();
        handle_server_message(
            text,
            &mut HashMap::new(),
            &crate::config::TunnelConfig::default(),
            &Arc::new(Mutex::new(HashMap::new())),
            &Arc::new(AtomicBool::new(false)),
            "",
            "",
            None,
            None,
            &None,
            "/nonexistent.sock",
            "/nonexistent-avocadoctl",
            &out_tx,
            30,
            &SharedOutcome::default(),
            lh,
        )
        .await
    }

    /// An avocadoctl socket that answers the first `failures` AddFromUrl calls
    /// with a fetch error and everything after with an empty success.
    fn fake_avocadoctl(
        name: &str,
        failures: usize,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = std::env::temp_dir().join(format!("conn-{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let adds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = adds.clone();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                conn.read_to_end(&mut request).await.unwrap();
                let is_add = String::from_utf8_lossy(&request).contains("AddFromUrl");
                let reply: &[u8] = if is_add && seen.fetch_add(1, Ordering::SeqCst) < failures {
                    b"{\"error\":\"org.avocado.Runtimes.UpdateFailed\",\"parameters\":{\"reason\":\"Failed to fetch https://tuf.invalid/metadata/timestamp.json: io: failed to lookup address information\"}}\0"
                } else {
                    b"{\"parameters\":{}}\0"
                };
                conn.write_all(reply).await.unwrap();
            }
        });
        (sock.to_string_lossy().into(), adds)
    }

    #[tokio::test(start_paused = true)]
    async fn one_nudge_recovers_from_a_failed_fetch() {
        let (sock, adds) = fake_avocadoctl("retry", 1);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
        handle_server_message(
            r#"{"type":0}"#,
            &mut HashMap::new(),
            &crate::config::TunnelConfig::default(),
            &Arc::new(Mutex::new(HashMap::new())),
            &Arc::new(AtomicBool::new(false)),
            "",
            "",
            Some("https://tuf.invalid/"),
            Some("https://artifacts.invalid/"),
            &None,
            &sock,
            "/nonexistent-avocadoctl",
            &out_tx,
            30,
            &SharedOutcome::default(),
            None,
        )
        .await;

        let results = loop {
            let event: serde_json::Value =
                serde_json::from_str(&out_rx.recv().await.unwrap()).unwrap();
            if event["type"] == "update_result" {
                break event;
            }
        };

        assert_eq!(results["success"], true, "{results}");
        assert_eq!(adds.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_that_keeps_failing_is_given_up_after_the_last_delay() {
        let attempts = std::cell::Cell::new(0);
        let started = tokio::time::Instant::now();
        let result = gate()
            .with_retry(|| {
                attempts.set(attempts.get() + 1);
                async { Err::<(), _>(anyhow::anyhow!("UpdateFailed: Failed to fetch u: no route")) }
            })
            .await;
        assert_eq!(
            result.unwrap().unwrap_err().to_string(),
            "UpdateFailed: Failed to fetch u: no route"
        );
        assert_eq!(attempts.get(), 5);
        assert_eq!(started.elapsed().as_secs(), 30 + 60 + 120 + 300);
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_failed_fetch_is_retried() {
        for refusal in [
            "UpdateFailed: Hash mismatch for x.raw: expected a, got b",
            "RuntimeRejected: R2",
            "RebootPending: rt-9",
            "org.avocado.Runtimes.UpdateFailed: OS update failed: runtime r1 is in its health trial",
        ] {
            let attempts = std::cell::Cell::new(0);
            gate()
                .with_retry(|| {
                    attempts.set(attempts.get() + 1);
                    async move { Err::<(), _>(anyhow::anyhow!(refusal)) }
                })
                .await;
            assert_eq!(attempts.get(), 1, "{refusal}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_nudge_ends_the_wait_so_the_next_pass_runs_at_once() {
        let gate = gate();
        let started = tokio::time::Instant::now();
        let (result, ()) = tokio::join!(
            gate.with_retry(|| async { Err::<(), _>(anyhow::anyhow!("Failed to fetch u: x")) }),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                gate.nudge();
            }
        );
        assert!(result.is_none());
        assert_eq!(started.elapsed().as_secs(), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn the_retry_wait_is_not_applying_but_keeps_the_slot() {
        let gate = gate();
        let slot = gate.nudge().unwrap();
        let attempts = &std::cell::Cell::new(0);
        tokio::join!(
            gate.drain(slot, || async move {
                gate.with_retry(|| {
                    attempts.set(attempts.get() + 1);
                    let first = attempts.get() == 1;
                    async move {
                        assert!(gate.applying(), "an attempt is applying");
                        if first {
                            anyhow::bail!("Failed to fetch u: x");
                        }
                        Ok(())
                    }
                })
                .await;
                assert!(gate.applying(), "the pass still records the result");
            }),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                assert!(!gate.applying(), "the wait is not applying");
                assert!(gate.claim().is_none(), "the slot stays taken");
            }
        );
        assert_eq!(attempts.get(), 2);
        assert!(!gate.applying(), "nothing runs after the drain");
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_arriving_in_the_wait_is_applying_at_once() {
        let gate = gate();
        let slot = gate.nudge().unwrap();
        let attempts = &std::cell::Cell::new(0);
        let started = tokio::time::Instant::now();
        tokio::join!(
            gate.drain(slot, || async move {
                gate.with_retry(|| {
                    attempts.set(attempts.get() + 1);
                    let first = attempts.get() == 1;
                    async move {
                        assert!(gate.applying(), "attempt {}", attempts.get());
                        if first {
                            anyhow::bail!("Failed to fetch u: x");
                        }
                        Ok(())
                    }
                })
                .await;
            }),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                assert!(gate.nudge().is_none(), "no second update beside the first");
            }
        );
        assert_eq!(attempts.get(), 2);
        assert_eq!(started.elapsed().as_secs(), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_nudge_already_served_does_not_skip_the_wait() {
        let gate = gate();
        // What drain does for a nudge: record it, then take it for this pass.
        drop(gate.nudge());
        gate.requested.store(false, Ordering::SeqCst);
        let attempts = std::cell::Cell::new(0);
        let started = tokio::time::Instant::now();
        gate.with_retry(|| {
            attempts.set(attempts.get() + 1);
            let first = attempts.get() == 1;
            async move {
                if first {
                    anyhow::bail!("Failed to fetch u: x");
                }
                Ok(())
            }
        })
        .await;
        assert_eq!(started.elapsed().as_secs(), 30);
    }

    #[tokio::test]
    async fn unknown_types_go_to_the_local_handler_only_when_configured() {
        let msg = r#"{"type":"something_else","id":"1"}"#;
        // Unconfigured: ignored exactly as before the local handler existed.
        assert!(handle(msg, None).await.is_empty());

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        assert!(handle(msg, Some(&tx)).await.is_empty());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rx.try_recv().unwrap()).unwrap(),
            serde_json::from_str::<serde_json::Value>(msg).unwrap()
        );
        // Untyped messages are never forwarded.
        assert!(handle(r#"{"id":"2"}"#, Some(&tx)).await.is_empty());
        assert!(rx.try_recv().is_err());
        // Pretty-printed JSON still reaches the handler as one line.
        handle("{\n  \"type\": \"x\",\n  \"id\": \"3\"\n}", Some(&tx)).await;
        let fwd = rx.try_recv().unwrap();
        assert!(!fwd.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&fwd).unwrap()["id"],
            "3"
        );
    }

    #[tokio::test]
    async fn a_repeated_tunnel_request_gets_the_same_answer() {
        // rat is unreachable, so preparing again would nack: a repeat must be
        // answered from the pending entry, with the same key and port.
        let cfg = crate::config::TunnelConfig {
            rat_socket_path: "/nonexistent/rat.sock".into(),
            rat_timeout_secs: 1,
            ..Default::default()
        };
        let key = generate_wg_private_key();
        let mut pending = HashMap::new();
        pending.insert(
            "t1".to_string(),
            TunnelPrep {
                private_key: key.clone(),
                listen_port: 51000,
                iface_name: "avot1".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
                tunnel_prn: String::new(),
            },
        );
        let (out_tx, _out_rx) = tokio::sync::mpsc::unbounded_channel();
        let replies = handle_server_message(
            r#"{"type":"tunnel_request","tunnel_id":"t1","expires_at":"2030-01-01T00:00:00Z"}"#,
            &mut pending,
            &cfg,
            &Arc::new(Mutex::new(HashMap::new())),
            &Arc::new(AtomicBool::new(true)),
            "",
            "",
            None,
            None,
            &None,
            "/nonexistent.sock",
            "/nonexistent-avocadoctl",
            &out_tx,
            30,
            &SharedOutcome::default(),
            None,
        )
        .await;
        assert_eq!(replies.len(), 2, "{replies:?}");
        let configure: serde_json::Value = serde_json::from_str(&replies[1]).unwrap();
        assert_eq!(configure["type"], "tunnel_configure");
        assert_eq!(configure["device_endpoint_port"], 51000);
        assert_eq!(
            configure["device_public_key"],
            derive_public_key(&key).unwrap()
        );
        assert!(pending.contains_key("t1"));
    }

    #[test]
    fn derive_public_key_matches_rfc7748_vector() {
        // RFC 7748 section 6.1, Alice's key pair.
        use base64::Engine;
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let b64 = |b: Vec<u8>| base64::engine::general_purpose::STANDARD.encode(b);
        let private = b64(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let public = b64(hex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ));
        assert_eq!(derive_public_key(&private).unwrap(), public);
    }

    #[tokio::test]
    async fn a_tunnel_that_cannot_be_prepared_is_nacked() {
        // rat answered the probe, but the request itself fails (here: no socket).
        let cfg = crate::config::TunnelConfig {
            rat_socket_path: "/nonexistent/rat.sock".into(),
            rat_timeout_secs: 1,
            ..Default::default()
        };
        let (out_tx, _out_rx) = tokio::sync::mpsc::unbounded_channel();
        let replies = handle_server_message(
            r#"{"type":"tunnel_request","tunnel_id":"t1","expires_at":"2030-01-01T00:00:00Z"}"#,
            &mut HashMap::new(),
            &cfg,
            &Arc::new(Mutex::new(HashMap::new())),
            &Arc::new(AtomicBool::new(true)),
            "",
            "",
            None,
            None,
            &None,
            "/nonexistent.sock",
            "/nonexistent-avocadoctl",
            &out_tx,
            30,
            &SharedOutcome::default(),
            None,
        )
        .await;
        assert_eq!(replies.len(), 1);
        let nack: serde_json::Value = serde_json::from_str(&replies[0]).unwrap();
        assert_eq!(nack["type"], "tunnel_nack");
        assert_eq!(nack["tunnel_id"], "t1");
        assert!(
            nack["reason"]
                .as_str()
                .unwrap()
                .starts_with("prepare_failed")
        );
    }

    #[test]
    fn eventloop_forwards_only_what_the_loop_acts_on() {
        use rumqttc::{ConnAck, ConnectReturnCode, Outgoing, PubAck, Publish};
        let ack = ConnAck {
            session_present: false,
            code: ConnectReturnCode::Success,
        };
        assert!(forwarded(&Ok(Event::Incoming(Packet::ConnAck(ack)))));
        let p = Publish::new("cmd/x", QoS::AtLeastOnce, "{}");
        assert!(forwarded(&Ok(Event::Incoming(Packet::Publish(p)))));
        assert!(forwarded(&Ok(Event::Incoming(Packet::Disconnect))));
        assert!(forwarded(&Err(rumqttc::ConnectionError::RequestsDone)));
        // The per-publish chatter that used to fill the channel is dropped.
        assert!(!forwarded(&Ok(Event::Outgoing(Outgoing::Publish(1)))));
        assert!(!forwarded(&Ok(Event::Incoming(Packet::PubAck(
            PubAck::new(1)
        )))));
        assert!(!forwarded(&Ok(Event::Incoming(Packet::PingResp))));
    }

    fn gate() -> &'static UpdateGate {
        Box::leak(Box::new(UpdateGate::new()))
    }

    #[test]
    fn update_slot_admits_one_holder_and_survives_a_panic() {
        let gate = gate();
        let first = gate.claim();
        assert!(first.is_some(), "first nudge should take the slot");
        // Rejected claims must not release the held slot.
        assert!(gate.claim().is_none());
        assert!(gate.claim().is_none());
        drop(first);
        assert!(gate.claim().is_some(), "reusable once the update finishes");

        let panicked = std::panic::catch_unwind(|| {
            let _slot = gate.claim().expect("slot should be free");
            panic!("update blew up");
        });
        assert!(panicked.is_err());
        assert!(gate.claim().is_some(), "a panic must not leak the slot");
    }

    #[tokio::test]
    async fn a_nudge_during_an_update_runs_one_more_pass() {
        let gate = gate();
        let passes = std::cell::Cell::new(0);
        let slot = gate.nudge().unwrap();
        gate.drain(slot, || {
            passes.set(passes.get() + 1);
            if passes.get() == 1 {
                // Two nudges mid-pass: both queue, together buying one pass.
                assert!(gate.nudge().is_none());
                assert!(gate.nudge().is_none());
            }
            async {}
        })
        .await;
        assert_eq!(passes.get(), 2);
        assert!(gate.claim().is_some(), "slot released after draining");
    }

    #[test]
    fn parse_expiry_unix_returns_correct_timestamp() {
        let ts = parse_expiry_unix("2030-01-01T00:00:00Z");
        assert_eq!(ts, 1_893_456_000);
    }

    #[test]
    fn parse_expiry_unix_handles_offset_timestamps() {
        let ts = parse_expiry_unix("2030-01-01T01:00:00+01:00");
        assert_eq!(ts, 1_893_456_000);
    }

    #[test]
    fn parse_expiry_unix_falls_back_on_invalid_input() {
        let before = unix_now_secs();
        let ts = parse_expiry_unix("not-a-date");
        let after = unix_now_secs();
        assert!(ts >= before + 3600);
        assert!(ts <= after + 3600 + 2);
    }

    #[test]
    fn parse_expiry_unix_falls_back_on_empty_string() {
        let before = unix_now_secs();
        let ts = parse_expiry_unix("");
        let after = unix_now_secs();
        assert!(ts >= before + 3600);
        assert!(ts <= after + 3600 + 2);
    }

    #[test]
    fn parse_expiry_unix_clamps_past_timestamps_to_zero() {
        let ts = parse_expiry_unix("1970-01-01T00:00:00Z");
        assert_eq!(ts, 0);
    }

    #[test]
    fn remaining_ttl_secs_returns_fallback_for_invalid_input() {
        assert_eq!(remaining_ttl_secs("bad-date"), 3600);
    }

    #[test]
    fn remaining_ttl_secs_returns_fallback_for_expired_timestamp() {
        assert_eq!(remaining_ttl_secs("2020-01-01T00:00:00Z"), 3600);
    }

    #[test]
    fn remaining_ttl_secs_returns_seconds_for_future_timestamp() {
        let two_hours = unix_now_secs() + 7200;
        let ts_str = chrono::DateTime::from_timestamp(two_hours as i64, 0)
            .unwrap()
            .to_rfc3339();
        let secs = remaining_ttl_secs(&ts_str);
        assert!(secs > 7190 && secs <= 7200, "expected ~7200, got {secs}");
    }

    #[test]
    fn tunnel_close_msg_uses_tunnel_id_key() {
        // The server route matches `%{"type" => "tunnel_close", "tunnel_id" => id}`
        // and uses the value for `Relay.get_tunnel(id)`. A message keyed on
        // `tunnel_prn` falls through to the catch-all and the tunnel is never
        // closed server-side. Every other tunnel_* event keys on `tunnel_id`.
        let msg: serde_json::Value =
            serde_json::from_str(&tunnel_close_msg("tunnel-abc123")).unwrap();
        assert_eq!(msg["type"], "tunnel_close");
        assert_eq!(msg["tunnel_id"], "tunnel-abc123");
        assert!(
            msg.get("tunnel_prn").is_none(),
            "server does not read tunnel_prn; it must not be the lookup key"
        );
    }

    #[test]
    fn add_reply_reads_reboot_required_true() {
        let resp = serde_json::json!({"parameters": {"rebootRequired": true}});
        assert_eq!(
            parse_add_reply(&resp).unwrap(),
            AddReply {
                reboot_required: true
            }
        );
    }

    #[test]
    fn add_reply_without_the_field_means_no_reboot() {
        let resp = serde_json::json!({"parameters": {}});
        assert!(!parse_add_reply(&resp).unwrap().reboot_required);
        let bare = serde_json::json!({});
        assert!(!parse_add_reply(&bare).unwrap().reboot_required);
    }

    #[test]
    fn add_reply_non_boolean_field_means_no_reboot() {
        for v in [
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!(null),
        ] {
            let resp = serde_json::json!({"parameters": {"rebootRequired": v}});
            assert!(!parse_add_reply(&resp).unwrap().reboot_required);
        }
    }

    #[test]
    fn add_reply_reboot_pending_error_starts_with_the_name_and_carries_the_runtime() {
        let resp = serde_json::json!({
            "error": "org.avocado.Runtimes.RebootPending",
            "parameters": {"runtime": "rt-123"}
        });
        let err = parse_add_reply(&resp).unwrap_err();
        assert_eq!(err.to_string(), "RebootPending: rt-123");
    }

    #[test]
    fn add_reply_reboot_pending_error_without_runtime_has_empty_id() {
        let resp = serde_json::json!({"error": "org.avocado.Runtimes.RebootPending"});
        let err = parse_add_reply(&resp).unwrap_err();
        assert_eq!(err.to_string(), "RebootPending: ");
    }

    #[test]
    fn add_reply_unrelated_error_keeps_its_text() {
        let resp = serde_json::json!({
            "error": "org.avocado.Runtimes.RuntimeNotFound",
            "parameters": {"reason": "no such runtime"}
        });
        let err = parse_add_reply(&resp).unwrap_err();
        assert_eq!(
            err.to_string(),
            "org.avocado.Runtimes.RuntimeNotFound: no such runtime"
        );
        let no_reason = serde_json::json!({"error": "org.avocado.Runtimes.Boom"});
        assert_eq!(
            parse_add_reply(&no_reason).unwrap_err().to_string(),
            "org.avocado.Runtimes.Boom: unknown error"
        );
    }

    #[test]
    fn add_reply_event_for_an_applied_update_has_no_reboot_field() {
        let ev = update_result_event(&Ok(AddReply {
            reboot_required: false,
        }));
        assert_eq!(
            ev,
            serde_json::json!({"type": "update_result", "success": true})
        );
    }

    #[test]
    fn add_reply_event_for_a_deferred_reboot_is_a_success_with_the_flag() {
        let ev = update_result_event(&Ok(AddReply {
            reboot_required: true,
        }));
        assert_eq!(
            ev,
            serde_json::json!({"type": "update_result", "success": true, "reboot_required": true})
        );
    }

    #[test]
    fn add_reply_event_for_reboot_pending_is_a_failure_starting_with_the_name() {
        let resp = serde_json::json!({
            "error": "org.avocado.Runtimes.RebootPending",
            "parameters": {"runtime": "rt-9"}
        });
        let ev = update_result_event(&parse_add_reply(&resp));
        assert_eq!(
            ev,
            serde_json::json!({"type": "update_result", "success": false, "error": "RebootPending: rt-9"})
        );
    }
    fn rt(id: &str, name: &str, version: &str) -> RuntimeConfig {
        RuntimeConfig {
            id: Some(id.into()),
            name: Some(name.into()),
            version: Some(version.into()),
        }
    }

    fn listing(pending_on: Option<&str>) -> serde_json::Value {
        let entry = |id: &str, ver: &str, active: bool| {
            let mut e = serde_json::json!({
                "id": id,
                "active": active,
                "runtime": {"name": "app", "version": ver},
            });
            if pending_on == Some(id) {
                e["pendingReboot"] = serde_json::json!(true);
            }
            e
        };
        serde_json::json!({"parameters": {"runtimes": [
            entry("old", "1.0.0", true),
            entry("new", "2.0.0", false),
        ]}})
    }

    #[test]
    fn shadow_names_the_pending_runtime_next_to_the_active_one() {
        let (a, p) = (rt("old", "app", "1.0.0"), rt("new", "app", "2.0.0"));
        let s = build_shadow(true, 30, Some(3), Some(&a), Some(&p), None);
        assert_eq!(
            s["pending_reboot"],
            serde_json::json!({
                "runtime_id": "new", "runtime_name": "app", "runtime_version": "2.0.0"
            })
        );
    }

    #[test]
    fn shadow_has_no_pending_reboot_key_when_nothing_is_pending() {
        let a = rt("old", "app", "1.0.0");
        let s = build_shadow(true, 30, None, Some(&a), None, None);
        assert!(s.as_object().unwrap().get("pending_reboot").is_none());
    }

    #[test]
    fn shadow_active_fields_are_identical_with_and_without_a_pending_runtime() {
        let (a, p) = (rt("old", "app", "1.0.0"), rt("new", "app", "2.0.0"));
        let with = build_shadow(true, 30, Some(3), Some(&a), Some(&p), None);
        let without = build_shadow(true, 30, Some(3), Some(&a), None, None);
        for k in ["runtime_id", "runtime_name", "runtime_version"] {
            assert_eq!(with[k], without[k]);
        }
        assert_eq!(with["runtime_id"], "old");
        assert_eq!(with["runtime_version"], "1.0.0");
    }

    #[test]
    fn shadow_listing_with_pendingreboot_yields_active_and_pending() {
        let st = parse_runtime_listing(&listing(Some("new"))).unwrap();
        assert_eq!(st.active.unwrap().id.as_deref(), Some("old"));
        let p = st.pending.unwrap();
        assert_eq!(p.id.as_deref(), Some("new"));
        assert_eq!(p.version.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn shadow_listing_with_only_a_pending_entry_yields_pending_and_no_active() {
        let resp = serde_json::json!({"parameters": {"runtimes": [{
            "id": "new",
            "active": false,
            "pendingReboot": true,
            "runtime": {"name": "app", "version": "2.0.0"},
        }]}});
        let st = parse_runtime_listing(&resp).unwrap();
        assert!(st.active.is_none());
        assert_eq!(st.pending.unwrap().id.as_deref(), Some("new"));
    }

    #[test]
    fn shadow_with_only_a_pending_runtime_keeps_pending_and_falls_back_to_config() {
        let resp = serde_json::json!({"parameters": {"runtimes": [{
            "id": "new",
            "active": false,
            "pendingReboot": true,
            "runtime": {"name": "app", "version": "2.0.0"},
        }]}});
        let st = parse_runtime_listing(&resp);
        let cfg = rt("cfg", "app", "0.9.0");
        let s = build_shadow(
            true,
            30,
            None,
            st.as_ref().and_then(|s| s.active.as_ref()).or(Some(&cfg)),
            st.as_ref().and_then(|s| s.pending.as_ref()),
            None,
        );
        assert_eq!(
            s["pending_reboot"],
            serde_json::json!({
                "runtime_id": "new", "runtime_name": "app", "runtime_version": "2.0.0"
            })
        );
        assert_eq!(s["runtime_id"], "cfg");
        assert_eq!(s["runtime_version"], "0.9.0");
    }

    #[test]
    fn shadow_listing_without_pendingreboot_has_no_pending() {
        let st = parse_runtime_listing(&listing(None)).unwrap();
        assert_eq!(st.active.unwrap().id.as_deref(), Some("old"));
        assert!(st.pending.is_none());
    }

    #[test]
    fn outcome_shadow_trial_carries_the_deployment_id_only_when_reported() {
        let shadow_trial = |status: &str| {
            let trial = crate::outcome::parse_status(status).unwrap().trial;
            build_shadow(true, 30, None, None, None, trial.as_ref())["trial"].clone()
        };

        assert_eq!(
            shadow_trial(
                r#"{"outcome":null,"trial":{"runtime_id":"R2","update_id":"u-3","deployment_id":"dep-1"}}"#
            ),
            serde_json::json!({"runtime_id": "R2", "update_id": "u-3", "deployment_id": "dep-1"})
        );
        assert_eq!(
            shadow_trial(r#"{"outcome":null,"trial":{"runtime_id":"R2","update_id":"u-3"}}"#),
            serde_json::json!({"runtime_id": "R2", "update_id": "u-3"})
        );
    }

    fn trial(runtime: &str, update: &str) -> crate::outcome::Trial {
        crate::outcome::Trial {
            runtime_id: runtime.into(),
            update_id: update.into(),
            deployment_id: None,
        }
    }

    fn status_json(update_id: &str, outcome: &str) -> String {
        format!(
            r#"{{"outcome":"{outcome}","update_id":"{update_id}","runtime_id":"R2","recorded_at_unix":7}}"#
        )
    }

    /// Held from writing a stub until it has run: a process forked by another
    /// test in that window inherits the open file and exec fails with ETXTBSY.
    static STUB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// An executable stand-in for avocadoctl that prints `body` when called
    /// with exactly `--output json update status` and fails otherwise.
    fn stub_avocadoctl(tag: &str, body: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("outcome-publish-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("avocadoctl");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n[ \"$*\" = \"--output json update status\" ] || exit 3\ncat <<'EOF'\n{body}\nEOF\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, bin)
    }

    #[test]
    fn outcome_publish_shadow_carries_trial_while_one_runs() {
        let a = rt("R2", "app", "2.0.0");
        let t = trial("R2", "u-3");
        let s = build_shadow(true, 30, None, Some(&a), None, Some(&t));
        assert_eq!(
            s["trial"],
            serde_json::json!({"runtime_id": "R2", "update_id": "u-3"})
        );
    }

    #[test]
    fn outcome_publish_shadow_has_no_trial_key_without_a_trial() {
        let a = rt("R2", "app", "2.0.0");
        let s = build_shadow(true, 30, None, Some(&a), None, None);
        assert!(!s.as_object().unwrap().contains_key("trial"));
    }

    #[test]
    fn outcome_publish_trial_leaves_the_runtime_fields_on_the_active_runtime() {
        let a = rt("R1", "app", "1.0.0");
        let t = trial("R2", "u-3");
        let with = build_shadow(true, 30, Some(3), Some(&a), None, Some(&t));
        let without = build_shadow(true, 30, Some(3), Some(&a), None, None);
        for k in ["runtime_id", "runtime_name", "runtime_version"] {
            assert_eq!(with[k], without[k]);
        }
        assert_eq!(with["runtime_id"], "R1");
        assert_eq!(with["trial"]["runtime_id"], "R2");
    }

    #[test]
    fn outcome_publish_rejected_error_becomes_a_failed_update_result() {
        let resp = serde_json::json!({
            "error": "org.avocado.Runtimes.RuntimeRejected",
            "parameters": {"runtime": "R2"}
        });
        let ev = update_result_event(&parse_add_reply(&resp));
        assert_eq!(ev["type"], "update_result");
        assert_eq!(ev["success"], false);
        assert_eq!(ev["error"], "RuntimeRejected: R2");
    }

    #[test]
    fn outcome_publish_rejected_error_without_a_runtime_still_starts_with_the_name() {
        let resp = serde_json::json!({"error": "RuntimeRejected"});
        let err = parse_add_reply(&resp).unwrap_err().to_string();
        assert!(err.starts_with("RuntimeRejected"), "{err}");
    }

    #[tokio::test]
    async fn outcome_publish_a_record_is_published_with_its_trial() {
        let _guard = STUB_LOCK.lock().await;
        let body = r#"{"outcome":"verified","update_id":"u-1","runtime_id":"R1","recorded_at_unix":7,"trial":{"runtime_id":"R2","update_id":"u-3"}}"#;
        let (dir, bin) = stub_avocadoctl("record", body);
        let mut watch = OutcomeWatch::default();
        let seen = check_outcome(&mut watch, bin.to_str().unwrap()).await;
        assert_eq!(
            seen.event,
            Some(serde_json::json!({
                "type": "update_outcome",
                "update_id": "u-1",
                "outcome": "verified",
                "runtime_id": "R1",
                "recorded_at": 7,
            }))
        );
        assert_eq!(seen.trial, Some(trial("R2", "u-3")));
        assert!(!seen.newly_failed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_publish_no_record_publishes_nothing() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("none", r#"{"outcome":null}"#);
        let mut watch = OutcomeWatch::default();
        let seen = check_outcome(&mut watch, bin.to_str().unwrap()).await;
        assert_eq!(seen.event, None);
        assert_eq!(seen.trial, None);
        assert!(!seen.newly_failed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_publish_a_record_without_runtime_id_publishes_nothing() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl(
            "old",
            r#"{"outcome":"rolled_back","update_id":"u-1","recorded_at_unix":7}"#,
        );
        let mut watch = OutcomeWatch::default();
        let seen = check_outcome(&mut watch, bin.to_str().unwrap()).await;
        assert_eq!(seen.event, None);
        assert!(!seen.newly_failed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_publish_a_missing_avocadoctl_is_reported_once() {
        let _guard = STUB_LOCK.lock().await;
        let mut watch = OutcomeWatch::default();
        let bin = "/nonexistent/outcome-publish/avocadoctl";
        let first = check_outcome(&mut watch, bin).await;
        let second = check_outcome(&mut watch, bin).await;
        assert!(first.newly_failed);
        assert!(!second.newly_failed);
        assert_eq!(first.event, None);
        assert_eq!(second.event, None);
    }

    #[test]
    fn outcome_publish_a_failure_is_reported_again_after_a_success() {
        let mut watch = OutcomeWatch::default();
        assert!(watch.observe(Err(anyhow::anyhow!("boom"))).newly_failed);
        assert!(!watch.observe(Err(anyhow::anyhow!("boom"))).newly_failed);
        let ok = crate::outcome::parse_status(r#"{"outcome":null}"#).unwrap();
        assert!(!watch.observe(Ok(ok)).newly_failed);
        assert!(watch.observe(Err(anyhow::anyhow!("boom"))).newly_failed);
    }

    #[test]
    fn outcome_publish_only_on_change() {
        let parse = |id: &str, outcome: &str| {
            Ok(crate::outcome::parse_status(&status_json(id, outcome)).unwrap())
        };
        let mut watch = OutcomeWatch::default();
        assert!(watch.observe(parse("u-1", "rolled_back")).event.is_some());
        assert!(watch.observe(parse("u-1", "rolled_back")).event.is_none());
        assert!(watch.observe(parse("u-1", "verified")).event.is_some());
        assert!(watch.observe(parse("u-2", "verified")).event.is_some());
        assert!(watch.observe(parse("u-2", "verified")).event.is_none());
    }

    #[test]
    fn outcome_publish_a_failed_check_does_not_forget_what_was_published() {
        let ok = || Ok(crate::outcome::parse_status(&status_json("u-1", "verified")).unwrap());
        let mut watch = OutcomeWatch::default();
        assert!(watch.observe(ok()).event.is_some());
        assert!(watch.observe(Err(anyhow::anyhow!("boom"))).event.is_none());
        assert!(watch.observe(ok()).event.is_none());
    }

    #[tokio::test]
    async fn outcome_publish_runs_avocadoctl_with_json_output_and_update_status() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("args", &status_json("u-1", "verified"));
        let mut watch = OutcomeWatch::default();
        let seen = check_outcome(&mut watch, bin.to_str().unwrap()).await;
        assert!(seen.event.is_some());
        assert!(!seen.newly_failed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn check_outcome(watch: &mut OutcomeWatch, bin: &str) -> Observation {
        watch.observe(read_status(bin).await)
    }

    /// Like `stub_avocadoctl` but runs `script` as the whole program.
    fn stub_script(tag: &str, script: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("outcome-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("avocadoctl");
        std::fs::write(&bin, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, bin)
    }

    fn shared_with(trial: Option<crate::outcome::Trial>) -> SharedOutcome {
        let state: SharedOutcome = Default::default();
        state.lock().unwrap().trial = trial;
        state
    }

    fn observation(trial: Option<crate::outcome::Trial>) -> Observation {
        Observation {
            event: None,
            trial,
            newly_failed: false,
        }
    }

    const TRIAL_STATUS: &str = r#"{"outcome":"verified","update_id":"u-1","runtime_id":"R1","recorded_at_unix":7,"trial":{"runtime_id":"R2","update_id":"u-3"}}"#;

    #[tokio::test]
    async fn outcome_state_a_failed_read_keeps_the_previous_trial() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("keep", TRIAL_STATUS);
        let state = shared_with(None);
        let bin_str = bin.to_str().unwrap();
        assert_eq!(
            refresh_trial(&state, bin_str).await,
            Some(trial("R2", "u-3"))
        );
        // avocadoctl is gone: the read fails, the cached trial stays.
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            refresh_trial(&state, bin_str).await,
            Some(trial("R2", "u-3"))
        );
        assert_eq!(state.lock().unwrap().trial, Some(trial("R2", "u-3")));
    }

    #[tokio::test]
    async fn outcome_state_a_successful_read_without_a_trial_clears_it() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("clear", r#"{"outcome":null}"#);
        let state = shared_with(Some(trial("R2", "u-3")));
        assert_eq!(refresh_trial(&state, bin.to_str().unwrap()).await, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn outcome_state_a_failed_check_leaves_the_cached_trial_and_publishes_nothing() {
        let mut state = OutcomeState {
            trial: Some(trial("R2", "u-3")),
            ..Default::default()
        };
        let update = state.apply(observation(None), true);
        assert_eq!(update, Update::default());
        assert_eq!(state.trial, Some(trial("R2", "u-3")));
    }

    #[test]
    fn outcome_state_a_trial_is_published_once_and_so_is_its_end() {
        let mut state = OutcomeState::default();
        let t = trial("R2", "u-3");
        let started = state.apply(observation(Some(t.clone())), false);
        assert_eq!(started.trial, Some(Some(t.clone())));
        let again = state.apply(observation(Some(t.clone())), false);
        assert_eq!(again.trial, None);
        let ended = state.apply(observation(None), false);
        assert_eq!(ended.trial, Some(None));
        let after = state.apply(observation(None), false);
        assert_eq!(after.trial, None);
    }

    #[tokio::test]
    async fn outcome_state_a_trial_started_elsewhere_is_not_published_again() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("elsewhere", TRIAL_STATUS);
        let state = shared_with(None);
        let bin_str = bin.to_str().unwrap();
        // The post-update path sees the trial first and publishes its shadow.
        refresh_trial(&state, bin_str).await;
        let (seen, failed) = check_shared(&state, bin_str).await;
        let update = state.lock().unwrap().apply(seen, failed);
        assert_eq!(update.trial, None, "already in the shadow that went out");
        assert!(update.event.is_some(), "the record is still unpublished");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_state_connect_does_not_wait_on_a_slow_avocadoctl() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_script("slow", "sleep 30");
        let state = shared_with(Some(trial("R2", "u-3")));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let started = std::time::Instant::now();
        let (shadow, guard) = tokio::time::timeout(
            Duration::from_secs(2),
            connect_outcome(
                &state,
                bin.to_str().unwrap(),
                tx,
                |t| serde_json::json!({"type": "shadow", "trial": t.map(|t| t.update_id.clone())}),
            ),
        )
        .await
        .expect("the connection must not wait for avocadoctl");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            shadow,
            serde_json::json!({"type": "shadow", "trial": "u-3"})
        );
        assert!(
            rx.try_recv().is_err(),
            "nothing queued before the read ends"
        );
        drop(guard);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_state_connect_queues_a_changed_trial_then_the_event() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("connect", TRIAL_STATUS);
        // An earlier trial was cached; another one started while offline.
        let state = shared_with(Some(trial("R1", "u-2")));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let (shadow, _guard) = connect_outcome(
            &state,
            bin.to_str().unwrap(),
            tx,
            |t| serde_json::json!({"type": "shadow", "trial": t.map(|t| t.update_id.clone())}),
        )
        .await;
        assert_eq!(
            shadow,
            serde_json::json!({"type": "shadow", "trial": "u-2"})
        );
        let mut next = async || {
            let m = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("queued in time")
                .expect("channel open");
            serde_json::from_str::<serde_json::Value>(&m).unwrap()
        };
        assert_eq!(
            next().await,
            serde_json::json!({"type": "shadow", "trial": "u-3"})
        );
        assert_eq!(next().await["type"], "update_outcome");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Accept one MQTT client on `listener` and return the first `count`
    /// messages it publishes on `topic`.
    async fn broker_messages(
        listener: tokio::net::TcpListener,
        topic: &str,
        count: usize,
    ) -> Vec<serde_json::Value> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = Default::default();
        let mut messages = Vec::new();
        while messages.len() < count {
            match Packet::read(&mut buf, MAX_PACKET) {
                // CONNACK: no session present, accepted.
                Ok(Packet::Connect(_)) => conn.write_all(&[0x20, 2, 0, 0]).await.unwrap(),
                Ok(Packet::Publish(p)) if p.topic == topic => {
                    messages.push(serde_json::from_slice(&p.payload).unwrap());
                }
                Ok(_) => {}
                Err(rumqttc::Error::InsufficientBytes(_)) => {
                    assert_ne!(conn.read_buf(&mut buf).await.unwrap(), 0, "client left");
                }
                Err(e) => panic!("bad packet: {e}"),
            }
        }
        messages
    }

    #[tokio::test]
    async fn outcome_state_the_first_shadow_of_a_new_process_carries_the_trial() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("start", TRIAL_STATUS);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let missing = dir.join("missing.sock").to_string_lossy().to_string();
        let agent = tokio::spawn(crate::agent::run(
            MqttConfig {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                username: "dev-1".into(),
                password: "p".into(),
                client_id: "dev-1".into(),
                tls: Some(false),
            },
            Default::default(),
            TunnelConfig {
                rat_socket_path: missing.clone(),
                ..Default::default()
            },
            String::new(),
            None,
            None,
            None,
            missing,
            bin.to_str().unwrap().into(),
            None,
        ));
        let sent = tokio::time::timeout(
            Duration::from_secs(20),
            broker_messages(listener, "event/dev-1", 2),
        )
        .await
        .expect("two events in time");
        agent.abort();
        assert_eq!(sent[0]["type"], "shadow");
        assert_eq!(
            sent[0]["trial"],
            serde_json::json!({"runtime_id": "R2", "update_id": "u-3"})
        );
        assert_eq!(
            sent[1]["type"], "update_outcome",
            "no second shadow for a trial the first one named"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_state_connect_starts_each_connection_with_a_fresh_watch() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("fresh", &status_json("u-1", "verified"));
        let state = shared_with(None);
        let bin_str = bin.to_str().unwrap();
        let (seen, failed) = check_shared(&state, bin_str).await;
        assert!(state.lock().unwrap().apply(seen, failed).event.is_some());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let (_shadow, _guard) =
            connect_outcome(&state, bin_str, tx, |_| serde_json::json!({})).await;
        let m = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the new connection publishes the record again")
            .unwrap();
        assert!(m.contains("update_outcome"), "{m}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn outcome_state_a_failed_priming_read_does_not_republish_an_event() {
        let _guard = STUB_LOCK.lock().await;
        // First call fails, every later one reports the record.
        let (dir, bin) = stub_script(
            "flaky",
            &format!(
                "[ -e \"$0.ran\" ] || {{ : > \"$0.ran\"; exit 1; }}\ncat <<'EOF'\n{}\nEOF",
                status_json("u-1", "verified")
            ),
        );
        let state = shared_with(None);
        let bin_str = bin.to_str().unwrap();
        // The record already went out through another path.
        let first = state
            .lock()
            .unwrap()
            .watch
            .observe(Ok(crate::outcome::parse_status(&status_json(
                "u-1", "verified",
            ))
            .unwrap()));
        assert!(first.event.is_some());
        let (seen, failed) = check_shared(&state, bin_str).await;
        assert!(failed, "the first read fails");
        assert_eq!(state.lock().unwrap().apply(seen, failed), Update::default());
        let (seen, failed) = check_shared(&state, bin_str).await;
        assert!(!failed);
        assert_eq!(
            state.lock().unwrap().apply(seen, failed).event,
            None,
            "already published"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn listed(pending: bool) -> RuntimeState {
        RuntimeState {
            active: Some(rt("R1", "app", "1.0.0")),
            pending: pending.then(|| rt("R2", "app", "2.0.0")),
        }
    }

    fn note(state: &SharedOutcome, listed: Option<&RuntimeState>) {
        let ticket = start_listing(state);
        state.lock().unwrap().note_listing(ticket, listed);
    }

    const NO_AVOCADOCTL: &str = "/nonexistent/update-hold/avocadoctl";

    #[test]
    fn update_hold_is_off_without_a_trial_or_a_pending_reboot() {
        assert!(!update_hold(&SharedOutcome::default()));
    }

    #[test]
    fn update_hold_is_on_during_a_trial() {
        assert!(update_hold(&shared_with(Some(trial("R2", "u-3")))));
    }

    #[test]
    fn update_hold_follows_the_pending_runtime_in_a_listing() {
        let state = SharedOutcome::default();
        note(&state, Some(&listed(true)));
        assert!(update_hold(&state));
        // An unreadable listing proves nothing.
        note(&state, None);
        assert!(update_hold(&state));
        note(&state, Some(&listed(false)));
        assert!(!update_hold(&state));
    }

    #[tokio::test]
    async fn update_hold_is_on_after_an_update_that_needs_a_reboot() {
        let _guard = STUB_LOCK.lock().await;
        // Neither the listing nor the status can be read; the reply says enough.
        let state = SharedOutcome::default();
        after_update(&state, NO_AVOCADOCTL, true, start_listing(&state), None).await;
        assert!(update_hold(&state));
    }

    #[tokio::test]
    async fn update_hold_is_on_after_an_update_that_left_a_runtime_pending() {
        let _guard = STUB_LOCK.lock().await;
        let state = SharedOutcome::default();
        after_update(
            &state,
            NO_AVOCADOCTL,
            false,
            start_listing(&state),
            Some(&listed(true)),
        )
        .await;
        assert!(update_hold(&state));
    }

    #[tokio::test]
    async fn update_hold_stays_off_after_an_update_that_is_already_active() {
        let _guard = STUB_LOCK.lock().await;
        let state = SharedOutcome::default();
        after_update(
            &state,
            NO_AVOCADOCTL,
            false,
            start_listing(&state),
            Some(&listed(false)),
        )
        .await;
        assert!(!update_hold(&state));
    }

    #[tokio::test]
    async fn after_an_update_the_trial_is_read_again() {
        let _guard = STUB_LOCK.lock().await;
        let (dir, bin) = stub_avocadoctl("after", TRIAL_STATUS);
        let state = shared_with(None);
        let seen = after_update(
            &state,
            bin.to_str().unwrap(),
            false,
            start_listing(&state),
            None,
        )
        .await;
        assert_eq!(seen, Some(trial("R2", "u-3")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn pending_r2() -> serde_json::Value {
        serde_json::json!({
            "runtime_id": "R2", "runtime_name": "app", "runtime_version": "2.0.0"
        })
    }

    /// The shadow sent after an update that needs a reboot, from an avocadoctl
    /// that applies it and closes every other call unanswered.
    async fn shadow_after_update_with_failed_listing(
        tag: &str,
        state: &SharedOutcome,
    ) -> serde_json::Value {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("pending-update-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("avocadoctl.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                conn.read_to_end(&mut request).await.unwrap();
                if String::from_utf8_lossy(&request).contains("AddFromUrl") {
                    conn.write_all(br#"{"parameters":{"rebootRequired":true}}"#)
                        .await
                        .unwrap();
                }
            }
        });
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();
        handle_server_message(
            r#"{"type":0}"#,
            &mut HashMap::new(),
            &TunnelConfig::default(),
            &Arc::new(Mutex::new(HashMap::new())),
            &Arc::new(AtomicBool::new(false)),
            "",
            "",
            Some("https://tuf.invalid/"),
            Some("https://artifacts.invalid/"),
            &None,
            sock.to_str().unwrap(),
            NO_AVOCADOCTL,
            &out_tx,
            30,
            state,
            None,
        )
        .await;
        let sent = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("a shadow in time")
            .unwrap();
        let shadow: serde_json::Value = serde_json::from_str(&sent).unwrap();
        assert_eq!(shadow["type"], "shadow");
        server.abort();
        std::fs::remove_dir_all(dir).unwrap();
        shadow
    }

    // One test, because the update gate is global to the process.
    #[tokio::test]
    async fn pending_reboot_survives_a_failed_listing_after_an_update() {
        let _guard = STUB_LOCK.lock().await;
        let known = SharedOutcome::default();
        note(&known, Some(&listed(true)));
        let shadow = shadow_after_update_with_failed_listing("known", &known).await;
        assert_eq!(shadow["pending_reboot"], pending_r2());
        // Nothing was listed before: the reboot is certain, its runtime unknown.
        let unknown = SharedOutcome::default();
        let shadow = shadow_after_update_with_failed_listing("unknown", &unknown).await;
        assert_eq!(
            shadow["pending_reboot"],
            serde_json::json!({
                "runtime_id": null, "runtime_name": null, "runtime_version": null
            })
        );
        // The next readable listing names it.
        note(&unknown, Some(&listed(true)));
        assert_eq!(cached_pending(&unknown).unwrap().id.as_deref(), Some("R2"));
    }

    #[tokio::test]
    async fn a_listing_asked_for_before_an_update_does_not_clear_its_reboot() {
        let _guard = STUB_LOCK.lock().await;
        for after in [Some(listed(true)), None] {
            let state = SharedOutcome::default();
            let before = start_listing(&state);
            let ticket = start_listing(&state);
            after_update(&state, NO_AVOCADOCTL, true, ticket, after.as_ref()).await;
            state
                .lock()
                .unwrap()
                .note_listing(before, Some(&listed(false)));
            assert!(
                cached_pending(&state).is_some(),
                "listed: {}",
                after.is_some()
            );
            assert!(update_hold(&state));
        }
    }

    /// Run one connection whose avocadoctl socket is missing, so every listing
    /// fails, against a broker on `listener`.
    fn spawn_connection(
        listener: &tokio::net::TcpListener,
        bin: &str,
        state: &SharedOutcome,
    ) -> tokio::task::JoinHandle<()> {
        let cfg = MqttConfig {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            username: "dev-1".into(),
            password: "p".into(),
            client_id: "dev-1".into(),
            tls: Some(false),
        };
        let (bin, state) = (bin.to_string(), state.clone());
        tokio::spawn(async move {
            let (tx, mut outbox) = tokio::sync::mpsc::unbounded_channel();
            let (_handler_tx, mut handler_events) = tokio::sync::mpsc::channel(1);
            let (_shutdown_tx, mut shutdown) = tokio::sync::watch::channel(false);
            let _ = connect_and_run(
                &cfg,
                30,
                TunnelConfig::default(),
                Default::default(),
                &mut outbox,
                &mut handler_events,
                &tx,
                &mut shutdown,
                Arc::new(AtomicBool::new(false)),
                "",
                None,
                None,
                None,
                "/nonexistent/pending/avocadoctl.sock",
                &bin,
                &state,
                None,
            )
            .await;
        })
    }

    #[tokio::test]
    async fn pending_reboot_survives_a_failed_listing_on_reconnect() {
        let _guard = STUB_LOCK.lock().await;
        let state = SharedOutcome::default();
        note(&state, Some(&listed(true)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connection = spawn_connection(&listener, NO_AVOCADOCTL, &state);
        let sent = tokio::time::timeout(
            Duration::from_secs(10),
            broker_messages(listener, "event/dev-1", 1),
        )
        .await
        .expect("a shadow in time");
        connection.abort();
        assert_eq!(sent[0]["type"], "shadow");
        assert_eq!(sent[0]["pending_reboot"], pending_r2());
    }

    #[tokio::test]
    async fn pending_reboot_found_during_the_connect_check_is_in_its_shadow() {
        let _guard = STUB_LOCK.lock().await;
        // The status read says it started, then waits for the go-ahead.
        let (dir, bin) = stub_script(
            "midcheck",
            &format!(
                ": > \"$0.started\"\nwhile [ ! -e \"$0.go\" ]; do sleep 0.01; done\ncat <<'EOF'\n{TRIAL_STATUS}\nEOF"
            ),
        );
        let state = SharedOutcome::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connection = spawn_connection(&listener, bin.to_str().unwrap(), &state);
        let broker = tokio::spawn(broker_messages(listener, "event/dev-1", 2));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !dir.join("avocadoctl.started").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the status read started");
        // An update leaves a runtime pending while the read is running.
        note(&state, Some(&listed(true)));
        std::fs::write(dir.join("avocadoctl.go"), "").unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(10), broker)
            .await
            .expect("two shadows in time")
            .unwrap();
        connection.abort();
        assert!(!sent[0].as_object().unwrap().contains_key("pending_reboot"));
        assert_eq!(sent[1]["trial"]["update_id"], "u-3");
        assert_eq!(sent[1]["pending_reboot"], pending_r2());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
