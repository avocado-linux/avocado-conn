use anyhow::{Result, bail};
use rumqttc::{AsyncClient, Event, MqttOptions, Packet, QoS};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tracing::{error, info, warn};

use crate::config::{MqttConfig, RuntimeConfig, TunnelConfig};

const DEVICE_PORT_LO: u16 = 49_152;
const DEVICE_PORT_HI: u16 = 65_535;

/// Serialises runtime updates: one runs at a time, and a nudge that arrives
/// while one is running buys exactly one more pass after it.
///
/// Process-wide rather than threaded through `connect_and_run`: the update runs
/// on a detached task and has to outlive the MQTT connection that received the
/// nudge, so a reconnect mid-update does not start a second one.
static UPDATES: UpdateGate = UpdateGate::new();

struct UpdateGate {
    in_flight: AtomicBool,
    requested: AtomicBool,
}

impl UpdateGate {
    const fn new() -> Self {
        Self {
            in_flight: AtomicBool::new(false),
            requested: AtomicBool::new(false),
        }
    }

    /// Record a nudge. Returns the slot when no update is running; otherwise
    /// the running one sees `requested` and does another pass.
    fn nudge(&'static self) -> Option<UpdateSlot> {
        self.requested.store(true, Ordering::SeqCst);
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

/// True while conn is applying a runtime update.
pub(crate) fn update_running() -> bool {
    UPDATES.in_flight.load(Ordering::SeqCst)
}

/// Held while updates run; releases the slot on drop, including on a panic,
/// so a failed update can never disable updates for the process lifetime.
struct UpdateSlot(&'static UpdateGate);

impl Drop for UpdateSlot {
    fn drop(&mut self) {
        self.0.in_flight.store(false, Ordering::SeqCst);
    }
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

/// How often the connection loop checks for a data frame past
/// `publish::ACK_DEADLINE`.
const ACK_CHECK: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(5)
};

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
    local_handler: Option<&tokio::sync::mpsc::Sender<String>>,
    extensions: &mut crate::extensions::Extensions,
) -> Result<()> {
    // Read root version from avocadoctl (best-effort, don't fail if unavailable)
    let root_version = varlink_get_root_version(avocadoctl_socket).await;
    if let Some(v) = root_version {
        info!(root_version = v, "read root.json version from avocadoctl");
    }
    // Query active runtime from avocadoctl (overrides config if available)
    let runtime = match varlink_get_active_runtime(avocadoctl_socket).await {
        Some(rt) => {
            info!(runtime_name = ?rt.name, runtime_version = ?rt.version, "read active runtime from avocadoctl");
            Some(rt)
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
    // Persistent session: EMQX queues cmd/+ messages while device is offline.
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
    let (client, mut acks) = crate::publish::Publisher::new(client);

    // Poll the eventloop in a background task: rumqttc requires continuous polling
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
            if let Ok(event) = &result {
                acks.on_event(event);
            }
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
    // An extension data frame that waits for room in the data window.
    let mut data: Option<crate::extensions::Frame> = None;
    // An extension or local handler event that waits for room in the data
    // window. Events share the window with data, so conn's own messages
    // wait behind at most one window of extension traffic.
    let mut handler_event: Option<String> = None;
    let window = client.window();
    let mut ack_check = tokio::time::interval(ACK_CHECK);

    loop {
        tokio::select! {
            result = evt_rx.recv() => {
                match result {
                    None => {
                        // el_task exited: connection dropped or send channel closed.
                        bail!("MQTT eventloop exited unexpectedly");
                    }
                    Some(Ok(Event::Incoming(Packet::ConnAck(_)))) => {
                        info!("MQTT connected");
                        client.subscribe(&cmd_topic, QoS::AtLeastOnce).await?;
                        // Publish online presence.
                        client
                            .publish(&presence_topic, QoS::AtMostOnce, [0x01u8])
                            .await?;
                        // Send device shadow: capabilities + config + runtime + tuf reported on every connect.
                        let shadow = crate::shadow::build_shadow(
                            rat_available.load(Ordering::Relaxed),
                            keepalive_secs,
                            &extensions.keys().borrow(),
                            runtime.as_ref(),
                            root_version,
                        );
                        client
                            .publish(&event_topic, QoS::AtLeastOnce, shadow.to_string())
                            .await?;
                        extensions.set_connected(true);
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
                            outbox_tx,
                            keepalive_secs,
                            local_handler,
                            extensions,
                        )
                        .await;
                        for reply in replies {
                            if let Err(e) = client
                                .publish(&event_topic, QoS::AtLeastOnce, reply)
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
            Some(event) = handler_events.recv(), if handler_event.is_none() => {
                handler_event = Some(event);
            }
            permit = window.clone().acquire_many_owned(
                handler_event.as_ref().map_or(0, |e| crate::publish::event_cost(e.len()))
            ), if handler_event.is_some() => {
                let (Some(event), Ok(window)) = (handler_event.take(), permit) else {
                    continue;
                };
                let held = crate::publish::Held::event(window);
                if let Err(e) = client.publish_held(&event_topic, event, held).await {
                    error!("failed to publish local handler event: {e}");
                    el_task.abort();
                    bail!("handler event publish failed: {e}");
                }
            }
            Some(queued) = outbox.recv() => {
                if let Err(e) = client
                    .publish(&event_topic, QoS::AtLeastOnce, queued)
                    .await
                {
                    error!("failed to publish outbox message: {e}");
                    el_task.abort();
                    bail!("outbox publish failed: {e}");
                }
            }
            // Extension data goes last: only when conn's own queues are empty.
            // A frame is published only when it fits in the data window, and
            // its permits stay held until its PUBACK. The publish never
            // waits: when rumqttc's queue is full, the frame is dropped (the
            // extension sends it again after its ack timeout). Data can still
            // end the session in two cases: a frame with no PUBACK after
            // `publish::ACK_DEADLINE`, and a link too slow to take a full
            // window in rumqttc's 5 s flush timeout (see
            // docs/extension-sockets.md).
            Some(frame) = extensions.next_data(), if data.is_none() && handler_event.is_none() && outbox.is_empty() && handler_events.is_empty() => {
                data = Some(frame);
            }
            permit = window.clone().acquire_many_owned(
                data.as_ref().map_or(0, |f| crate::publish::window_cost(f.payload.len()))
            ), if data.is_some() && handler_event.is_none() && outbox.is_empty() && handler_events.is_empty() => {
                let (Some(frame), Ok(window)) = (data.take(), permit) else {
                    continue;
                };
                if !extensions.still_allowed(&frame) {
                    continue;
                }
                let topic = format!("data/{device_id}/{}", frame.extension);
                let held = crate::publish::Held::new(frame.budget, window);
                if !client.try_publish_data(&topic, frame.payload, held) {
                    warn!(extension = %frame.extension, "MQTT request queue full, extension data frame dropped");
                }
            }
            _ = ack_check.tick() => {
                if let Some(age) = client.oldest_unacked()
                    && age >= crate::publish::ACK_DEADLINE
                {
                    error!(?age, "no PUBACK for extension data or an event, ending the MQTT session");
                    el_task.abort();
                    bail!("no PUBACK for extension data or an event in {age:?}");
                }
            }
            _ = shutdown.changed() => {
                info!("graceful shutdown: draining outbox and disconnecting MQTT");
                // Drain tunnel_close notifications queued by shutdown_tunnels.
                while let Ok(msg) = outbox.try_recv() {
                    if let Err(e) = client
                        .publish(&event_topic, QoS::AtLeastOnce, msg)
                        .await
                    {
                        warn!("failed to flush outbox during shutdown: {e}");
                        break;
                    }
                }
                // Publish offline presence explicitly (clean disconnect won't trigger LWT).
                let _ = client
                    .publish(&presence_topic, QoS::AtMostOnce, [0x00u8])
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
        info!(tunnel_id, "graceful shutdown: closing tunnel via rat");
        let req = serde_json::json!({"command": "close", "id": tunnel_id});
        match rat_call(tunnel_cfg, &req).await {
            Ok(_) => info!(tunnel_id, "graceful shutdown closed tunnel"),
            Err(e) => warn!(tunnel_id, "graceful shutdown rat close failed: {e:#}"),
        }
        // Queue server notification: MQTT loop drains these before closing.
        let msg = tunnel_close_msg(&tunnel_id);
        let _ = outbox.send(msg);
    }
}

/// Expiry watchdog: runs independently of the MQTT connection.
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
                info!(tunnel_id = %id, expiry_unix = exp, now, remaining_secs = remaining, "watchdog tick: active tunnel");
            }
            if map.is_empty() {
                info!(now, "watchdog tick: no active tunnels");
            }
            map.iter()
                .filter(|&(_, (exp, _))| *exp <= now)
                .map(|(id, _)| id.clone())
                .collect()
        };

        for tunnel_id in expired {
            warn!(tunnel_id, "tunnel TTL elapsed locally: closing interface");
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
    outbox_tx: &tokio::sync::mpsc::UnboundedSender<String>,
    keepalive_secs: u64,
    local_handler: Option<&tokio::sync::mpsc::Sender<String>>,
    extensions: &crate::extensions::Extensions,
) -> Vec<String> {
    let msg: serde_json::Value = match serde_json::from_str(text) {
        Ok(m) => m,
        Err(_) => return vec![],
    };

    // Integer type codes: minimal payload for cellular/metered devices.
    // type=0 → runtime update available. TUF and artifact URLs come from device
    // config (set during provisioning); the API is not in the runtime fetch path.
    if msg["type"].as_u64() == Some(0) {
        match (tuf_url, artifacts_url) {
            (Some(tuf), Some(artifacts)) => {
                // A nudge carries no target: it just means "fetch whatever your
                // TUF repo now serves". Running two at once would duplicate the
                // download and race on the runtime directory and active symlink,
                // so a nudge mid-update queues one more pass instead.
                let Some(slot) = UPDATES.nudge() else {
                    info!("runtime update in progress: will check again after it");
                    return vec![];
                };

                info!(
                    tuf_url = tuf,
                    artifacts_url = artifacts,
                    "runtime update available: calling avocadoctl via varlink"
                );
                let tuf = tuf.to_string();
                let artifacts = artifacts.to_string();
                let jwt = jwt.to_string();
                let socket = avocadoctl_socket.to_string();
                let tx = outbox_tx.clone();
                let runtime_clone = _runtime.clone();
                let keepalive = keepalive_secs;
                let rat = rat_available.clone();
                let keys = extensions.keys();
                tokio::spawn(UPDATES.drain(slot, move || {
                    let (socket, tuf, jwt, artifacts) =
                        (socket.clone(), tuf.clone(), jwt.clone(), artifacts.clone());
                    let (tx, runtime_clone, rat) = (tx.clone(), runtime_clone.clone(), rat.clone());
                    let keys = keys.clone();
                    async move {
                    let event = match varlink_add_from_url(&socket, &tuf, &jwt, Some(&artifacts))
                        .await
                    {
                        Ok(()) => {
                            info!("runtime update applied successfully");
                            // Re-read root version and active runtime after update, send updated shadow
                            let extension_keys = keys.borrow().clone();
                            let shadow = crate::shadow::current_shadow(
                                &socket,
                                rat.load(Ordering::Relaxed),
                                keepalive,
                                &extension_keys,
                                runtime_clone.as_ref(),
                            )
                            .await;
                            info!(%shadow, "re-read root version and active runtime after update");
                            let _ = tx.send(shadow.to_string());
                            serde_json::json!({"type": "update_result", "success": true})
                        }
                        Err(e) => {
                            warn!("runtime update failed: {e}");
                            serde_json::json!({"type": "update_result", "success": false, "error": e.to_string()})
                        }
                    };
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
            info!(tunnel_id, "tunnel_closed: tearing down interface");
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

        // Not ours: hand it to its extension, else to the local handler, if
        // one is configured.
        Some(ty) => {
            if extensions.route(&msg) {
                return vec![];
            }
            let Some(tx) = local_handler else {
                // No one else can answer: fail an extension command now so
                // Connect does not wait for it to expire.
                return crate::extensions::unavailable(&msg).into_iter().collect();
            };
            if tx.try_send(msg.to_string()).is_err() {
                warn!(ty, "local handler queue full or closed, message dropped");
            }
            vec![]
        }
        None => vec![],
    }
}

/// Query the device's root.json version via avocadoctl's varlink Show method.
///
/// Returns `Some(version)` if root.json exists, `None` if unavailable.
/// Best-effort: failures are logged but don't prevent startup.
pub async fn varlink_get_root_version(socket_addr: &str) -> Option<u64> {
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

/// Query the active runtime via avocadoctl's varlink List method.
///
/// Returns `Some(RuntimeConfig)` with the active runtime's id/name/version,
/// or `None` if unavailable. Best-effort: failures are logged but don't
/// prevent startup.
pub async fn varlink_get_active_runtime(socket_addr: &str) -> Option<RuntimeConfig> {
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

    let runtimes = resp
        .get("parameters")
        .and_then(|p| p.get("runtimes"))
        .and_then(|r| r.as_array())?;

    let active = runtimes
        .iter()
        .find(|rt| rt.get("active").and_then(|a| a.as_bool()).unwrap_or(false))?;

    let id = active.get("id").and_then(|v| v.as_str()).map(String::from);
    let runtime_info = active.get("runtime");
    let name = runtime_info
        .and_then(|r| r.get("name"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let version = runtime_info
        .and_then(|r| r.get("version"))
        .and_then(|v| v.as_str())
        .map(String::from);

    Some(RuntimeConfig { id, name, version })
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
) -> anyhow::Result<()> {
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

    if let Some(err) = resp.get("error") {
        let reason = resp["parameters"]["reason"]
            .as_str()
            .unwrap_or("unknown error");
        anyhow::bail!("{}: {}", err.as_str().unwrap_or("error"), reason);
    }

    Ok(())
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
        handle_with(text, lh, &crate::extensions::Extensions::idle()).await
    }

    async fn handle_with(
        text: &str,
        lh: Option<&tokio::sync::mpsc::Sender<String>>,
        extensions: &crate::extensions::Extensions,
    ) -> Vec<String> {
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
            &out_tx,
            30,
            lh,
            extensions,
        )
        .await
    }

    #[tokio::test]
    async fn an_extension_command_without_a_socket_or_handler_fails_at_once() {
        let msg = r#"{"type":"command","id":"c1","command":"logging.boots"}"#;
        let replies = handle(msg, None).await;
        assert_eq!(replies.len(), 1);
        let reply: serde_json::Value = serde_json::from_str(&replies[0]).unwrap();
        assert_eq!(reply["type"], "command_result");
        assert_eq!(reply["id"], "c1");
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"], "extension_unavailable");
        // With a local handler, the command goes to it as before.
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        assert!(handle(msg, Some(&tx)).await.is_empty());
        assert!(rx.try_recv().is_ok());
        // Other messages without a handler are still ignored.
        assert!(
            handle(
                r#"{"type":"command","id":"c2","command":"provision"}"#,
                None
            )
            .await
            .is_empty()
        );
        assert!(
            handle(r#"{"type":"data_ack","extension":"logging"}"#, None)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn extension_messages_go_to_their_extension_and_the_rest_to_the_local_handler() {
        let extensions = crate::extensions::Extensions::idle();
        let (extension_tx, mut extension_rx) = tokio::sync::mpsc::channel(4);
        extensions.insert_route("observability", extension_tx);
        let (lh_tx, mut lh_rx) = tokio::sync::mpsc::channel(4);

        for msg in [
            r#"{"type":"command","id":"1","command":"observability.send_now"}"#,
            r#"{"type":"data_ack","extension":"observability","frame_id":"f"}"#,
        ] {
            assert!(handle_with(msg, Some(&lh_tx), &extensions).await.is_empty());
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&extension_rx.try_recv().unwrap())
                    .unwrap(),
                serde_json::from_str::<serde_json::Value>(msg).unwrap()
            );
            assert!(lh_rx.try_recv().is_err());
        }
        // No socket for the extension, or no extension prefix: the local
        // handler, as before.
        for msg in [
            r#"{"type":"command","id":"2","command":"logging.boots"}"#,
            r#"{"type":"command","id":"3","command":"provision"}"#,
            r#"{"type":"data_ack","extension":"logging","frame_id":"f"}"#,
        ] {
            handle_with(msg, Some(&lh_tx), &extensions).await;
            assert!(lh_rx.try_recv().is_ok(), "{msg}");
            assert!(extension_rx.try_recv().is_err());
        }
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
            &out_tx,
            30,
            None,
            &crate::extensions::Extensions::idle(),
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
            &out_tx,
            30,
            None,
            &crate::extensions::Extensions::idle(),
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

    // --- A fake broker for the data path ---

    #[derive(Default)]
    struct Seen {
        /// Data publishes the broker read.
        data: usize,
        /// The topic of each data publish.
        data_topics: Vec<String>,
        /// Event payloads, with the time the broker read them.
        events: Vec<(std::time::Instant, String)>,
    }

    struct Broker {
        port: u16,
        seen: Arc<Mutex<Seen>>,
        to_device: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        /// Packet ids of data publishes not acknowledged yet, while data
        /// acks are off (`None` once they are on).
        held_acks: Arc<Mutex<Option<Vec<[u8; 2]>>>>,
    }

    impl Broker {
        /// Acknowledge the data publishes held so far, and all later ones.
        fn release_data_acks(&self) {
            for [hi, lo] in self.held_acks.lock().unwrap().take().unwrap_or_default() {
                let _ = self.to_device.send(vec![0x40, 2, hi, lo]);
            }
        }
    }

    fn remaining_length(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let mut b = (n % 128) as u8;
            n /= 128;
            if n > 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                return;
            }
        }
    }

    /// One whole packet at the start of `buf`: (first byte, body, length).
    fn packet(buf: &[u8]) -> Option<(u8, &[u8], usize)> {
        let (mut len, mut mult, mut i) = (0usize, 1usize, 1usize);
        loop {
            let b = *buf.get(i)?;
            len += (b & 0x7f) as usize * mult;
            mult *= 128;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        let body = buf.get(i..i + len)?;
        Some((buf[0], body, i + len))
    }

    /// A QoS 0 publish from the broker.
    fn publish0(topic: &str, payload: &str) -> Vec<u8> {
        let mut out = vec![0x30];
        remaining_length(2 + topic.len() + payload.len(), &mut out);
        out.extend_from_slice(&(topic.len() as u16).to_be_bytes());
        out.extend_from_slice(topic.as_bytes());
        out.extend_from_slice(payload.as_bytes());
        out
    }

    /// A minimal MQTT 3.1.1 broker for one client. It reads at most `rate`
    /// bytes each second (`None`: no limit). It sends PUBACK for data
    /// publishes only when `ack_data`. Events always get a PUBACK.
    async fn fake_broker(rate: Option<usize>, ack_data: bool) -> Broker {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (to_device, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let tx = to_device.clone();
        let seen2 = seen.clone();
        let held_acks = Arc::new(Mutex::new((!ack_data).then(Vec::new)));
        let held2 = held_acks.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut rd, mut wr) = stream.into_split();
            tokio::spawn(async move {
                while let Some(b) = out_rx.recv().await {
                    if wr.write_all(&b).await.is_err() {
                        return;
                    }
                }
            });
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; 16 << 10];
            loop {
                let n = match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                if let Some(rate) = rate {
                    tokio::time::sleep(Duration::from_secs_f64(n as f64 / rate as f64)).await;
                }
                while let Some((head, body, used)) = packet(&buf) {
                    match head >> 4 {
                        1 => drop(tx.send(vec![0x20, 2, 0, 0])),
                        8 => drop(tx.send(vec![0x90, 3, body[0], body[1], 1])),
                        12 => drop(tx.send(vec![0xd0, 0])),
                        3 => {
                            let qos = (head >> 1) & 3;
                            let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                            let topic = std::str::from_utf8(&body[2..2 + tlen]).unwrap();
                            let mut at = 2 + tlen;
                            let pkid = (qos > 0).then(|| {
                                at += 2;
                                [body[at - 2], body[at - 1]]
                            });
                            let data = topic.starts_with("data/");
                            {
                                let mut seen = seen2.lock().unwrap();
                                if data {
                                    seen.data += 1;
                                    seen.data_topics.push(topic.to_string());
                                } else if topic.starts_with("event/") {
                                    let text = String::from_utf8_lossy(&body[at..]).into_owned();
                                    seen.events.push((std::time::Instant::now(), text));
                                }
                            }
                            if let Some([hi, lo]) = pkid {
                                let mut held = held2.lock().unwrap();
                                match held.as_mut() {
                                    Some(held) if data => held.push([hi, lo]),
                                    _ => drop(tx.send(vec![0x40, 2, hi, lo])),
                                }
                            }
                        }
                        _ => {}
                    }
                    buf.drain(..used);
                }
            }
        });
        Broker {
            port,
            seen,
            to_device,
            held_acks,
        }
    }

    /// Run `connect_and_run` against the broker, with one extension
    /// (`logging`) in a test socket directory. It connects once conn found
    /// the socket. Returns the session task, the extension's listener and
    /// the directory (with the update marker at `pending-update.json`).
    fn device(
        port: u16,
        tag: &str,
    ) -> (
        tokio::task::JoinHandle<Result<()>>,
        tokio::net::UnixListener,
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!("conn-broker-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let listener = tokio::net::UnixListener::bind(dir.join("logging.sock")).unwrap();
        let ext_dir = dir.clone();
        let task = tokio::spawn(async move {
            let (events_tx, mut events_rx) =
                tokio::sync::mpsc::channel(crate::local_handler::EVENTS);
            let mut extensions =
                crate::extensions::Extensions::start_for_test(ext_dir, "dev-1", events_tx);
            let mut keys = extensions.keys();
            while keys.borrow_and_update().is_empty() {
                tokio::time::timeout(Duration::from_secs(5), keys.changed())
                    .await
                    .expect("socket found")
                    .unwrap();
            }
            let (outbox_tx, mut outbox_rx) = tokio::sync::mpsc::unbounded_channel();
            let (_shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
            let cfg = MqttConfig {
                host: "127.0.0.1".into(),
                port,
                username: "dev-1".into(),
                password: "x".into(),
                client_id: "dev-1".into(),
                tls: Some(false),
            };
            connect_and_run(
                &cfg,
                30,
                TunnelConfig::default(),
                Arc::new(Mutex::new(HashMap::new())),
                &mut outbox_rx,
                &mut events_rx,
                &outbox_tx,
                &mut shutdown_rx,
                Arc::new(AtomicBool::new(false)),
                "",
                None,
                None,
                None,
                "/nonexistent.sock",
                None,
                &mut extensions,
            )
            .await
        });
        (task, listener, dir)
    }

    /// The extension sends the largest data frames as fast as conn reads
    /// them. Returns the count of frames conn took from the socket.
    fn flood(listener: tokio::net::UnixListener) -> Arc<std::sync::atomic::AtomicUsize> {
        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = taken.clone();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let len = crate::extensions::MAX_FRAME;
            let mut frame = vec![2u8];
            frame.extend_from_slice(&(len as u32).to_be_bytes());
            frame.resize(5 + len, 0xab);
            while s.write_all(&frame).await.is_ok() {
                count.fetch_add(1, Ordering::Relaxed);
            }
        });
        taken
    }

    /// Send a command that conn answers at once (no socket for `nosuch`, no
    /// local handler), and return the time conn's answer reached the broker.
    async fn round_trip(broker: &Broker, id: &str) -> Duration {
        let sent = std::time::Instant::now();
        let cmd = serde_json::json!({"type":"command","id":id,"command":"nosuch.x"});
        broker
            .to_device
            .send(publish0("cmd/dev-1", &cmd.to_string()))
            .unwrap();
        for _ in 0..1000 {
            let found = broker
                .seen
                .lock()
                .unwrap()
                .events
                .iter()
                .find_map(|(at, text)| {
                    let v: serde_json::Value = serde_json::from_str(text).ok()?;
                    (v["id"] == id && v["error"] == "extension_unavailable").then_some(*at)
                });
            if let Some(at) = found {
                return at - sent;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no answer for {id}");
    }

    /// Read one control frame from conn on an extension socket.
    async fn control(s: &mut UnixStream) -> serde_json::Value {
        use tokio::io::AsyncReadExt;
        let mut head = [0u8; 5];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 1);
        let mut buf = vec![0u8; u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize];
        s.read_exact(&mut buf).await.unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    /// Wait up to 5 s for `check` on what the broker saw.
    async fn wait_for(broker: &Broker, what: &str, check: impl Fn(&Seen) -> bool) {
        for _ in 0..500 {
            if check(&broker.seen.lock().unwrap()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("broker did not see {what}");
    }

    #[tokio::test]
    async fn extension_state_shadow_and_data_reach_the_broker() {
        let broker = fake_broker(None, true).await;
        let (session, listener, dir) = device(broker.port, "wire");
        let (mut s, _) = listener.accept().await.unwrap();
        // The extension learns that MQTT is up.
        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while control(&mut s).await["connected"] != true {}
        })
        .await;
        assert!(connected.is_ok(), "no conn_state with connected true");
        // The connect shadow lists the extension.
        wait_for(&broker, "a shadow with extensions", |seen| {
            seen.events.iter().any(|(_, text)| {
                let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
                v["type"] == "shadow" && v["extensions"] == serde_json::json!(["logging"])
            })
        })
        .await;
        // More than one window of full-size frames gets through, all on the
        // extension's topic.
        let len = crate::extensions::MAX_FRAME;
        let mut frame = vec![2u8];
        frame.extend_from_slice(&(len as u32).to_be_bytes());
        frame.resize(5 + len, 0xab);
        for _ in 0..3 {
            s.write_all(&frame).await.unwrap();
        }
        wait_for(&broker, "3 data frames", |seen| seen.data == 3).await;
        assert_eq!(
            broker.seen.lock().unwrap().data_topics,
            ["data/dev-1/logging"; 3]
        );
        assert!(!session.is_finished(), "session ended: {:?}", session.await);
        session.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_frame_waiting_for_the_window_is_dropped_when_an_update_starts() {
        let broker = fake_broker(None, false).await;
        let (session, listener, dir) = device(broker.port, "waitupd");
        let (mut s, _) = listener.accept().await.unwrap();
        // A full-size frame fills the window. The next one waits for it.
        let len = crate::extensions::MAX_FRAME;
        let mut frame = vec![2u8];
        frame.extend_from_slice(&(len as u32).to_be_bytes());
        frame.resize(5 + len, 0xab);
        s.write_all(&frame).await.unwrap();
        wait_for(&broker, "the first frame", |seen| seen.data == 1).await;
        s.write_all(&[2, 0, 0, 0, 1, b'x']).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::fs::write(
            dir.join("pending-update.json"),
            crate::extensions::tests::TRIAL,
        )
        .unwrap();
        broker.release_data_acks();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            broker.seen.lock().unwrap().data,
            1,
            "no data during the update"
        );
        assert!(!session.is_finished(), "session ended: {:?}", session.await);
        session.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_slow_broker_keeps_the_session_and_control_flows() {
        // The broker reads 128 KiB/s. A frame that does not reach the socket
        // in rumqttc's 5 s flush timeout ends the session.
        let broker = fake_broker(Some(128 << 10), true).await;
        let (session, listener, dir) = device(broker.port, "slow");
        let _taken = flood(listener);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut worst = Duration::ZERO;
        for i in 0..8 {
            worst = worst.max(round_trip(&broker, &format!("s{i}")).await);
            assert!(!session.is_finished(), "session ended: {:?}", session.await);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(worst < Duration::from_secs(4), "control waited {worst:?}");
        assert!(broker.seen.lock().unwrap().data > 0, "data flows");
        session.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Lee on PR #38: a 256 KiB frame cannot reach the broker in rumqttc's
    /// 5 s timeout below about 400 kbit/s. At 256 kbit/s (32 KiB/s) the
    /// session must stay up, and conn's own reply waits behind one window.
    #[tokio::test]
    async fn a_256_kbit_link_keeps_the_session_and_control_waits_under_4_s() {
        let broker = fake_broker(Some(32 << 10), true).await;
        let (session, listener, dir) = device(broker.port, "cell");
        let _taken = flood(listener);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut worst = Duration::ZERO;
        for i in 0..4 {
            worst = worst.max(round_trip(&broker, &format!("k{i}")).await);
            assert!(!session.is_finished(), "session ended: {:?}", session.await);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(worst < Duration::from_secs(4), "control waited {worst:?}");
        assert!(broker.seen.lock().unwrap().data > 0, "data flows");
        session.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn large_control_events_do_not_hold_up_conns_own_messages() {
        // The broker reads 32 KiB/s (256 kbit/s). The extension sends events
        // of the largest size as fast as conn reads them.
        let broker = fake_broker(Some(32 << 10), true).await;
        let (session, listener, dir) = device(broker.port, "bigctl");
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let pad = "a".repeat(crate::extensions::MAX_FRAME - 64);
            let ev = serde_json::json!({"type": "logging.x", "pad": pad});
            let ev = ev.to_string();
            let mut frame = vec![1u8];
            frame.extend_from_slice(&(ev.len() as u32).to_be_bytes());
            frame.extend_from_slice(ev.as_bytes());
            assert!(ev.len() <= crate::extensions::MAX_FRAME);
            while s.write_all(&frame).await.is_ok() {}
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let rtt = round_trip(&broker, "c1").await;
        assert!(rtt < Duration::from_secs(4), "control waited {rtt:?}");
        assert!(!session.is_finished(), "session ended: {:?}", session.await);
        session.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_data_frame_without_a_puback_ends_the_session_at_the_deadline() {
        let broker = fake_broker(None, false).await;
        let (session, listener, dir) = device(broker.port, "deadline");
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(&[2, 0, 0, 0, 1, b'x']).await.unwrap();
        let ended = tokio::time::timeout(
            crate::publish::ACK_DEADLINE + Duration::from_secs(3),
            session,
        )
        .await
        .expect("the session ends")
        .unwrap();
        let err = ended.expect_err("an error").to_string();
        assert!(err.contains("PUBACK"), "{err}");
        assert_eq!(broker.seen.lock().unwrap().data, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_broker_that_never_acks_data_holds_the_budget_and_control_flows() {
        let broker = fake_broker(None, false).await;
        let (session, listener, dir) = device(broker.port, "noack");
        let taken = flood(listener);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // One unacknowledged frame of the largest size fills the window.
        assert_eq!(broker.seen.lock().unwrap().data, 1);
        // The budget stays held: conn takes the 256 KiB budget, the window,
        // and what fits in the socket buffer, then stops reading.
        let budget = crate::extensions::DATA_BYTES / crate::extensions::MAX_FRAME;
        let n = taken.load(Ordering::Relaxed);
        assert!(n <= budget + 4, "conn took {n} frames");
        let rtt = round_trip(&broker, "n1").await;
        assert!(rtt < Duration::from_secs(1), "control waited {rtt:?}");
        assert!(!session.is_finished(), "session ended: {:?}", session.await);
        session.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
