//! Extension sockets: one Unix socket for each extension in
//! `/run/avocado/extension-sockets`.
//!
//! An extension (for example `observability`) listens on `<dir>/<key>.sock`.
//! conn scans the directory at start and every `SCAN`, connects to each
//! socket, and reconnects when one drops. No conn config is needed. With no
//! sockets in the directory, or no directory, nothing here runs.
//!
//! Both directions use the same framing: `u8 kind | u32 BE len | payload`.
//! Kind 1 is control (one JSON object). Kind 2 is data (an opaque frame,
//! extension to conn only), published unchanged on `data/<id>/<key>`.
//!
//! Control events share the local handler's event queue. Data has its own
//! queue, bounded for each extension by bytes plus a fixed cost per frame. While an OS or runtime update
//! is in progress, conn drops data frames (the extension sends them again
//! after its `data_ack` timeout), so extension data never competes with an
//! update. Control frames keep flowing.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tracing::{debug, info, warn};

/// Directory that extensions put their sockets in.
pub const DIR: &str = "/run/avocado/extension-sockets";
/// avocadoctl's OS update marker. It exists from the OS update apply until
/// the new OS commits or rolls back, so it covers both "pending reboot" and
/// "in trial". avocadoctl keeps it at `$AVOCADO_BASE_DIR/pending-update.json`
/// with the base `/var/lib/avocado`. This file check is for v1: when PR #35
/// (update outcomes and trial state from avocadoctl) merges, use its trial
/// state instead.
pub const UPDATE_MARKER: &str = "/var/lib/avocado/pending-update.json";
/// How often the directory is scanned for added and removed sockets.
const SCAN: Duration = Duration::from_secs(5);
/// Data budget for each extension: payload bytes plus `FRAME_COST` for each
/// queued frame. When full, conn stops reading that extension's socket until
/// frames are published.
pub const DATA_BYTES: usize = 4 << 20;
/// Budget charged for each data frame in addition to its payload. It covers
/// the frame's metadata and key, so small frames cannot queue without limit.
const FRAME_COST: usize = 256;
/// How often a reader that waits for budget checks for an update.
const UPDATE_POLL: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(1)
};
/// Largest frame accepted from an extension: the MQTT packet ceiling minus room
/// for the topic and fixed header, so every accepted frame can be published.
/// Larger frames are read and discarded, and the stream continues.
const MAX_FRAME: usize = crate::mqtt::MAX_PACKET - 1024;
/// Messages queued for each extension (conn to extension).
const QUEUE: usize = 256;
/// Messages held while an extension is unreachable. Oldest dropped beyond this.
const HOLD: usize = 64;
const KIND_CONTROL: u8 = 1;
const KIND_DATA: u8 = 2;
/// A write the extension does not take within this drops the connection; the
/// message is held and sent again after reconnecting.
const WRITE_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(10)
};

/// Event types an extension can publish on `event/<id>`, in addition to
/// `<key>.<name>`. Everything else is refused, which includes the types
/// conn owns (`shadow`, `update_result`, `tunnel_*`, `presence`).
const ALLOWED_EVENTS: [&str; 4] = [
    "command_ack",
    "command_log",
    "command_result",
    "command_refresh",
];

/// One data frame from an extension, for `data/<id>/<key>`. Its bytes count
/// against the extension's queue until the frame is dropped.
pub struct Frame {
    pub extension: String,
    pub payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

type Routes = Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>;

/// The extension bridge: routes server messages to extensions and yields their
/// data frames to the MQTT loop.
pub struct Extensions {
    routes: Routes,
    connected: watch::Sender<bool>,
    keys: watch::Receiver<Vec<String>>,
    data: mpsc::Receiver<Frame>,
    marker: PathBuf,
    /// Data frames dropped for an update.
    dropped: Arc<AtomicU64>,
}

impl Extensions {
    /// Start scanning `DIR`. Control events go to `events`.
    pub fn start(device_id: String, events: mpsc::Sender<String>) -> Self {
        Self::start_in(
            PathBuf::from(DIR),
            PathBuf::from(UPDATE_MARKER),
            SCAN,
            device_id,
            events,
        )
    }

    fn start_in(
        dir: PathBuf,
        marker: PathBuf,
        scan: Duration,
        device_id: String,
        events: mpsc::Sender<String>,
    ) -> Self {
        let routes: Routes = Default::default();
        let (connected, state) = watch::channel(false);
        let (frames_tx, frames_rx) = mpsc::unbounded_channel();
        // Capacity 1: frames wait in the pump (bounded by each extension's
        // budget), so a hold that starts later still holds them.
        let (data_tx, data) = mpsc::channel(1);
        let dropped = Arc::new(AtomicU64::new(0));
        tokio::spawn(pump(frames_rx, data_tx, marker.clone(), dropped.clone()));
        let ctx = Ctx {
            device_id,
            state,
            events,
            frames: frames_tx,
            marker: marker.clone(),
            dropped: dropped.clone(),
        };
        let (keys_tx, keys) = watch::channel(Vec::new());
        tokio::spawn(scan_loop(dir, scan, routes.clone(), keys_tx, ctx));
        Self {
            routes,
            connected,
            keys,
            data,
            marker,
            dropped,
        }
    }

    /// Send a server message to the extension it is for: a `command` whose
    /// `command` starts with `<key>.`, or a `data_ack` whose `extension`
    /// matches. Returns false when no extension socket takes it, so the caller
    /// keeps its old handling.
    pub fn route(&self, msg: &serde_json::Value) -> bool {
        let Some(extension) = target(msg) else {
            return false;
        };
        let routes = self.routes.lock().unwrap();
        let Some(tx) = routes.get(extension) else {
            return false;
        };
        if tx.try_send(msg.to_string()).is_err() {
            warn!(extension, "extension queue full or closed, message dropped");
        }
        true
    }

    /// Keys of the extensions with a socket, sorted, for the shadow. The
    /// receiver sees a change only when the set changes.
    pub fn keys(&self) -> watch::Receiver<Vec<String>> {
        self.keys.clone()
    }

    /// Record the MQTT state. Each extension gets `conn_state` when it changes.
    pub fn set_connected(&self, connected: bool) {
        self.connected.send_if_modified(|c| {
            let changed = *c != connected;
            *c = connected;
            changed
        });
    }

    /// Data frames dropped because an update was in progress.
    #[cfg(test)]
    pub fn dropped_for_update(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The next data frame to publish. Pending forever when there is none.
    /// The update check runs again here, just before the publish, because a
    /// frame can wait in the queue after the pump checked it.
    pub async fn next_data(&mut self) -> Option<Frame> {
        loop {
            let frame = self.data.recv().await?;
            if !update_in_progress(&self.marker) {
                return Some(frame);
            }
            drop_for_update(&frame.extension, &self.dropped);
        }
    }

    #[cfg(test)]
    pub fn idle() -> Self {
        let (events, _) = mpsc::channel(1);
        Self::start_in(
            PathBuf::from("/nonexistent/extensions"),
            PathBuf::from("/nonexistent/pending-update.json"),
            Duration::from_secs(3600),
            String::new(),
            events,
        )
    }

    #[cfg(test)]
    pub fn insert_route(&self, extension: &str, tx: mpsc::Sender<String>) {
        self.routes.lock().unwrap().insert(extension.into(), tx);
    }
}

/// What every extension connection shares.
#[derive(Clone)]
struct Ctx {
    device_id: String,
    state: watch::Receiver<bool>,
    events: mpsc::Sender<String>,
    frames: mpsc::UnboundedSender<Frame>,
    marker: PathBuf,
    dropped: Arc<AtomicU64>,
}

/// `^[a-z][a-z0-9_-]{0,31}$`
fn valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    key.len() <= 32
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// The extension a server message is for, if any.
fn target(msg: &serde_json::Value) -> Option<&str> {
    match msg.get("type")?.as_str()? {
        "command" => msg
            .get("command")?
            .as_str()?
            .split_once('.')
            .map(|(extension, _)| extension),
        "data_ack" => msg.get("extension")?.as_str(),
        _ => None,
    }
}

/// The `command_result` for an extension command that no socket takes: the
/// extension is not installed or not running. `None` for anything else.
pub fn unavailable(msg: &serde_json::Value) -> Option<String> {
    if msg.get("type")?.as_str()? != "command" || !valid_key(target(msg)?) {
        return None;
    }
    let extension = target(msg)?;
    warn!(extension, "no socket for this extension, command refused");
    Some(
        serde_json::json!({
            "type": "command_result",
            "id": msg.get("id"),
            "ok": false,
            "error": "extension_unavailable",
        })
        .to_string(),
    )
}

/// Validate a control payload from `extension`: a JSON object with an allowed
/// string `type`. Returns the event to publish, unchanged.
fn control_event(extension: &str, payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?.trim();
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let ty = v.as_object()?.get("type")?.as_str()?;
    let own = ty
        .strip_prefix(extension)
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(|name| !name.is_empty());
    if !own && !ALLOWED_EVENTS.contains(&ty) {
        warn!(
            extension,
            ty, "extension: dropping event with a type it cannot send"
        );
        return None;
    }
    Some(text.to_string())
}

/// True while an OS update is pending or in trial, or conn is applying a
/// runtime update.
fn update_in_progress(marker: &Path) -> bool {
    crate::mqtt::update_running() || marker.exists()
}

/// Count and log one data frame dropped for an update in progress.
fn drop_for_update(extension: &str, dropped: &AtomicU64) {
    let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;
    debug!(
        extension,
        total, "update in progress, extension data frame dropped"
    );
}

/// Forward frames to the MQTT loop. Frames queued before an update started
/// are dropped too.
async fn pump(
    mut frames: mpsc::UnboundedReceiver<Frame>,
    out: mpsc::Sender<Frame>,
    marker: PathBuf,
    dropped: Arc<AtomicU64>,
) {
    let mut holding = false;
    while let Some(frame) = frames.recv().await {
        if update_in_progress(&marker) {
            if !holding {
                info!("update in progress, extension data frames are dropped");
                holding = true;
            }
            drop_for_update(&frame.extension, &dropped);
            continue;
        }
        if holding {
            let total = dropped.load(Ordering::Relaxed);
            info!(total, "update done, extension data resumes");
            holding = false;
        }
        if out.send(frame).await.is_err() {
            return;
        }
    }
}

/// Valid extension keys with a socket in `dir`. A missing directory is empty.
fn scan(dir: &Path) -> BTreeSet<String> {
    use std::os::unix::fs::FileTypeExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let key = name.strip_suffix(".sock")?;
            if !valid_key(key) {
                debug!(name, "extension socket name is not a valid key, skipped");
                return None;
            }
            Some(key.to_string())
        })
        .collect()
}

/// Keep one connection task for each socket in `dir`.
async fn scan_loop(
    dir: PathBuf,
    period: Duration,
    routes: Routes,
    keys: watch::Sender<Vec<String>>,
    ctx: Ctx,
) {
    let mut tasks: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    loop {
        let found = scan(&dir);
        // A BTreeSet iterates in order, so the list is sorted.
        let list: Vec<String> = found.iter().cloned().collect();
        keys.send_if_modified(|k| {
            let changed = *k != list;
            if changed {
                *k = list;
            }
            changed
        });
        tasks.retain(|extension, task| {
            let keep = found.contains(extension) && !task.is_finished();
            if !keep {
                info!(extension, "extension socket removed");
                task.abort();
                routes.lock().unwrap().remove(extension);
            }
            keep
        });
        for extension in found {
            if tasks.contains_key(&extension) {
                continue;
            }
            info!(extension, "extension socket found");
            let (tx, rx) = mpsc::channel(QUEUE);
            let socket = dir.join(format!("{extension}.sock"));
            routes.lock().unwrap().insert(extension.clone(), tx);
            let task = tokio::spawn(run(extension.clone(), socket, rx, ctx.clone()));
            tasks.insert(extension, task);
        }
        tokio::time::sleep(period).await;
    }
}

fn conn_state(connected: bool, device_id: &str) -> String {
    serde_json::json!({"type": "conn_state", "connected": connected, "device_id": device_id})
        .to_string()
}

/// Write one control frame, bounded by `WRITE_TIMEOUT`.
async fn write_control(wr: &mut OwnedWriteHalf, msg: &str) -> bool {
    let mut buf = Vec::with_capacity(5 + msg.len());
    buf.push(KIND_CONTROL);
    buf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    buf.extend_from_slice(msg.as_bytes());
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, wr.write_all(&buf)).await,
        Ok(Ok(()))
    )
}

/// Aborts the task when dropped, so a cancelled connection task also stops
/// its reader.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Wait for `cost` of the data budget. `Ok(None)` when an update starts
/// first, so the reader can drop the frame and read the control frames after
/// it while queued data still holds the budget.
async fn reserve(
    budget: &Arc<Semaphore>,
    cost: u32,
    marker: &Path,
) -> Result<Option<OwnedSemaphorePermit>, tokio::sync::AcquireError> {
    let acquire = budget.clone().acquire_many_owned(cost);
    tokio::pin!(acquire);
    loop {
        tokio::select! {
            permit = &mut acquire => return permit.map(Some),
            _ = tokio::time::sleep(UPDATE_POLL) => {
                if update_in_progress(marker) {
                    return Ok(None);
                }
            }
        }
    }
}

/// Read and discard `len` bytes. False when the stream ends first.
async fn skip(rd: &mut OwnedReadHalf, len: usize) -> bool {
    let mut rest = rd.take(len as u64);
    tokio::io::copy(&mut rest, &mut tokio::io::sink())
        .await
        .ok()
        == Some(len as u64)
}

/// Read frames from an extension until EOF. Control events go to `ctx.events`
/// and data frames to `ctx.frames`. While an update is in progress, data
/// frames are dropped. Reading stops while the extension's data budget is
/// full, until frames are published or an update starts.
async fn read_frames(extension: String, mut rd: OwnedReadHalf, budget: Arc<Semaphore>, ctx: Ctx) {
    loop {
        let mut head = [0u8; 5];
        if rd.read_exact(&mut head).await.is_err() {
            return;
        }
        let kind = head[0];
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len > MAX_FRAME || !(kind == KIND_CONTROL || kind == KIND_DATA) {
            warn!(
                extension,
                kind,
                len,
                max = MAX_FRAME,
                "extension: dropping bad frame"
            );
            if !skip(&mut rd, len).await {
                return;
            }
            continue;
        }
        if kind == KIND_DATA && update_in_progress(&ctx.marker) {
            drop_for_update(&extension, &ctx.dropped);
            if !skip(&mut rd, len).await {
                return;
            }
            continue;
        }
        // Take the budget first, so a full queue leaves bytes in the socket.
        let permit = if kind == KIND_DATA {
            match reserve(&budget, (len + FRAME_COST) as u32, &ctx.marker).await {
                Ok(Some(p)) => Some(p),
                Ok(None) => {
                    drop_for_update(&extension, &ctx.dropped);
                    if !skip(&mut rd, len).await {
                        return;
                    }
                    continue;
                }
                Err(_) => return,
            }
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        if rd.read_exact(&mut payload).await.is_err() {
            return;
        }
        match permit {
            Some(_) if payload.is_empty() => {}
            Some(permit) => {
                let frame = Frame {
                    extension: extension.clone(),
                    payload,
                    _budget: permit,
                };
                if ctx.frames.send(frame).is_err() {
                    return;
                }
            }
            None => {
                if let Some(ev) = control_event(&extension, &payload)
                    && ctx.events.send(ev).await.is_err()
                {
                    return;
                }
            }
        }
    }
}

/// Keep a connection to one extension's socket. Like `local_handler::run`:
/// reconnects with backoff, holds messages (bounded by `HOLD`) while the
/// extension is unreachable, and sends `conn_state` on connect and each change.
async fn run(
    extension: String,
    socket: PathBuf,
    mut inbound: mpsc::Receiver<String>,
    mut ctx: Ctx,
) {
    let budget = Arc::new(Semaphore::new(DATA_BYTES));
    let mut backoff = Duration::from_secs(1);
    let mut held: VecDeque<String> = Default::default();
    loop {
        match UnixStream::connect(&socket).await {
            Ok(stream) => {
                info!(extension, held = held.len(), "extension connected");
                backoff = Duration::from_secs(1);
                let (rd, mut wr) = stream.into_split();
                let mut reader = AbortOnDrop(tokio::spawn(read_frames(
                    extension.clone(),
                    rd,
                    budget.clone(),
                    ctx.clone(),
                )));
                let state = *ctx.state.borrow_and_update();
                let mut ok = write_control(&mut wr, &conn_state(state, &ctx.device_id)).await;
                while ok && let Some(m) = held.pop_front() {
                    if !write_control(&mut wr, &m).await {
                        held.push_front(m);
                        ok = false;
                    }
                }
                while ok {
                    tokio::select! {
                        _ = &mut reader.0 => break,
                        changed = ctx.state.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            let state = *ctx.state.borrow_and_update();
                            ok = write_control(&mut wr, &conn_state(state, &ctx.device_id)).await;
                        }
                        msg = inbound.recv() => {
                            let Some(m) = msg else {
                                return;
                            };
                            if !write_control(&mut wr, &m).await {
                                warn!(extension, "extension: write failed or timed out, holding message");
                                held.push_back(m);
                                ok = false;
                            }
                        }
                    }
                }
                drop(reader);
                warn!(extension, "extension disconnected");
            }
            Err(e) => warn!(extension, "extension unreachable: {e}"),
        }
        let wait = tokio::time::sleep(backoff);
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _ = &mut wait => break,
                msg = inbound.recv() => match msg {
                    Some(m) => {
                        if held.len() == HOLD {
                            held.pop_front();
                            warn!(extension, "extension unreachable, oldest held message dropped");
                        }
                        held.push_back(m);
                    }
                    None => return,
                },
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn extension_keys_follow_the_pattern() {
        for ok in ["observability", "logging", "a", "a1_b-c", &"a".repeat(32)] {
            assert!(valid_key(ok), "{ok}");
        }
        for bad in ["", "1abc", "Abc", "a.b", "a b", "-a", &"a".repeat(33), "é"] {
            assert!(!valid_key(bad), "{bad}");
        }
    }

    #[test]
    fn commands_and_acks_target_their_extension() {
        let t = |v: Value| target(&v).map(String::from);
        assert_eq!(
            t(json!({"type":"command","id":"1","command":"observability.send_now"})).as_deref(),
            Some("observability")
        );
        assert_eq!(
            t(json!({"type":"data_ack","extension":"logging","frame_id":"x"})).as_deref(),
            Some("logging")
        );
        // Hub commands without a prefix, other types, and bad shapes: none.
        assert_eq!(t(json!({"type":"command","command":"provision"})), None);
        assert_eq!(t(json!({"type":"command"})), None);
        assert_eq!(t(json!({"type":"data_ack"})), None);
        assert_eq!(t(json!({"type":"other","extension":"logging"})), None);
        assert_eq!(t(json!({"command":"logging.boots"})), None);
    }

    #[test]
    fn only_extension_commands_get_extension_unavailable() {
        let reply = unavailable(&json!({"type":"command","id":"c1","command":"logging.boots"}))
            .expect("a reply");
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap(),
            json!({"type":"command_result","id":"c1","ok":false,"error":"extension_unavailable"})
        );
        for msg in [
            json!({"type":"command","id":"c2","command":"provision"}),
            json!({"type":"command","id":"c3","command":"Bad.key"}),
            json!({"type":"data_ack","extension":"logging","frame_id":"f"}),
            json!({"type":"other","command":"logging.boots"}),
        ] {
            assert!(unavailable(&msg).is_none(), "{msg}");
        }
    }

    #[test]
    fn extensions_may_send_only_allowed_events() {
        let ev = |a: &str, s: &str| control_event(a, s.as_bytes());
        for ok in [
            r#"{"type":"command_ack","id":"1"}"#,
            r#"{"type":"command_log","id":"1","seq":0}"#,
            r#"{"type":"command_result","id":"1","ok":true}"#,
            r#"{"type":"command_refresh","id":"1"}"#,
            r#"{"type":"observability.health","ok":true}"#,
        ] {
            assert_eq!(ev("observability", ok).as_deref(), Some(ok));
        }
        for bad in [
            r#"{"type":"shadow"}"#,
            r#"{"type":"update_result"}"#,
            r#"{"type":"tunnel_close","tunnel_id":"x"}"#,
            r#"{"type":"presence"}"#,
            r#"{"type":"logging.boots"}"#,
            r#"{"type":"observability."}"#,
            r#"{"type":"observabilityx.y"}"#,
            r#"{"type":"inventory"}"#,
            r#"{"type":1}"#,
            r#"["type"]"#,
            "not json",
        ] {
            assert!(ev("observability", bad).is_none(), "{bad}");
        }
        assert!(control_event("observability", &[0xff, 0xfe]).is_none());
    }

    #[tokio::test]
    async fn an_empty_or_missing_directory_routes_nothing() {
        let mut extensions = Extensions::idle();
        let cmd = json!({"type":"command","command":"observability.send_now"});
        assert!(!extensions.route(&cmd));
        let next = tokio::time::timeout(Duration::from_millis(50), extensions.next_data()).await;
        assert!(next.is_err(), "no data without extensions");
    }

    // --- Integration: a fake extension on a real socket ---

    struct Fake {
        dir: PathBuf,
        marker: PathBuf,
        extensions: Extensions,
        events: mpsc::Receiver<String>,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn fake(tag: &str) -> Fake {
        let dir = std::env::temp_dir().join(format!("extensions-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("pending-update.json");
        let (tx, events) = mpsc::channel(crate::local_handler::EVENTS);
        let extensions = Extensions::start_in(
            dir.clone(),
            marker.clone(),
            Duration::from_millis(20),
            "dev-1".into(),
            tx,
        );
        Fake {
            dir,
            marker,
            extensions,
            events,
        }
    }

    async fn send(s: &mut UnixStream, kind: u8, payload: &[u8]) {
        s.write_all(&[kind]).await.unwrap();
        s.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s.write_all(payload).await.unwrap();
    }

    async fn recv(s: &mut UnixStream) -> (u8, Value) {
        let mut head = [0u8; 5];
        s.read_exact(&mut head).await.unwrap();
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).await.unwrap();
        (head[0], serde_json::from_slice(&buf).unwrap())
    }

    async fn data(extensions: &mut Extensions) -> Frame {
        tokio::time::timeout(Duration::from_secs(5), extensions.next_data())
            .await
            .expect("data frame")
            .unwrap()
    }

    #[tokio::test]
    async fn a_fake_extension_round_trips_control_and_data() {
        let mut f = fake("rt");
        let listener = tokio::net::UnixListener::bind(f.dir.join("observability.sock")).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();

        // conn_state on connect, then at each change.
        assert_eq!(
            recv(&mut s).await,
            (
                1,
                json!({"type":"conn_state","connected":false,"device_id":"dev-1"})
            )
        );
        f.extensions.set_connected(true);
        assert_eq!(recv(&mut s).await.1["connected"], true);

        // Commands for this extension and its data_ack reach the socket.
        let cmd =
            json!({"type":"command","id":"c1","command":"observability.send_now","params":{}});
        assert!(f.extensions.route(&cmd));
        assert_eq!(recv(&mut s).await, (1, cmd));
        let ack = json!({"type":"data_ack","extension":"observability","frame_id":"b-1"});
        assert!(f.extensions.route(&ack));
        assert_eq!(recv(&mut s).await, (1, ack));
        // Another extension's command is not taken.
        assert!(
            !f.extensions
                .route(&json!({"type":"command","command":"logging.boots"}))
        );

        // Control events: allowed ones are published, reserved ones dropped.
        send(&mut s, 1, br#"{"type":"presence"}"#).await;
        send(&mut s, 1, br#"{"type":"command_ack","id":"c1"}"#).await;
        assert_eq!(
            f.events.recv().await.unwrap(),
            r#"{"type":"command_ack","id":"c1"}"#
        );

        // Data frames come out unchanged, tagged with the extension.
        let body = [0u8, 2, b'{', b'}', 0xff, 0x00];
        send(&mut s, 2, &body).await;
        let frame = data(&mut f.extensions).await;
        assert_eq!(frame.extension, "observability");
        assert_eq!(frame.payload, body);

        // An oversized frame is skipped and the stream continues.
        send(&mut s, 2, &vec![7u8; MAX_FRAME + 1]).await;
        send(&mut s, 2, b"after").await;
        assert_eq!(data(&mut f.extensions).await.payload, b"after");

        // The socket goes away: the route goes with it.
        drop(s);
        drop(listener);
        std::fs::remove_file(f.dir.join("observability.sock")).unwrap();
        let cmd = json!({"type":"command","command":"observability.send_now"});
        for _ in 0..100 {
            if !f.extensions.route(&cmd) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("route not removed");
    }

    #[tokio::test]
    async fn keys_list_the_sockets_sorted_and_change_only_with_the_set() {
        let f = fake("keys");
        let mut keys = f.extensions.keys();
        assert!(keys.borrow_and_update().is_empty());
        let _obs = tokio::net::UnixListener::bind(f.dir.join("observability.sock")).unwrap();
        let _log = tokio::net::UnixListener::bind(f.dir.join("logging.sock")).unwrap();
        // Files, directories and invalid keys: not listed.
        std::fs::write(f.dir.join("notes.sock"), "").unwrap();
        std::fs::create_dir(f.dir.join("debug.sock")).unwrap();
        std::fs::create_dir(f.dir.join("avocado-ext-connect-0.4.0")).unwrap();
        let _bad = tokio::net::UnixListener::bind(f.dir.join("Bad.sock")).unwrap();
        while keys.borrow_and_update().len() != 2 {
            tokio::time::timeout(Duration::from_secs(5), keys.changed())
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(*keys.borrow(), ["logging", "observability"]);
        // Several scans with the same set: no change.
        let same = tokio::time::timeout(Duration::from_millis(150), keys.changed()).await;
        assert!(same.is_err(), "no change without a new set");
        std::fs::remove_file(f.dir.join("logging.sock")).unwrap();
        tokio::time::timeout(Duration::from_secs(5), keys.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*keys.borrow_and_update(), ["observability"]);
    }

    #[tokio::test]
    async fn reconnects_and_delivers_held_messages() {
        let f = fake("re");
        let path = f.dir.join("logging.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (s, _) = listener.accept().await.unwrap();
        drop(s);
        // While the extension is down, a command is held, then sent on
        // reconnect.
        let cmd = json!({"type":"command","id":"h","command":"logging.boots"});
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(f.extensions.route(&cmd));
        let (mut s, _) = listener.accept().await.unwrap();
        assert_eq!(recv(&mut s).await.1["type"], "conn_state");
        assert_eq!(recv(&mut s).await, (1, cmd));
    }

    #[tokio::test]
    async fn data_is_dropped_and_control_flows_while_an_update_is_in_progress() {
        let mut f = fake("hold");
        std::fs::write(&f.marker, "{}").unwrap();
        let listener = tokio::net::UnixListener::bind(f.dir.join("logging.sock")).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        recv(&mut s).await;
        send(&mut s, 2, b"during").await;
        // Control frames after the data frame still reach the event queue.
        send(
            &mut s,
            1,
            br#"{"type":"logging.state","transport":"desktop"}"#,
        )
        .await;
        assert_eq!(
            f.events.recv().await.unwrap(),
            r#"{"type":"logging.state","transport":"desktop"}"#
        );
        let early =
            tokio::time::timeout(Duration::from_millis(100), f.extensions.next_data()).await;
        assert!(early.is_err(), "no data while the update marker exists");
        assert_eq!(f.extensions.dropped_for_update(), 1);
        // The update ends: new data flows, the dropped frame does not return.
        std::fs::remove_file(&f.marker).unwrap();
        send(&mut s, 2, b"after").await;
        assert_eq!(data(&mut f.extensions).await.payload, b"after");
        assert_eq!(f.extensions.dropped_for_update(), 1);
    }

    #[tokio::test]
    async fn queued_data_is_dropped_when_an_update_starts() {
        let mut f = fake("queued");
        let listener = tokio::net::UnixListener::bind(f.dir.join("logging.sock")).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        recv(&mut s).await;
        // With no update, both frames pass the checks in the reader and the
        // pump: one waits in the data queue, one in the pump's send.
        send(&mut s, 2, b"one").await;
        send(&mut s, 2, b"two").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(f.extensions.dropped_for_update(), 0);
        std::fs::write(&f.marker, "{}").unwrap();
        let next = tokio::time::timeout(Duration::from_millis(100), f.extensions.next_data()).await;
        assert!(next.is_err(), "no queued data once the update started");
        assert_eq!(f.extensions.dropped_for_update(), 2);
    }

    #[tokio::test]
    async fn a_removed_socket_stops_its_reader() {
        let mut f = fake("rm");
        let path = f.dir.join("logging.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        recv(&mut s).await;
        std::fs::remove_file(&path).unwrap();
        let cmd = json!({"type":"command","command":"logging.boots"});
        let mut removed = false;
        for _ in 0..100 {
            if !f.extensions.route(&cmd) {
                removed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(removed, "route not removed");
        // The extension still has the old connection open. conn no longer
        // reads it, so the write can fail.
        let _ = s.write_all(&[2, 0, 0, 0, 5]).await;
        let _ = s.write_all(b"stale").await;
        let next = tokio::time::timeout(Duration::from_millis(200), f.extensions.next_data()).await;
        assert!(next.is_err(), "no data from a removed extension");
    }

    #[tokio::test]
    async fn a_full_data_queue_stops_reading_the_socket() {
        let mut f = fake("bp");
        let listener = tokio::net::UnixListener::bind(f.dir.join("logging.sock")).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        recv(&mut s).await;
        let n = 2 * DATA_BYTES / MAX_FRAME + 2;
        let writer = tokio::spawn(async move {
            for i in 0..n {
                send(&mut s, 2, &vec![i as u8; MAX_FRAME]).await;
            }
            s
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !writer.is_finished(),
            "conn must stop reading at the budget"
        );
        for i in 0..n {
            let frame = data(&mut f.extensions).await;
            assert_eq!(frame.payload[0], i as u8);
        }
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn small_data_frames_are_charged_a_cost_per_frame() {
        let f = fake("small");
        let listener = tokio::net::UnixListener::bind(f.dir.join("logging.sock")).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        recv(&mut s).await;
        // Far fewer payload bytes than DATA_BYTES, but more frames than the
        // budget allows when each frame also costs FRAME_COST.
        let n = 2 * DATA_BYTES / FRAME_COST;
        let mut buf = Vec::with_capacity(n * 6);
        for _ in 0..n {
            buf.extend_from_slice(&[2, 0, 0, 0, 1, b'x']);
        }
        let writer = tokio::spawn(async move { s.write_all(&buf).await });
        let done = tokio::time::timeout(Duration::from_secs(2), writer).await;
        assert!(done.is_err(), "conn must stop reading at the frame budget");
    }

    #[tokio::test]
    async fn control_flows_when_an_update_starts_with_the_data_budget_full() {
        let mut f = fake("fullupd");
        let listener = tokio::net::UnixListener::bind(f.dir.join("logging.sock")).unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        recv(&mut s).await;
        // Nothing takes data (MQTT down): the reader waits for budget.
        let n = DATA_BYTES / MAX_FRAME + 3;
        let writer = tokio::spawn(async move {
            for _ in 0..n {
                send(&mut s, 2, &vec![0u8; MAX_FRAME]).await;
            }
            send(&mut s, 1, br#"{"type":"logging.state"}"#).await;
            s
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(f.events.try_recv().is_err());
        std::fs::write(&f.marker, "{}").unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(5), f.events.recv())
            .await
            .expect("control frame read during the update");
        assert_eq!(ev.unwrap(), r#"{"type":"logging.state"}"#);
        assert!(f.extensions.dropped_for_update() >= 1);
        let _s = writer.await.unwrap();
        let next = tokio::time::timeout(Duration::from_millis(100), f.extensions.next_data()).await;
        assert!(next.is_err(), "no queued data during the update");
    }
}
