# Extension sockets

avocado-conn keeps one MQTT session to Connect. An extension (for example the
observability or logging extension) uses this session through a Unix socket.
The extension does not open its own MQTT connection.

The code is in `src/extensions.rs`.

Minimum version: avocado-conn 0.4.0 (planned, not released).

## Socket location

Each extension listens on `/run/avocado/extension-sockets/<key>.sock`. The
socket must have mode 0600 and the owner root.

This directory is not `/run/avocado/extensions`. avocadoctl uses that
directory for the merged extension images.

The extension key must match `^[a-z][a-z0-9_-]{0,31}$`. conn ignores a socket
with a file name that does not match. conn also ignores all entries that are
not sockets, for example files, directories and symbolic links.

conn scans the directory when it starts and every 5 s. It connects to each
socket that it finds. If a connection drops, conn connects again with a
backoff of 1 s to 30 s. If the socket file is removed, conn stops the
connection for that extension.

conn needs no configuration for extensions. If the directory is empty or
does not exist, conn operates as before.

The extension service creates the directory with these unit settings:

```
RuntimeDirectory=avocado/extension-sockets
RuntimeDirectoryPreserve=yes
```

Extension services must run as root. With `User=`, systemd gives that user
the shared `extension-sockets` directory, and the user can then replace the
socket of another extension. Thus conn checks the peer credentials
(`SO_PEERCRED`) after it connects. conn accepts the socket only when the
listening process runs as root (or as the same user as conn, for tests).
For any other user, conn closes the connection, writes a warning to the
log, and tries again with the backoff. Until a later attempt succeeds,
conn holds no messages for that extension and answers each command at
once with `extension_unavailable`. The same applies when conn gets
"permission denied" on connect. The key stays in the shadow while the
socket file is in the directory.

## Extensions in the device shadow

conn adds the keys of the extensions that have a socket to each shadow
that it publishes on `event/<id>`. The list is sorted. The field is at the
top level, next to `tunnels`:

```json
{"type":"shadow","tunnels":true,"keepalive_secs":30,"extensions":["logging","observability"],"runtime_id":"...","runtime_name":"...","runtime_version":"...","root_version":1}
```

With no sockets, the list is empty (`"extensions":[]`). A key is in the
list when its socket file is in the directory, also when the extension is
not accepting connections at that time.

conn publishes a new shadow when the set of keys changes, at the next scan
(at most 5 s later). If the set does not change, conn publishes no extra
shadow.


Both directions use the same framing:

```
u8 kind | u32 BE len | payload
```

| # | Kind | Payload | Direction |
|---|---|---|---|
| 1 | `1` | Control: one JSON object | Both |
| 2 | `2` | Data: an opaque frame | Extension to conn |

The largest payload is 64 KiB (65536 bytes), the same limit as the
extension SDK (`wire::MAX_FRAME`, ext-sdk 0.1.17). conn reads and discards
a frame that is larger, or a frame with an unknown kind. Then it reads the
next frame. conn ignores a data frame with a length of 0.

The limit is 64 KiB because the MQTT client gives each packet 5 s to go
into the socket. A 256 KiB frame needs about 400 kbit/s of upload for
that, and weak cellular links are slower. On a simulated link with up to
5% packet loss, the kernel took a 64 KiB frame in at most 2.8 s at
64 kbit/s. A 256 KiB frame took 7.4 s at 256 kbit/s, which ends the
session.

## Messages from conn to the extension

All messages from conn are kind 1.

1. `conn_state`: `{"type":"conn_state","connected":true,"device_id":"..."}`.
   conn sends it when it connects to the socket, and each time the MQTT
   state changes.
2. A command from `cmd/<id>` with `"type":"command"`. conn sends it to the
   extension when `command` starts with `<key>.`, for example
   `observability.send_now`.
3. A `data_ack` from `cmd/<id>`. conn sends it to the extension when the
   `extension` field is the extension key.

conn sends the server message unchanged, as compact JSON. A message that
is larger than 64 KiB as compact JSON is not sent, because the extension
closes its socket on such a packet. For a command, conn publishes this
result on `event/<id>`:

```json
{"type":"command_result","id":"<command id>","ok":false,"error":"command_too_large"}
```

A message for an extension without a socket goes to `[local_handler]`, as
before. This includes commands with no extension prefix.

If `[local_handler]` is not configured, conn answers a command for an
extension without a socket at once. It publishes this result on
`event/<id>`:

```json
{"type":"command_result","id":"<command id>","ok":false,"error":"extension_unavailable"}
```

This result tells Connect that the extension is not installed or not
running. Connect then does not wait for the command to expire. A socket
that is in the directory but not accepting connections is different: conn
holds the messages for it (see the next paragraph).

While the extension is not connected, conn holds at most 64 messages for it.
If more messages come, conn drops the oldest one. Delivery is at most once.

conn publishes `extension_unavailable` (the result above) for each command
that it drops before the extension answers it:

1. The queue for the extension (256 messages) is full.
2. conn drops the oldest held command.
3. The socket file is removed. This includes the commands that conn holds
   or queues, and the commands that the extension got but did not answer.
4. conn may not connect to the socket (see "Socket location").

## Messages from the extension to conn

### Control (kind 1)

conn publishes the object on `event/<id>` at QoS 1, as compact JSON. conn
publishes the object that it checked, not the bytes that the extension
sent. Thus the order of the keys can change. If the object has a key two
times, conn keeps the last value.

The object must have a string `type`. conn accepts only these types:

1. `command_ack`
2. `command_log`
3. `command_result`
4. `command_refresh`
5. `<key>.<name>`, with the key of the extension that sent it

conn drops all other types. This includes the types that conn publishes
itself: `shadow`, `update_result`, `tunnel_*` and `presence`.

A `command_*` event must have the `id` of a command that conn sent to this
extension. conn drops a reply for a command that it sent to a different
extension, or that it did not send. After the `command_result`, the command
is closed, and conn drops more replies for it. conn keeps the ids of 256
open commands for each extension. It forgets the oldest beyond that. conn
keeps the ids in memory only: after conn restarts, it drops the replies for
commands from before the restart.

Control events use the same queue as `[local_handler]` events (64 events).
When this queue is full, conn stops reading the socket.

Control events also share the data window (see the next section) with
data frames. Each event counts its payload plus 4 KiB until the broker
sends the PUBACK for it. Thus a full window holds at most 18 events. conn's
own messages (shadow, `update_result`, `tunnel_*` and the replies of conn)
do not use the window. They wait behind at most one window of extension
traffic. Events go before data frames.

### Data (kind 2)

conn publishes the payload unchanged on `data/<id>/<key>` at QoS 1. conn
does not read or change the payload.

Data has its own queue, separate from the events of conn:

1. Each extension can have at most 256 KiB of data in conn (payload bytes
   plus 256 bytes for each frame), four frames of the largest size. Live
   frames (for example a log stream) get no `data_ack`, so this is the
   most data that can still go out after the extension stops a stream:
   32 s at 64 kbit/s. A frame counts from the socket read until
   the broker sends the PUBACK for it, or until the MQTT session ends. When
   the budget is full, conn stops reading the socket of that extension.
2. conn publishes data only when its own outbox and the event queue are
   empty.
3. The data window limits the data and the events that the broker did not
   acknowledge, for all extensions together: 72 KiB, with 8 KiB of it
   charged for each data frame. Thus it holds one frame of the largest
   size, or up to 8 small frames. The window holds at most 64 KiB of
   payload. conn's own messages (shadow, `tunnel_ack`, `update_result`
   and the replies of conn) wait behind at most this much extension
   traffic.
4. conn never waits to publish data. If the MQTT request queue is full,
   conn drops the frame. The MQTT session continues. The extension sends
   the frame again when it gets no `data_ack`.
5. The MQTT client gives each packet 5 s to go into the socket. The
   window has room for only one frame of the largest size (64 KiB), so a
   frame waits until the frame before it is acknowledged. On a simulated
   link with up to 5% packet loss, the kernel took a 64 KiB frame in at
   most 1.2 s at 256 kbit/s and 2.8 s at 64 kbit/s.
   The longest time that one of conn's own messages waits behind
   extension traffic is the time to send one window (64 KiB of payload,
   about 67 KiB with MQTT, TLS and TCP overhead):

   | # | Upload | Without packet loss | With up to 5% packet loss |
   |---|---|---|---|
   | 1 | 256 kbit/s | about 2 s | about 4 s |
   | 2 | 64 kbit/s | about 9 s | 9 to 13 s |

   With the 256 KiB limit and its 288 KiB window, these were about 9 s and
   34 s without packet loss, and the session ended below about 400 kbit/s.
6. If the broker sends no PUBACK for a data frame or an extension event in
   120 s, conn writes an error to the log and ends the MQTT session, then
   connects again. The MQTT client cannot use the packet id of that
   message again in the same session, so without this the message would
   stop all extension traffic, and later conn's own messages.

## Updates

While an update is in progress, conn drops the data frames of all
extensions. conn continues to read the extension sockets, so control frames (for example
`command_result` and `<key>.state`) continue to flow. An update is in
progress in these cases:

1. conn applies a runtime update (`AddFromUrl` to avocadoctl). This
   includes the OS write when the runtime needs a new OS.
2. The new OS is in its health trial: the avocadoctl OS update marker
   `/var/lib/avocado/pending-update.json` has `"phase":"trial"`.

conn does not hold data for the other phases of the marker. avocadoctl
keeps the marker in `writing` after a failed artifact write, and in
`activated` until the reboot, which an operator can defer. A marker that
conn cannot parse does not hold data.

conn also drops data frames that were in its queue when the update started.
The data in the data window (at most 64 KiB) was already given to the MQTT
client, and it still goes out.
conn counts the dropped frames and writes the total to the log when the
update ends. The extension gets no `data_ack` for a dropped frame. Thus it
sends the frame again after its `data_ack` timeout (60 s).

The marker file check is for this version only. When avocado-conn PR #35
merges, conn will use the trial state from that change instead.

## Example extension loop

1. Listen on `/run/avocado/extension-sockets/<key>.sock` with mode 0600.
2. Accept the connection from conn. Read `conn_state`.
3. Send data frames (kind 2). Keep each frame until its `data_ack` comes.
4. If no `data_ack` comes in 60 s, send the frame again.
5. For each command, send `command_ack`, then `command_result`.
