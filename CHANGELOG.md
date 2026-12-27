# Changelog

All notable changes to avocado-conn and the `avocado-ext-connect` extension.
The extension version tracks the program version in `Cargo.toml`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The shadow has `"target"`: the device's Avocado target from
  `AVOCADO_TARGET` in `/usr/lib/os-release`. conn does not read
  `/etc/os-release`, because a configuration extension can replace it.
  Images without that line send no `target`. See
  `docs/device-shadow.md`.
- Extension sockets: conn connects to each socket in
  `/run/avocado/extension-sockets/` (scanned at start and every 5 s). It
  sends `<key>.` commands, matching `data_ack` messages and `conn_state` to the
  extension, publishes the extension's control events on `event/<id>`, and
  publishes its data frames unchanged on `data/<id>/<key>`. Data frames are
  at most 64 KiB, the limit of ext-sdk 0.1.17, so a frame reaches the
  broker inside the 5 s MQTT timeout on slow cellular links. A command
  larger than 64 KiB is not sent to the extension and gets
  `command_too_large`. Data has its own budget (256 KiB for each extension,
  held until the broker's PUBACK) and a 72 KiB window of unacknowledged data
  (one frame of the largest size),
  goes after conn's own messages, never makes conn wait, and is dropped
  while the new OS is in its health trial or conn applies a runtime update
  (control frames continue). Extension and `[local_handler]` events share
  that window, so conn's own messages wait behind at most one window. A
  data frame or event with no PUBACK in 120 s ends the MQTT session. No
  config needed. With no sockets, nothing changes. See `docs/extension-sockets.md`.
- conn accepts an extension socket only when the listening process runs as
  root (`SO_PEERCRED`). It publishes an extension's `command_*` replies only
  for commands that it sent to that extension, and answers
  `extension_unavailable` for each command that it drops before the
  extension answers.
- Without `[local_handler]`, a `<key>.` command for an extension with no
  socket gets `command_result` with `"ok":false` and
  `"error":"extension_unavailable"` at once, so Connect does not wait for
  it to expire. With `[local_handler]` configured, nothing changes.
- The shadow has `"extensions"`: the sorted keys of the extensions with a
  socket, for example `["logging","observability"]`. conn publishes a new
  shadow when this set changes.

## [0.3.0] - 2026-11-16

### Added

- `claim_token_file`: read the claim token from a file instead of
  `claim_token`, e.g. one placed on `/var` at provision so the token stays
  out of the image and extensions. With `remove_claim_token_file = true`,
  conn deletes the file once the claim credentials are saved. Both are off
  by default. A claimed device ignores the file; an unclaimed one with no
  file idles until restarted instead of crash-looping (#27).

### Fixed

- A tunnel whose local setup fails is nacked (`prepare_failed: <error>`)
  instead of left hanging (#26).
- A repeated `tunnel_request` for a pending tunnel gets the same ack and
  configure, so server re-sends are safe (#26).
- conn starts after `avocado-rat.service`, and a missed rat probe at startup
  is retried every 2 s for 10 s before settling to 30 s (#26).

### Security

- Bump `quinn-udp` to 0.5.16 for RUSTSEC-2026-0538 (#28).

## [0.2.0] - 2026-11-10

### Added

- Optional local handler bridge over a Unix socket (`[local_handler] socket`).
  Off unless configured (#23).
  - Server messages whose string `type` conn doesn't handle are written to the
    socket as compact JSON, one line each.
  - Each line the handler writes back is published on `event/{device_id}` if
    it's a JSON object with a string `type`. Reserved types (`shadow`,
    `update_result`, `tunnel_*`), malformed lines and lines near 1 MiB or
    larger are dropped.
- `[tunnel] rat_timeout_secs` (default 30): how long to wait for `rat` before
  giving up on a request (#25).

### Changed

- MQTT accepts and sends packets up to 1 MiB (#23).
- Runtime updates run one at a time. Nudges that arrive mid-update are
  coalesced into one more pass instead of starting a second update (#16).

### Fixed

- The claimed state is written durably with mode 0600, and never into a stale
  temp file (#23).
- `tunnel_close` carries `tunnel_id`, so the server closes torn-down
  tunnels (#21).
- A hung `rat` no longer stops command handling: requests time out (#25).

### Removed

- The unused WebSocket module (#22).

### Security

- Bump `webpki-roots` and `rustls-webpki` for the eMudhra distrust, and clear
  `cargo audit` (#20).

## [0.1.1] - 2026-09-03

### Changed

- Publish the extension to the 2026/next and 2024/next channels (#17).

## [0.1.0] - 2026-06-24

### Added

- Device claim flow with automatic credential provisioning (#1).
- Active runtime queried via varlink on startup and after an update (#2).
- MQTT over TLS (#5).
- `reclaim_pending` is treated as transient and honours retry-after (#11).
- Packaged and published as the `avocado-ext-connect` extension (#14).

### Fixed

- `tunnel_configure` carries `tunnel_id` (#3).
- The `rat` socket is re-probed so tunnel capability heals itself (#4).
- A 4xx on device claim is terminal, and `Retry-After` is honoured (#7).
- A single rustls 0.23 crypto provider (#12).

[Unreleased]: https://github.com/avocado-linux/avocado-conn/compare/0.3.0...HEAD
[0.3.0]: https://github.com/avocado-linux/avocado-conn/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/avocado-linux/avocado-conn/compare/0.1.1...0.2.0
[0.1.1]: https://github.com/avocado-linux/avocado-conn/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/avocado-linux/avocado-conn/releases/tag/0.1.0
