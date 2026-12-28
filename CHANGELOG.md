# Changelog

All notable changes to avocado-conn and the `avocado-ext-connect` extension.
The extension version tracks the program version in `Cargo.toml`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- A runtime update that fails to fetch is retried after 30 s, 1 min, 2 min
  and 5 min before `update_result` reports the failure. Without this, a moment
  of no DNS left the device waiting for Connect to send the update again, ten
  minutes or more later. Other failures are reported at once.
- Reboot-pending reporting. When avocadoctl applies an update and reports
  `rebootRequired: true` (it is waiting for a reboot, e.g. under
  `reboot = "manual"`), `update_result` carries `success: true` and
  `"reboot_required": true`, and the "runtime update applied successfully"
  log line records `reboot_required`. While a runtime waits for a reboot,
  the device shadow (the shadow sent on connect, after an update and
  when rat availability changes) carries
  `pending_reboot: {runtime_id, runtime_name, runtime_version}`.
  The `runtime_*` fields keep naming the running runtime. Both keys are
  absent when nothing is pending. When the runtime list cannot be read, the
  shadow keeps the `pending_reboot` conn last knew. Its three fields are null
  when an update asked for a reboot and the list has not named the runtime
  yet. conn does not keep the value across its own restart: until the list is
  read again, the shadow has no `pending_reboot`.
- `reboot_required` in `update_result` is for the server: conn publishes that
  event only on `event/<device_id>`. A client on the device that waits for the
  reboot must read `rebootRequired` in avocadoctl's own reply instead. Under
  `reboot = "manual"` the device stays up, so `success: true` does not mean the
  new OS is running. While the reboot is pending the shadow still carries
  `pending_reboot`, even when no runtime is active.
- A refusal with the avocadoctl error `RebootPending` is reported with
  `success: false` and an error beginning `RebootPending: <runtime id>`.
- An avocadoctl that does not send `rebootRequired` behaves as before: no
  `reboot_required` in `update_result` and no `pending_reboot` in the shadow.
- Update outcome reporting. conn reads `avocadoctl --output json update
  status` and publishes an `update_outcome` event
  (`{type, update_id, outcome, runtime_id, recorded_at}`) after the shadow on
  every connection, and again within 15 seconds of a change while connected.
  A record that has not changed is not published twice. While a runtime is in
  its health trial the shadow carries `trial: {runtime_id, update_id}`, and
  the `runtime_*` fields keep naming the active runtime; a shadow is sent when
  a trial starts or ends. A failed or timed-out status read is logged once and
  changes nothing. When avocadoctl reports a `deployment_id`, the event and the
  shadow's `trial` carry it, so the server can match them with the deployment
  that caused the update.
- The `avocadoctl_bin` setting names the avocadoctl command that is run for
  the update status. It defaults to `avocadoctl`.
- A refusal with the avocadoctl error `RuntimeRejected` is reported as an
  `update_result` with `success: false` and an error beginning
  `RuntimeRejected: <runtime id>`.
- An older avocadoctl that has no `update status` command, or reports no
  outcome record, behaves as before: no `update_outcome` event and no `trial`
  in the shadow.

### Security

- Bump `x25519-dalek` to 3 (`curve25519-dalek` 5.1.0) for RUSTSEC-2026-0620,
  and `serde_json` to 1.0.157 for RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
  RUSTSEC-2026-0659.
- Bump `tokio` to 1.53.3 for RUSTSEC-2026-0386.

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
