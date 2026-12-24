# Device shadow

avocado-conn publishes the device shadow on `event/<id>` at QoS 1. The
shadow is one flat JSON object. conn publishes it when MQTT connects, after
a runtime update, when the availability of `rat` changes, and when the set
of extension sockets changes.

```json
{"type":"shadow","tunnels":true,"keepalive_secs":30,"extensions":["logging","observability"],"target":"raspberrypi4","runtime_id":"...","runtime_name":"...","runtime_version":"...","root_version":1}
```

| # | Field | Type | Value |
|---|---|---|---|
| 1 | `type` | string | Always `shadow`. |
| 2 | `tunnels` | bool | True when `rat` is available, so the device can open tunnels. |
| 3 | `keepalive_secs` | int | The MQTT keepalive interval. |
| 4 | `extensions` | array of strings | The sorted keys of the extensions with a socket. See `docs/extension-sockets.md`. |
| 5 | `target` | string | The Avocado target of the device. The field is not there on older images. |
| 6 | `runtime_id`, `runtime_name`, `runtime_version` | string or null | The active runtime, from avocadoctl or the `[runtime]` config. A value that the source does not give is `null`. If neither avocadoctl nor the config gives a runtime, the three fields are not there. |
| 7 | `root_version` | int | The version of the TUF `root.json`, from avocadoctl. The field is not there when avocadoctl does not give it. |

## Target

The target is the same value as the avocado-cli target, for example
`raspberrypi4` or `qemux86-64`. conn reads it from the `AVOCADO_TARGET` line
of `/etc/os-release`. If that file does not exist, conn reads
`/usr/lib/os-release`. Quoted values are accepted.

conn reads the target once at start. The target changes only with an OS
update, and conn restarts after an OS update.

If the line is missing or empty, the shadow has no `target` field. Images
built before `AVOCADO_TARGET` was added to os-release send no target.
