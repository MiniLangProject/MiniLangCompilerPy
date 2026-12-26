# `std/log.ml`

[Home](README.md) · [Files](Files.md)

Level-filtered logging with per-logger output callbacks.

Package: [`std.log`](Package-std-log-158447334.md)

Reachable from entry: **no**

## Imports

- `std/time.ml` as `time` → [std/time.ml](File-std-time-ml-975894601.md)
- `std/time/rfc3339.ml` as `timestamps` → [std/time/rfc3339.ml](File-std-time-rfc3339-ml-63079257.md)

## Declarations

<a id="function-function-std-log-create-function-create-minimumlevel-level-info-sink-void-std-log-ml-679204505"></a>
### create

```ml
function create(minimumLevel = Level.INFO, sink = void)
```

Create a logger with a minimum severity and optional custom output.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `minimumLevel` | `dynamic` | <code>Level&#46;INFO</code> | Lowest Level forwarded to the sink. |
| `sink` | `dynamic` | <code>void</code> | Callable receiving a Record, or void for console output. |


Source: `std/log.ml:83`

<a id="function-function-std-log-format-function-format-entry-std-log-ml-2138629098"></a>
### format

```ml
function format(entry)
```

Format one record as a timestamp, severity and message.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `entry` | `dynamic` | — | Log record received by a sink. |


Source: `std/log.ml:67`

- [std.log.Level](Type-std-log-level-167943470.md) — enum
- [std.log.Logger](Type-std-log-logger-1400996812.md) — struct
- [std.log.Record](Type-std-log-record-621214093.md) — struct
