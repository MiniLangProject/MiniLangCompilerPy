# `std.log.Logger`

[Home](README.md) · [Source file](File-std-log-ml-975626106.md)

<a id="struct-struct-std-log-logger-struct-logger-std-log-ml-1548493119"></a>
## Logger

```ml
struct Logger
```

A level threshold and a callback for delivered messages.


Source: `std/log.ml:27`

## Members

<a id="method-method-std-log-logger-debug-function-debug-message-std-log-ml-2014835808"></a>
### debug

```ml
function debug(message)
```

Write a debug entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `message` | `dynamic` | — | Message text. |


Source: `std/log.ml:47`

<a id="method-method-std-log-logger-info-function-info-message-std-log-ml-1999309242"></a>
### info

```ml
function info(message)
```

Write an informational entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `message` | `dynamic` | — | Message text. |


Source: `std/log.ml:50`

<a id="method-method-std-log-logger-logerror-function-logerror-message-std-log-ml-1876749838"></a>
### logError

```ml
function logError(message)
```

Write an error entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `message` | `dynamic` | — | Message text. |


Source: `std/log.ml:56`

<a id="field-field-std-log-logger-minimumlevel-minimumlevel-std-log-ml-578648223"></a>
### minimumLevel

```ml
minimumLevel
```

Lowest severity forwarded to the sink.


Source: `std/log.ml:29`

<a id="field-field-std-log-logger-sink-sink-std-log-ml-2000840525"></a>
### sink

```ml
sink
```

Callback invoked with the log record.


Source: `std/log.ml:31`

<a id="method-method-std-log-logger-warning-function-warning-message-std-log-ml-1192221418"></a>
### warning

```ml
function warning(message)
```

Write a warning entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `message` | `dynamic` | — | Message text. |


Source: `std/log.ml:53`

<a id="method-method-std-log-logger-write-function-write-level-message-std-log-ml-278695352"></a>
### write

```ml
function write(level, message)
```

Emit a log record when it meets the configured threshold.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `level` | `dynamic` | — | One of the Level constants. |
| `message` | `dynamic` | — | Message text. |


Source: `std/log.ml:36`
