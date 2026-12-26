# `std/time/rfc3339.ml`

[Home](README.md) · [Files](Files.md)

RFC 3339 timestamps with millisecond precision and explicit offsets.

Package: [`std.time.rfc3339`](Package-std-time-rfc3339-1145975720.md)

Reachable from entry: **no**

## Imports

- `std/fmt.ml` as `fmt` → [std/fmt.ml](File-std-fmt-ml-2123112301.md)
- `std/time.ml` as `time` → [std/time.ml](File-std-time-ml-975894601.md)

## Declarations

<a id="function-function-std-time-rfc3339-format-function-format-value-std-time-rfc3339-ml-1701997356"></a>
### format

```ml
function format(value)
```

Format a Timestamp with a three-digit fraction and an explicit offset.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Timestamp to format. |


Source: `std/time/rfc3339.ml:107`

<a id="function-function-std-time-rfc3339-fromunixmillis-function-fromunixmillis-milliseconds-std-time-rfc3339-ml-1092904985"></a>
### fromUnixMillis

```ml
function fromUnixMillis(milliseconds)
```

Create a UTC timestamp from Unix milliseconds.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `milliseconds` | `dynamic` | — | Signed milliseconds since the Unix epoch. |


Source: `std/time/rfc3339.ml:96`

<a id="function-function-std-time-rfc3339-parse-function-parse-text-std-time-rfc3339-ml-858218684"></a>
### parse

```ml
function parse(text)
```

Parse a timestamp with Z or a signed hour/minute offset. Extra fractional digits are truncated to milliseconds. Leap seconds are unsupported.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | RFC 3339 timestamp. |


Source: `std/time/rfc3339.ml:48`

- [std.time.rfc3339.Timestamp](Type-std-time-rfc3339-timestamp-2130022602.md) — struct
<a id="constant-constant-std-time-rfc3339-timestamp-err-const-timestamp-err-2752-std-time-rfc3339-ml-136461288"></a>
### TIMESTAMP_ERR

```ml
const TIMESTAMP_ERR = 2752
```

Invalid RFC 3339 timestamp.


Source: `std/time/rfc3339.ml:9`
