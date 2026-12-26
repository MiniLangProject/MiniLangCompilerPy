# `std/net/url.ml`

[Home](README.md) · [Files](Files.md)

HTTP URL parsing and percent encoding.

Package: [`std.net.url`](Package-std-net-url-235682356.md)

Reachable from entry: **no**

## Imports

- `std/net/_ipv6.ml` as `ipv6` → [std/net/_ipv6.ml](File-std-net-ipv6-ml-415296604.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)
- `std/string_builder.ml` as `builders` → [std/string_builder.ml](File-std-string-builder-ml-412876577.md)

## Declarations

<a id="function-function-std-net-url-parse-function-parse-text-std-net-url-ml-1843437912"></a>
### parse

```ml
function parse(text)
```

Parse an absolute HTTP or HTTPS URL with an ASCII or punycoded host.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | URL; percent-encode non-ASCII path and query text before parsing. |


Source: `std/net/url.ml:120`

<a id="function-function-std-net-url-percentdecode-function-percentdecode-text-std-net-url-ml-971662596"></a>
### percentDecode

```ml
function percentDecode(text)
```

Decode percent escapes into bytes. A plus sign is an ordinary byte.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | Encoded component. |


Source: `std/net/url.ml:76`

<a id="function-function-std-net-url-percentencode-function-percentencode-value-std-net-url-ml-1598480638"></a>
### percentEncode

```ml
function percentEncode(value)
```

Percent-encode all bytes outside the URI unreserved set.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | String or bytes to encode as one component. |


Source: `std/net/url.ml:59`

- [std.net.url.Url](Type-std-net-url-url-215785567.md) — struct
<a id="constant-constant-std-net-url-url-err-const-url-err-2740-std-net-url-ml-2074122853"></a>
### URL_ERR

```ml
const URL_ERR = 2740
```

Invalid URL or percent escape.


Source: `std/net/url.ml:10`
