# `std/net/http.ml`

[Home](README.md) · [Files](Files.md)

A single-request HTTP/1.1 client with streamed response bodies.

Package: [`std.net.http`](Package-std-net-http-280066387.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/net.ml` as `net` → [std/net.ml](File-std-net-ml-1989130045.md)
- `std/net/url.ml` as `urls` → [std/net/url.ml](File-std-net-url-ml-640964499.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)
- `std/string_builder.ml` as `builders` → [std/string_builder.ml](File-std-string-builder-ml-412876577.md)
- `std/tls.ml` as `tls` → [std/tls.ml](File-std-tls-ml-2076630303.md)

## Declarations

<a id="constant-constant-std-net-http-http-err-const-http-err-2741-std-net-http-ml-1313730676"></a>
### HTTP_ERR

```ml
const HTTP_ERR = 2741
```

HTTP protocol or client argument error.


Source: `std/net/http.ml:14`

<a id="function-function-std-net-http-open-function-open-method-address-headers-body-void-timeoutmilliseconds-10000-std-net-http-ml-1761961387"></a>
### open

```ml
function open(method, address, headers = [], body = void, timeoutMilliseconds = 10000)
```

Open an HTTP or HTTPS request and return its streamed response. HTTPS uses the native TLS provider with standard certificate and name validation.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `method` | `dynamic` | — | HTTP method token, such as GET or POST. |
| `address` | `dynamic` | — | Absolute HTTP or HTTPS URL. |
| `headers` | `dynamic` | <code>&#91;&#93;</code> | Optional pairs of request header names and values. |
| `body` | `dynamic` | <code>void</code> | Optional request bytes or UTF-8 string. |
| `timeoutMilliseconds` | `dynamic` | <code>10000</code> | Timeout for connect and individual socket operations. |


Source: `std/net/http.ml:340`

- [std.net.http.Response](Type-std-net-http-response-1840113620.md) — struct
