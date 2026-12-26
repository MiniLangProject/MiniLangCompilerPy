# `std.net.http.Response`

[Home](README.md) · [Source file](File-std-net-http-ml-1983328690.md)

<a id="struct-struct-std-net-http-response-struct-response-std-net-http-ml-25204396"></a>
## Response

```ml
struct Response
```

Status and headers of one HTTP response, with an owned body stream.


Source: `std/net/http.ml:39`

## Members

<a id="field-field-std-net-http-response-chunkending-chunkending-std-net-http-ml-57871557"></a>
### chunkEnding

```ml
chunkEnding
```

Whether chunk data must be followed by a CRLF.


Source: `std/net/http.ml:51`

<a id="method-method-std-net-http-response-close-function-close-std-net-http-ml-169587015"></a>
### close

```ml
function close()
```

Release the response and its connection. Repeated calls are harmless.


Source: `std/net/http.ml:106`

<a id="field-field-std-net-http-response-closed-closed-std-net-http-ml-432671781"></a>
### closed

```ml
closed
```

Whether the connection has been released.


Source: `std/net/http.ml:53`

<a id="method-method-std-net-http-response-header-function-header-name-std-net-http-ml-1412517862"></a>
### header

```ml
function header(name)
```

Return the first value for a case-insensitive header name, or void.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Header field name. |


Source: `std/net/http.ml:57`

<a id="field-field-std-net-http-response-headers-headers-std-net-http-ml-681142725"></a>
### headers

```ml
headers
```

Header pairs with lowercase names in wire order.


Source: `std/net/http.ml:43`

<a id="field-field-std-net-http-response-mode-mode-std-net-http-ml-584098031"></a>
### mode

```ml
mode
```

Response body framing.


Source: `std/net/http.ml:47`

<a id="method-method-std-net-http-response-read-function-read-maximumbytes-std-net-http-ml-5520268"></a>
### read

```ml
function read(maximumBytes)
```

Read at most the requested body bytes. Empty bytes indicate EOF.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maximumBytes` | `dynamic` | — | Positive upper bound on the next chunk. |


Source: `std/net/http.ml:67`

<a id="method-method-std-net-http-response-readall-function-readall-maximumbytes-std-net-http-ml-1825707974"></a>
### readAll

```ml
function readAll(maximumBytes)
```

Read the remaining body with an explicit byte limit.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maximumBytes` | `dynamic` | — | Hard limit on the combined output. |


Source: `std/net/http.ml:80`

<a id="field-field-std-net-http-response-remaining-remaining-std-net-http-ml-182426301"></a>
### remaining

```ml
remaining
```

Bytes remaining in the current body or chunk.


Source: `std/net/http.ml:49`

<a id="field-field-std-net-http-response-status-status-std-net-http-ml-1815160085"></a>
### status

```ml
status
```

Numeric HTTP status code.


Source: `std/net/http.ml:41`

<a id="field-field-std-net-http-response-transport-transport-std-net-http-ml-443985861"></a>
### transport

```ml
transport
```

Socket and input buffer.


Source: `std/net/http.ml:45`
