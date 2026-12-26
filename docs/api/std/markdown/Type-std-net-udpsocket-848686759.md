# `std.net.UdpSocket`

[Home](README.md) · [Source file](File-std-net-ml-1989130045.md)

<a id="struct-struct-std-net-udpsocket-struct-udpsocket-std-net-ml-989214751"></a>
## UdpSocket

```ml
struct UdpSocket
```

Owned UDP socket for datagram sends and receives.


Source: `std/net.ml:1607`

## Members

<a id="method-method-std-net-udpsocket-bind-function-bind-port-std-net-ml-16149974"></a>
### bind

```ml
function bind(port)
```

Bind to all local IPv4 addresses on the selected port.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `port` | `dynamic` | — | Local UDP port; zero asks the OS to choose one. |


Source: `std/net.ml:1622`

<a id="method-method-std-net-udpsocket-bindaddress-function-bindaddress-host-port-std-net-ml-843368174"></a>
### bindAddress

```ml
function bindAddress(host, port)
```

Bind to a dotted IPv4 interface address and port.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Dotted IPv4 address. |
| `port` | `dynamic` | — | Local port or zero. |


Source: `std/net.ml:1669`

<a id="method-method-std-net-udpsocket-close-function-close-std-net-ml-573356093"></a>
### close

```ml
function close()
```

Close the datagram socket once; repeat calls return true.


Source: `std/net.ml:1738`

<a id="field-field-std-net-udpsocket-closed-closed-std-net-ml-1054460201"></a>
### closed

```ml
closed
```

Whether the socket was closed.


Source: `std/net.ml:1611`

<a id="field-field-std-net-udpsocket-handle-handle-std-net-ml-1387425801"></a>
### handle

```ml
handle
```

Native datagram socket.


Source: `std/net.ml:1609`

<a id="method-method-std-net-udpsocket-isclosed-function-isclosed-std-net-ml-913489813"></a>
### isClosed

```ml
function isClosed()
```

Report the datagram socket's closed state.


Source: `std/net.ml:1747`

<a id="method-method-std-net-udpsocket-localport-function-localport-std-net-ml-1876683785"></a>
### localPort

```ml
function localPort()
```

Return the bound local port.


Source: `std/net.ml:1675`

<a id="static_method-static-method-std-net-udpsocket-open-static-function-open-std-net-ml-1892000052"></a>
### open

```ml
static function open()
```

Create an unbound IPv4 datagram socket.


Source: `std/net.ml:1614`

<a id="method-method-std-net-udpsocket-rawhandle-function-rawhandle-std-net-ml-786980077"></a>
### rawHandle

```ml
function rawHandle()
```

Returns the native socket while it remains open.


Source: `std/net.ml:1732`

<a id="method-method-std-net-udpsocket-receivefrom-function-receivefrom-maxbytes-std-net-ml-1219401990"></a>
### receiveFrom

```ml
function receiveFrom(maxBytes)
```

Receive [bytes, peerIp, peerPort].

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `maxBytes` | `dynamic` | — | Maximum datagram size. |


Source: `std/net.ml:1652`

<a id="method-method-std-net-udpsocket-receivefrominto-function-receivefrominto-destination-destinationoffset-count-std-net-ml-1258266449"></a>
### receiveFromInto

```ml
function receiveFromInto(destination, destinationOffset, count)
```

Receive into an existing buffer and return [count, peerIp, peerPort].

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `destination` | `dynamic` | — | Destination byte buffer. |
| `destinationOffset` | `dynamic` | — | First byte to overwrite. |
| `count` | `dynamic` | — | Maximum bytes to receive. |


Source: `std/net.ml:1661`

<a id="method-method-std-net-udpsocket-sendto-function-sendto-host-port-data-std-net-ml-1361609212"></a>
### sendTo

```ml
function sendTo(host, port, data)
```

Send one datagram to an IPv4 peer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Dotted IPv4 address or localhost. |
| `port` | `dynamic` | — | Destination port. |
| `data` | `dynamic` | — | Bytes or UTF-8 text to send. |


Source: `std/net.ml:1645`

<a id="method-method-std-net-udpsocket-setbroadcast-function-setbroadcast-enabled-std-net-ml-428787652"></a>
### setBroadcast

```ml
function setBroadcast(enabled)
```

Enable or disable broadcast packets.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `dynamic` | — | True to allow broadcast datagrams. |


Source: `std/net.ml:1689`

<a id="method-method-std-net-udpsocket-setdontroute-function-setdontroute-enabled-std-net-ml-1771616640"></a>
### setDontRoute

```ml
function setDontRoute(enabled)
```

Restrict packets to directly connected networks.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `dynamic` | — | True to bypass routing. |


Source: `std/net.ml:1696`

<a id="method-method-std-net-udpsocket-setipv4ttl-function-setipv4ttl-ttl-std-net-ml-1222588969"></a>
### setIPv4Ttl

```ml
function setIPv4Ttl(ttl)
```

Set the IPv4 time-to-live.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `ttl` | `dynamic` | — | Requested time-to-live. |


Source: `std/net.ml:1703`

<a id="method-method-std-net-udpsocket-setnonblocking-function-setnonblocking-enabled-std-net-ml-2016524636"></a>
### setNonBlocking

```ml
function setNonBlocking(enabled)
```

Enable or disable nonblocking I/O.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `dynamic` | — | True for nonblocking mode. |


Source: `std/net.ml:1710`

<a id="method-method-std-net-udpsocket-setportunreachablereporting-function-setportunreachablereporting-enabled-std-net-ml-440796190"></a>
### setPortUnreachableReporting

```ml
function setPortUnreachableReporting(enabled)
```

Control whether Windows reports ICMP port-unreachable messages.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `dynamic` | — | True to report ICMP port-unreachable. |


Source: `std/net.ml:1717`

<a id="method-method-std-net-udpsocket-setreceivetimeout-function-setreceivetimeout-milliseconds-std-net-ml-1810795555"></a>
### setReceiveTimeout

```ml
function setReceiveTimeout(milliseconds)
```

Set the datagram receive timeout in milliseconds.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `milliseconds` | `dynamic` | — | Maximum wait time. |


Source: `std/net.ml:1629`

<a id="method-method-std-net-udpsocket-setreuseaddress-function-setreuseaddress-enabled-std-net-ml-2144050096"></a>
### setReuseAddress

```ml
function setReuseAddress(enabled)
```

Enable or disable address reuse before binding.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `dynamic` | — | True to allow address reuse. |


Source: `std/net.ml:1682`

<a id="method-method-std-net-udpsocket-setsendtimeout-function-setsendtimeout-milliseconds-std-net-ml-708661663"></a>
### setSendTimeout

```ml
function setSendTimeout(milliseconds)
```

Set the datagram send timeout in milliseconds.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `milliseconds` | `dynamic` | — | Maximum wait time. |


Source: `std/net.ml:1636`

<a id="method-method-std-net-udpsocket-tryreceivefrominto-function-tryreceivefrominto-destination-destinationoffset-count-std-net-ml-1408492423"></a>
### tryReceiveFromInto

```ml
function tryReceiveFromInto(destination, destinationOffset, count)
```

Return [receivedCount, peerIp, peerPort], or void when a nonblocking socket has no datagram.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `destination` | `dynamic` | — | Destination byte buffer. |
| `destinationOffset` | `dynamic` | — | First byte to overwrite. |
| `count` | `dynamic` | — | Maximum bytes to receive. |


Source: `std/net.ml:1726`
