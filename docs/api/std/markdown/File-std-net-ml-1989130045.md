# `std/net.ml`

[Home](README.md) · [Files](Files.md)

Provides the std net package.

Package: [`std.net`](Package-std-net-1906042111.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `octets` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/net/_ipv4.ml` as `lookup` → [std/net/_ipv4.ml](File-std-net-ipv4-ml-1749966118.md)
- `std/net/_ipv6.ml` as `lookup6` → [std/net/_ipv6.ml](File-std-net-ipv6-ml-415296604.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)
- `std/time.ml` as `time` → [std/time.ml](File-std-time-ml-975894601.md)

## Declarations

<a id="global-global-std-net-wsaready-wsaready-std-net-ml-508432610"></a>
### _wsaReady

```ml
_wsaReady
```

init() and cleanup() serialize this process-wide Winsock ownership flag on the same recursive monitor. Ordinary socket operations may call init() concurrently, but applications must not call cleanup() while sockets remain in use.


Source: `std/net.ml:366`

<a id="constant-constant-std-net-af-inet-const-af-inet-2-std-net-ml-2055161241"></a>
### AF_INET

```ml
const AF_INET = 2
```

Portable socket constants plus the few target-specific option values.


Source: `std/net.ml:59`

<a id="function-function-std-net-cleanup-synchronized-function-cleanup-std-net-ml-1900488416"></a>
### cleanup

```ml
synchronized function cleanup()
```

Cleans up the platform socket layer.


Source: `std/net.ml:401`

<a id="function-function-std-net-close-function-close-sock-std-net-ml-2027943708"></a>
### close

```ml
function close(sock)
```

Closes a socket handle.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |


Source: `std/net.ml:1173`

<a id="function-function-std-net-formatipv4-function-formatipv4-address-std-net-ml-446846538"></a>
### formatIPv4

```ml
function formatIPv4(address)
```

Format four IPv4 bytes as a dotted address.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `address` | `dynamic` | — | Four bytes in network order. |


Source: `std/net.ml:470`

<a id="function-function-std-net-formatipv6-function-formatipv6-address-std-net-ml-1287711430"></a>
### formatIPv6

```ml
function formatIPv6(address)
```

Format 16 IPv6 bytes using RFC 5952 rules.

Groups are lowercase without leading zeros, the longest run of zero
groups is compressed once with "::" (a single zero group is never
compressed and equal runs prefer the first one), and IPv4-mapped
addresses render as "::ffff:a.b.c.d". Deprecated IPv4-compatible
addresses keep their hexadecimal group representation. Input that is
not 16 bytes returns void.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `address` | `dynamic` | — | 16 IPv6 bytes in network order. |


Source: `std/net.ml:541`

<a id="function-function-std-net-init-synchronized-function-init-std-net-ml-1993957128"></a>
### init

```ml
synchronized function init()
```

Initializes the platform socket layer. Safe to call multiple times.


Source: `std/net.ml:376`

<a id="constant-constant-std-net-invalid-socket-const-invalid-socket-1-std-net-ml-28841423"></a>
### INVALID_SOCKET

```ml
const INVALID_SOCKET = -1
```

Track the invalid socket value used by this standard-library module.


Source: `std/net.ml:71`

<a id="constant-constant-std-net-ipproto-tcp-const-ipproto-tcp-6-std-net-ml-187059453"></a>
### IPPROTO_TCP

```ml
const IPPROTO_TCP = 6
```

Track the ipproto tcp value used by this standard-library module.


Source: `std/net.ml:66`

<a id="constant-constant-std-net-ipproto-udp-const-ipproto-udp-17-std-net-ml-364496229"></a>
### IPPROTO_UDP

```ml
const IPPROTO_UDP = 17
```

Track the ipproto udp value used by this standard-library module.


Source: `std/net.ml:68`

- [std.net.IPv4InterfaceAddress](Type-std-net-ipv4interfaceaddress-401059601.md) — struct
<a id="function-function-std-net-ipv4interfaces-function-ipv4interfaces-std-net-ml-1838917448"></a>
### ipv4Interfaces

```ml
function ipv4Interfaces()
```

Enumerate local IPv4 interface addresses on Windows or Linux.


Source: `std/net.ml:501`

<a id="function-function-std-net-lasterror-function-lasterror-std-net-ml-1066354328"></a>
### lastError

```ml
function lastError()
```

Returns the last platform socket error code.


Source: `std/net.ml:421`

<a id="function-function-std-net-localport-function-localport-sock-std-net-ml-1022846884"></a>
### localPort

```ml
function localPort(sock)
```

Return the bound local IPv4 port of a socket, or an error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |


Source: `std/net.ml:1239`

<a id="constant-constant-std-net-max-portable-socket-timeout-ms-const-max-portable-socket-timeout-ms-2147483647-std-net-ml-1169126477"></a>
### MAX_PORTABLE_SOCKET_TIMEOUT_MS

```ml
const MAX_PORTABLE_SOCKET_TIMEOUT_MS = 2147483647
```

Track the max portable socket timeout ms value used by this standard-library module.


Source: `std/net.ml:30`

<a id="constant-constant-std-net-net-err-const-net-err-200-std-net-ml-1405001009"></a>
### NET_ERR

```ml
const NET_ERR = 200
```

Track the net err value used by this standard-library module.


Source: `std/net.ml:36`

<a id="function-function-std-net-parseipv4-function-parseipv4-address-std-net-ml-615371526"></a>
### parseIPv4

```ml
function parseIPv4(address)
```

Parse a dotted IPv4 address into four bytes in network order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `address` | `dynamic` | — | Dotted IPv4 text. |


Source: `std/net.ml:447`

<a id="function-function-std-net-parseipv6-function-parseipv6-text-std-net-ml-2035798719"></a>
### parseIPv6

```ml
function parseIPv6(text)
```

Parse IPv6 text into 16 bytes in network order.

Accepts full and compressed forms ("::", "::1", "2001:db8::1"), an
embedded IPv4 tail ("::ffff:192.0.2.1") and an optional zone suffix
("fe80::1%3"). The zone is validated but not retained: the returned
bytes carry no zone information. Malformed text returns void.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | IPv6 address text. |


Source: `std/net.ml:528`

<a id="function-function-std-net-poll-function-poll-sockets-timeoutmilliseconds-std-net-ml-845829975"></a>
### poll

```ml
function poll(sockets, timeoutMilliseconds)
```

Wait until at least one listed socket is ready or the timeout expires.

Uses WSAPoll on Windows and poll(2) on Linux; MinUX reports void.
The result mirrors one entry per input socket as
[socket, readable, writable, failed]: readable reports POLLIN,
writable reports POLLOUT and failed folds POLLERR, POLLHUP and
POLLNVAL into one flag (on Windows the winsock2.h bits
POLLRDNORM/POLLRDBAND, POLLWRNORM and POLLERR/POLLHUP/POLLNVAL map
onto the same semantics). Invalid arguments or a platform error
return void. Sockets are polled for readability and writability only.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sockets` | `dynamic` | — | Array of socket handles. |
| `timeoutMilliseconds` | `dynamic` | — | Maximum wait in milliseconds (0..2147483647); zero checks once. |


Source: `std/net.ml:587`

<a id="function-function-std-net-resolve-function-resolve-host-std-net-ml-578928346"></a>
### resolve

```ml
function resolve(host)
```

Resolve a host name or address literal to address texts.

Uses the system resolver with AF_UNSPEC and lists IPv6 texts first,
then IPv4 dotted texts, without duplicates. Invalid input, a resolver
failure or an empty answer returns void. Name resolution may block.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Host name or literal address. |


Source: `std/net.ml:551`

<a id="function-function-std-net-resolveipv4-function-resolveipv4-host-std-net-ml-1410196832"></a>
### resolveIPv4

```ml
function resolveIPv4(host)
```

Return the first IPv4 address for a host as four bytes. Name resolution uses the Windows or Linux system resolver, and may block.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Host name or dotted IPv4 address. |


Source: `std/net.ml:478`

<a id="function-function-std-net-resolveipv6-function-resolveipv6-host-std-net-ml-811762508"></a>
### resolveIPv6

```ml
function resolveIPv6(host)
```

Resolve a host name or address literal to IPv6 texts only.

Uses the system resolver with AF_UNSPEC and removes duplicates. A
resolver failure returns void; a successful resolution without any
IPv6 record returns an empty list. Name resolution may block.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Host name or literal address. |


Source: `std/net.ml:566`

<a id="constant-constant-std-net-sd-both-const-sd-both-2-std-net-ml-1523704177"></a>
### SD_BOTH

```ml
const SD_BOTH = 2
```

Track the sd both value used by this standard-library module.


Source: `std/net.ml:108`

<a id="constant-constant-std-net-sd-receive-const-sd-receive-0-std-net-ml-89766859"></a>
### SD_RECEIVE

```ml
const SD_RECEIVE = 0
```

Track the sd receive value used by this standard-library module.


Source: `std/net.ml:104`

<a id="constant-constant-std-net-sd-send-const-sd-send-1-std-net-ml-702702094"></a>
### SD_SEND

```ml
const SD_SEND = 1
```

Track the sd send value used by this standard-library module.


Source: `std/net.ml:106`

<a id="function-function-std-net-setbroadcast-function-setbroadcast-sock-enabled-std-net-ml-1376110331"></a>
### setBroadcast

```ml
function setBroadcast(sock, enabled)
```

Enable or disable UDP broadcast.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `enabled` | `dynamic` | — | True to allow broadcast datagrams. |


Source: `std/net.ml:1252`

<a id="function-function-std-net-setdontroute-function-setdontroute-sock-enabled-std-net-ml-510431887"></a>
### setDontRoute

```ml
function setDontRoute(sock, enabled)
```

Restrict packets to directly connected networks on Windows or Linux.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `enabled` | `dynamic` | — | True to bypass routing. |


Source: `std/net.ml:1263`

<a id="function-function-std-net-setipv4ttl-function-setipv4ttl-sock-ttl-std-net-ml-270113182"></a>
### setIPv4Ttl

```ml
function setIPv4Ttl(sock, ttl)
```

Set the IPv4 packet time-to-live (1..255) on Windows or Linux.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `ttl` | `dynamic` | — | Requested time-to-live. |


Source: `std/net.ml:1278`

<a id="function-function-std-net-setkeepalive-function-setkeepalive-sock-enabled-std-net-ml-1531381615"></a>
### setKeepAlive

```ml
function setKeepAlive(sock, enabled)
```

Enable or disable TCP keepalive probes.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `enabled` | `dynamic` | — | Value supplied for `enabled`. |


Source: `std/net.ml:778`

<a id="function-function-std-net-setnodelay-function-setnodelay-sock-enabled-std-net-ml-976341439"></a>
### setNoDelay

```ml
function setNoDelay(sock, enabled)
```

Disable or enable Nagle's algorithm for latency-sensitive protocols.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `enabled` | `dynamic` | — | Value supplied for `enabled`. |


Source: `std/net.ml:785`

<a id="function-function-std-net-setnonblocking-function-setnonblocking-sock-enabled-std-net-ml-1970473387"></a>
### setNonBlocking

```ml
function setNonBlocking(sock, enabled)
```

Enable or disable nonblocking socket I/O on Windows or Linux.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `enabled` | `dynamic` | — | True for nonblocking mode. |


Source: `std/net.ml:1300`

<a id="function-function-std-net-setreceivetimeout-function-setreceivetimeout-sock-milliseconds-std-net-ml-2114040622"></a>
### setReceiveTimeout

```ml
function setReceiveTimeout(sock, milliseconds)
```

Configure the maximum blocking receive duration. Zero restores no timeout.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `milliseconds` | `dynamic` | — | Maximum duration in milliseconds. |


Source: `std/net.ml:812`

<a id="function-function-std-net-setreuseaddress-function-setreuseaddress-sock-enabled-std-net-ml-620588191"></a>
### setReuseAddress

```ml
function setReuseAddress(sock, enabled)
```

Enable or disable address reuse on an existing socket.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `enabled` | `dynamic` | — | Value supplied for `enabled`. |


Source: `std/net.ml:727`

<a id="function-function-std-net-setsendtimeout-function-setsendtimeout-sock-milliseconds-std-net-ml-739144534"></a>
### setSendTimeout

```ml
function setSendTimeout(sock, milliseconds)
```

Configure the maximum blocking send duration. Zero restores no timeout.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `milliseconds` | `dynamic` | — | Maximum duration in milliseconds. |


Source: `std/net.ml:819`

<a id="function-function-std-net-setudpportunreachablereporting-function-setudpportunreachablereporting-sock-enabled-std-net-ml-401942995"></a>
### setUdpPortUnreachableReporting

```ml
function setUdpPortUnreachableReporting(sock, enabled)
```

Control whether Windows UDP receives report ICMP port-unreachable messages.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `enabled` | `dynamic` | — | True to report ICMP port-unreachable. |


Source: `std/net.ml:1324`

<a id="constant-constant-std-net-so-exclusiveaddruse-const-so-exclusiveaddruse-5-std-net-ml-281044779"></a>
### SO_EXCLUSIVEADDRUSE

```ml
const SO_EXCLUSIVEADDRUSE = -5
```

Track the so exclusiveaddruse value used by this standard-library module.


Source: `std/net.ml:81`

<a id="constant-constant-std-net-so-keepalive-const-so-keepalive-8-std-net-ml-577828755"></a>
### SO_KEEPALIVE

```ml
const SO_KEEPALIVE = 8
```

Track the so keepalive value used by this standard-library module.


Source: `std/net.ml:83`

<a id="constant-constant-std-net-so-rcvtimeo-const-so-rcvtimeo-4102-std-net-ml-526906682"></a>
### SO_RCVTIMEO

```ml
const SO_RCVTIMEO = 4102
```

Track the so rcvtimeo value used by this standard-library module.


Source: `std/net.ml:87`

<a id="constant-constant-std-net-so-reuseaddr-const-so-reuseaddr-4-std-net-ml-1192398905"></a>
### SO_REUSEADDR

```ml
const SO_REUSEADDR = 4
```

Track the so reuseaddr value used by this standard-library module.


Source: `std/net.ml:79`

<a id="constant-constant-std-net-so-sndtimeo-const-so-sndtimeo-4101-std-net-ml-1610942305"></a>
### SO_SNDTIMEO

```ml
const SO_SNDTIMEO = 4101
```

Track the so sndtimeo value used by this standard-library module.


Source: `std/net.ml:85`

<a id="constant-constant-std-net-sock-dgram-const-sock-dgram-2-std-net-ml-1372393675"></a>
### SOCK_DGRAM

```ml
const SOCK_DGRAM = 2
```

Track the sock dgram value used by this standard-library module.


Source: `std/net.ml:63`

<a id="constant-constant-std-net-sock-stream-const-sock-stream-1-std-net-ml-2014460758"></a>
### SOCK_STREAM

```ml
const SOCK_STREAM = 1
```

Track the sock stream value used by this standard-library module.


Source: `std/net.ml:61`

<a id="constant-constant-std-net-sockaddr-in-size-const-sockaddr-in-size-16-std-net-ml-1793932012"></a>
### SOCKADDR_IN_SIZE

```ml
const SOCKADDR_IN_SIZE = 16
```

Sockaddr_in size.


Source: `std/net.ml:114`

<a id="constant-constant-std-net-socket-error-const-socket-error-1-std-net-ml-2016210077"></a>
### SOCKET_ERROR

```ml
const SOCKET_ERROR = -1
```

Track the socket error value used by this standard-library module.


Source: `std/net.ml:73`

<a id="constant-constant-std-net-sol-socket-const-sol-socket-65535-std-net-ml-1028364697"></a>
### SOL_SOCKET

```ml
const SOL_SOCKET = 65535
```

Track the sol socket value used by this standard-library module.


Source: `std/net.ml:77`

<a id="constant-constant-std-net-tcp-nodelay-const-tcp-nodelay-1-std-net-ml-981076394"></a>
### TCP_NODELAY

```ml
const TCP_NODELAY = 1
```

Track the tcp nodelay value used by this standard-library module.


Source: `std/net.ml:101`

<a id="function-function-std-net-tcpaccept-function-tcpaccept-serversocket-std-net-ml-1658993728"></a>
### tcpAccept

```ml
function tcpAccept(serverSocket)
```

Accepts a client connection on a listening socket.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `serverSocket` | `dynamic` | — | Value supplied for `serverSocket`. |


Source: `std/net.ml:1022`

<a id="function-function-std-net-tcpacceptpeer-function-tcpacceptpeer-serversocket-std-net-ml-324030640"></a>
### tcpAcceptPeer

```ml
function tcpAcceptPeer(serverSocket)
```

Accepts a client connection and returns peer info.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `serverSocket` | `dynamic` | — | Value supplied for `serverSocket`. |


Source: `std/net.ml:1038`

<a id="function-function-std-net-tcpconnect-function-tcpconnect-host-port-std-net-ml-1793379633"></a>
### tcpConnect

```ml
function tcpConnect(host, port)
```

Creates a TCP connection to an IPv4 address (dotted) or "localhost".

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Value supplied for `host`. |
| `port` | `dynamic` | — | Value supplied for `port`. |


Source: `std/net.ml:830`

<a id="function-function-std-net-tcpconnecthost-function-tcpconnecthost-host-port-milliseconds-std-net-ml-876734407"></a>
### tcpConnectHost

```ml
function tcpConnectHost(host, port, milliseconds)
```

Connect to a host name or numeric IPv4/IPv6 address and return a blocking socket. System name resolution precedes the connection timeout.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Host name or address. |
| `port` | `dynamic` | — | Destination TCP port. |
| `milliseconds` | `dynamic` | — | Timeout shared across the resolved addresses. |


Source: `std/net.ml:927`

- [std.net.TcpConnection](Type-std-net-tcpconnection-1977985074.md) — struct
<a id="function-function-std-net-tcplisten-function-tcplisten-port-backlog-std-net-ml-2129811236"></a>
### tcpListen

```ml
function tcpListen(port, backlog)
```

Creates a TCP listening socket on 0.0.0.0:port.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `port` | `dynamic` | — | Value supplied for `port`. |
| `backlog` | `dynamic` | — | Value supplied for `backlog`. |


Source: `std/net.ml:955`

<a id="function-function-std-net-tcplistenaddress-function-tcplistenaddress-host-port-backlog-std-net-ml-1591213138"></a>
### tcpListenAddress

```ml
function tcpListenAddress(host, port, backlog)
```

Create an IPv4 listener bound to an explicit dotted address.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `host` | `dynamic` | — | Value supplied for `host`. |
| `port` | `dynamic` | — | Value supplied for `port`. |
| `backlog` | `dynamic` | — | Value supplied for `backlog`. |


Source: `std/net.ml:996`

- [std.net.TcpListener](Type-std-net-tcplistener-75137386.md) — struct
<a id="function-function-std-net-tcprecv-function-tcprecv-sock-maxbytes-std-net-ml-76662791"></a>
### tcpRecv

```ml
function tcpRecv(sock, maxBytes)
```

Receives up to maxBytes from a TCP socket.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `maxBytes` | `dynamic` | — | Value supplied for `maxBytes`. |


Source: `std/net.ml:1128`

<a id="function-function-std-net-tcprecvinto-function-tcprecvinto-sock-destination-destinationoffset-count-std-net-ml-1543896470"></a>
### tcpRecvInto

```ml
function tcpRecvInto(sock, destination, destinationOffset, count)
```

Receive into a caller-owned byte buffer without allocating or copying.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Connected TCP socket. |
| `destination` | `dynamic` | — | Byte buffer to fill. |
| `destinationOffset` | `dynamic` | — | First destination byte to overwrite. |
| `count` | `dynamic` | — | Maximum bytes to receive; zero returns immediately. |


Source: `std/net.ml:1105`

<a id="function-function-std-net-tcpsendall-function-tcpsendall-sock-data-std-net-ml-931993120"></a>
### tcpSendAll

```ml
function tcpSendAll(sock, data)
```

Sends all bytes on a TCP socket (loops until everything is sent).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `data` | `dynamic` | — | Data to process. |


Source: `std/net.ml:1065`

<a id="function-function-std-net-tcpshutdown-function-tcpshutdown-sock-how-std-net-ml-386614342"></a>
### tcpShutdown

```ml
function tcpShutdown(sock, how)
```

Shuts down a TCP socket (best-effort).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `how` | `dynamic` | — | Value supplied for `how`. |


Source: `std/net.ml:1159`

<a id="function-function-std-net-udpbind-function-udpbind-sock-port-std-net-ml-259267451"></a>
### udpBind

```ml
function udpBind(sock, port)
```

Binds a UDP socket to 0.0.0.0:port.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `port` | `dynamic` | — | Value supplied for `port`. |


Source: `std/net.ml:1202`

<a id="function-function-std-net-udpbindaddress-function-udpbindaddress-sock-host-port-std-net-ml-1255165373"></a>
### udpBindAddress

```ml
function udpBindAddress(sock, host, port)
```

Bind a UDP socket to a specific dotted IPv4 address and port (0 selects a free port).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `host` | `dynamic` | — | Dotted IPv4 address. |
| `port` | `dynamic` | — | Local port or zero. |


Source: `std/net.ml:1210`

<a id="function-function-std-net-udpopen-function-udpopen-std-net-ml-167881978"></a>
### udpOpen

```ml
function udpOpen()
```

Opens a UDP socket.


Source: `std/net.ml:1186`

<a id="function-function-std-net-udprecvfrom-function-udprecvfrom-sock-maxbytes-std-net-ml-226021939"></a>
### udpRecvFrom

```ml
function udpRecvFrom(sock, maxBytes)
```

Receives a UDP datagram.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `maxBytes` | `dynamic` | — | Value supplied for `maxBytes`. |


Source: `std/net.ml:1420`

<a id="function-function-std-net-udprecvfrominto-function-udprecvfrominto-sock-destination-destinationoffset-count-std-net-ml-2017068466"></a>
### udpRecvFromInto

```ml
function udpRecvFromInto(sock, destination, destinationOffset, count)
```

Receive a UDP datagram into a caller-owned byte buffer. Returns [receivedCount, peerIp, peerPort].

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket. |
| `destination` | `dynamic` | — | Byte buffer to fill. |
| `destinationOffset` | `dynamic` | — | First destination byte to overwrite. |
| `count` | `dynamic` | — | Maximum datagram bytes to receive. |


Source: `std/net.ml:1381`

<a id="function-function-std-net-udpsendto-function-udpsendto-sock-host-port-data-std-net-ml-2003989505"></a>
### udpSendTo

```ml
function udpSendTo(sock, host, port, data)
```

Sends a UDP datagram to an IPv4 host.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Value supplied for `sock`. |
| `host` | `dynamic` | — | Value supplied for `host`. |
| `port` | `dynamic` | — | Value supplied for `port`. |
| `data` | `dynamic` | — | Data to process. |


Source: `std/net.ml:1345`

- [std.net.UdpSocket](Type-std-net-udpsocket-848686759.md) — struct
<a id="function-function-std-net-udptryrecvfrominto-function-udptryrecvfrominto-sock-destination-destinationoffset-count-std-net-ml-784304660"></a>
### udpTryRecvFromInto

```ml
function udpTryRecvFromInto(sock, destination, destinationOffset, count)
```

Receive from a socket configured with setNonBlocking(true). Returns [receivedCount, peerIp, peerPort], void when the queue is empty, or an error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `sock` | `dynamic` | — | Bound UDP socket handle. |
| `destination` | `dynamic` | — | Byte buffer to fill. |
| `destinationOffset` | `dynamic` | — | First destination byte to overwrite. |
| `count` | `dynamic` | — | Maximum datagram bytes to receive. |


Source: `std/net.ml:1391`

<a id="constant-constant-std-net-wsa-version-2-2-const-wsa-version-2-2-514-std-net-ml-1910707017"></a>
### WSA_VERSION_2_2

```ml
const WSA_VERSION_2_2 = 514
```

MAKEWORD(2,2).


Source: `std/net.ml:111`
