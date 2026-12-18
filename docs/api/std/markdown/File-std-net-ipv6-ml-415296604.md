# `std/net/_ipv6.ml`

[Home](README.md) · [Files](Files.md)

Internal IPv6 parsing, formatting, resolution and poll helpers for std.net.

Package: [`std.net._ipv6`](Package-std-net-ipv6-711797117.md)

Reachable from entry: **no**

## Imports

- `std/_native_memory.ml` as `memory` → [std/_native_memory.ml](File-std-native-memory-ml-2143220010.md)
- `std/bytes.ml` as `bin` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

<a id="constant-constant-std-net-ipv6-addrinfo-address-offset-const-addrinfo-address-offset-32-std-net-ipv6-ml-1394513561"></a>
### ADDRINFO_ADDRESS_OFFSET

```ml
const ADDRINFO_ADDRESS_OFFSET = 32
```


Source: `std/net/_ipv6.ml:41`

<a id="constant-constant-std-net-ipv6-addrinfo-next-offset-const-addrinfo-next-offset-40-std-net-ipv6-ml-2113033742"></a>
### ADDRINFO_NEXT_OFFSET

```ml
const ADDRINFO_NEXT_OFFSET = 40
```

addrinfo.ai_next on x64 Windows (ADDRINFOW) and x64 glibc (struct addrinfo).


Source: `std/net/_ipv6.ml:13`

<a id="constant-constant-std-net-ipv6-af-inet-const-af-inet-2-std-net-ipv6-ml-979224954"></a>
### AF_INET

```ml
const AF_INET = 2
```


Source: `std/net/_ipv6.ml:10`

<a id="constant-constant-std-net-ipv6-af-inet6-const-af-inet6-23-std-net-ipv6-ml-2013521161"></a>
### AF_INET6

```ml
const AF_INET6 = 23
```


Source: `std/net/_ipv6.ml:9`

<a id="constant-constant-std-net-ipv6-poll-events-const-poll-events-768-16-std-net-ipv6-ml-1614340496"></a>
### POLL_EVENTS

```ml
const POLL_EVENTS = 768 | 16
```

winsock2.h event bits differ from poll(2): POLLIN is POLLRDNORM|POLLRDBAND (0x0300), POLLOUT is POLLWRNORM (0x0010) and POLLERR/POLLHUP/POLLNVAL are 0x0001/0x0002/0x0004.


Source: `std/net/_ipv6.ml:45`

<a id="constant-constant-std-net-ipv6-poll-failed-mask-const-poll-failed-mask-7-std-net-ipv6-ml-1214061213"></a>
### POLL_FAILED_MASK

```ml
const POLL_FAILED_MASK = 7
```

POLLERR | POLLHUP | POLLNVAL, folded into the single "failed" result flag.


Source: `std/net/_ipv6.ml:49`

<a id="constant-constant-std-net-ipv6-poll-read-mask-const-poll-read-mask-768-std-net-ipv6-ml-1789784785"></a>
### POLL_READ_MASK

```ml
const POLL_READ_MASK = 768
```


Source: `std/net/_ipv6.ml:46`

<a id="constant-constant-std-net-ipv6-poll-write-mask-const-poll-write-mask-16-std-net-ipv6-ml-1629951055"></a>
### POLL_WRITE_MASK

```ml
const POLL_WRITE_MASK = 16
```


Source: `std/net/_ipv6.ml:47`
