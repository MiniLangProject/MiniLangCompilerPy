# macOS TLS 1.3 transport

`std.tls.dial` and `std.tls.listen` use Apple's public Network.framework,
Security.framework and libSystem APIs. They require no bundled TLS library,
OpenSSL runtime, compiler-generated C shim, LLVM or external linker.

Network.framework creates and owns its transport connections. It does not
adopt an arbitrary connected BSD socket. Therefore the established
`tls.connect(socket, options)` and `tls.accept(socket, options)` entry points
retain their caller-owned socket contract and SecureTransport TLS 1.2 provider.
Those entry points continue to reject a TLS 1.3 request explicitly. They never
silently reconnect or downgrade it.

## Client

```minilang
import std.tls as tls

function main(args)
  options = tls.clientOptions("example.com")
  // The default minimum remains TLS 1.3.
  stream = try(tls.dial("example.com", 443, options, 10000))
  if typeof(stream) == "error" then print stream.message; return 1 end if
  result = try(stream.sendAll(bytes("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")))
  if typeof(result) == "error" then stream.close(); print result.message; return 1 end if
  while true
    chunk = try(stream.receive(16384))
    if typeof(chunk) == "error" then stream.close(); print chunk.message; return 1 end if
    if len(chunk) == 0 then break end if
    print decode(chunk)
  end while
  stream.close()
  return 0
end function
```

`dial(host, port, options, timeoutMilliseconds = 30000)` resolves the host and
completes TCP and TLS establishment. `options.serverName` supplies the TLS SNI
and verification hostname, allowing an IP transport endpoint with a DNS
certificate identity. The same timeout is used for each send and receive
operation. Timeouts return MiniLang errors and cancel the connection; no
partially completed asynchronous operation borrows the caller's byte buffer.

The existing client options apply:

- `minimumVersion = "1.3"` is the default. Explicit `"1.2"` permits TLS 1.2
  or a newer negotiated version on the Network.framework transport.
- `verifyPeer = true` uses the system trust policy and hostname validation.
- `caFile` supplies a PEM certificate bundle or a DER certificate as explicit
  trust roots, using Security.framework evaluation.
- `sha256Pin` pins the leaf certificate's DER SHA-256 digest and retains
  hostname, validity and usage evaluation. Pin validity accessors require
  macOS 15 or newer, as in the socket provider.
- `verifyPeer = false` is an explicit verification override; it is never
  selected automatically after a trust failure. A pin cannot be combined
  with this override.

Host names and native option strings cannot contain embedded NUL bytes.

## Listener and accepted connections

```minilang
import std.tls as tls

function main(args)
  options = tls.serverOptions("pfx:/path/server.pfx", "env:TLS_PFX_PASSWORD")
  listener = try(tls.listen(8443, options, 10000))
  if typeof(listener) == "error" then print listener.message; return 1 end if
  print listener.port()
  stream = try(listener.accept(10000))
  listener.close()
  if typeof(stream) == "error" then print stream.message; return 1 end if
  received = try(stream.receive(4096))
  if typeof(received) != "error" then stream.sendAll(received) end if
  stream.shutdown()
  stream.close()
  return 0
end function
```

`listen(port, options, timeoutMilliseconds = 30000)` owns the listener. Port
zero requests an available port. `listener.accept(timeoutMilliseconds)`
returns an ordinary `std.tls.Stream` after its TLS handshake succeeds.
`tls.acceptConnection(listener, timeout)` and `tls.accept(listener, timeout)`
are equivalent entry points. The existing two-argument socket overload is
preserved.

The server identity format is the same memory-only PKCS12 import used by the
socket provider: `pfx:/path`, with a password from `env:NAME` or the default
`MINILANG_TLS_PFX_PASSWORD` environment variable. It neither installs an
identity into the user's keychain nor imports a PEM private key implicitly.
Memory-only PKCS12 import requires macOS 15 or newer. The configured
`requireClientCertificate` flag enables system-trust client authentication.

An accept timeout leaves the listener usable. A connection arriving at the
timeout boundary remains queued with its semaphore token for the next accept.
The pending queue is bounded at 128; excess incoming connections are cancelled.
Closing the listener cancels pending accepts and releases queued connections.
Already accepted streams remain independent and usable after listener close.

## Ownership and threading

- A stream created by `dial` or `Listener.accept` owns its transport.
  `stream.close()` cancels and releases it; close is idempotent.
- `stream.shutdown()` sends the final content context to perform a write-side
  shutdown. Receiving can continue until EOF or close.
- One send and one receive may be in flight on a connection. A second operation
  of the same kind returns an error. One accept may be pending on a listener.
- Short-lived leases retain the native object and context before leaving the
  managed-state lock. Close may cancel in-flight operations without freeing
  their callbacks, semaphores or returned native data too early.
- Apple Blocks are real heap blocks created through `_Block_copy`, with copy
  and dispose helpers and a signature descriptor. They capture a reference-
  counted native context, never an unrooted MiniLang object address. Callbacks
  can run on foreign dispatch pthreads through the compiler's C callback ABI.
- Server certificate chains use a retaining CoreFoundation array. Accepted
  connections keep their certificate entries alive after listener close and
  release of the original PKCS12 import objects.
- Send data uses dispatch's default copying destructor. Receive data is retained
  until copied from its mapped dispatch data object into managed bytes. A
  timeout leaves any outstanding callback-owned native state alive until Apple
  disposes the callback.
- The synchronous public API waits outside its short managed-state lock. The
  callback dispatch queue is serial and separate from the caller's thread;
  no AppKit/main run loop is required for this transport.

There is no HTTP client package in the current standard-library source tree.
HTTP applications can use the returned stream directly, as in the example.
An HTTP/2 or HTTP/3 protocol implementation is not implied by TLS 1.3 support.

## Validation and the native gate

`tests/test_macos_network_tls.py` runs actual emitted ARM64 against independent
models of the public Network, Security, Dispatch and Blocks ABIs. It validates
TLS minimum/SNI configuration, callback copy/dispose, native completion-block
invocation, I/O and EOF, cleanup after failed establishment, trust rejection,
timeouts, listener queue ownership and the timeout/incoming-connection race.
Set `MINILANG_MACOS_ML_COMPILER` to a current companion compiler to run the same
fixtures with both compiler implementations. These tests do not perform real
cryptographic TLS handshakes or prove Apple's framework behavior.

`tests/test_macos_tls_cleanup.py` additionally compiles the complete existing
SecureTransport provider and checks native-reference cleanup after client
verification failure and server transport-setup failure. It also checks DER
CA loading and cleanup when a later PEM certificate is invalid. The socket
remains owned by its caller throughout these error paths.

On an actual Apple-Silicon Mac with macOS 15+, run:

```sh
python3 tests/run_macos_tls13_native.py --compiler ./build/mlc_macos_arm64
```

The runner compiles and verifies the native signatures, generates temporary
certificates, and executes nine independent loopback cases: native client with
CA and pin trust, wrong hostname, wrong CA, wrong pin, untrusted certificate,
handshake timeout, native TLS 1.3 server, and rejection of a TLS 1.2-only peer.
Successful handshakes transfer 128 KiB in addition to the request/response.
Python's `ssl` implementation is the independent peer; its build must support
TLS 1.3. The `openssl` command creates disposable fixtures only. Neither tool
becomes a dependency of generated MiniLang programs. The test does not contact
external servers or modify system/user trust stores.

The development environment has no native Mac. The native runner is provided
for acceptance; no native TLS success is recorded until it actually runs.

## Primary API references

- [Apple: Network framework](https://developer.apple.com/documentation/network)
- [Apple: Choosing the right networking API](https://developer.apple.com/documentation/technotes/tn3151-choosing-the-right-networking-api)
- [Apple: Security options](https://developer.apple.com/documentation/network/security-options)
- [Apple: dispatch_data_create](https://developer.apple.com/documentation/dispatch/dispatch_data_create)
- [Apple: nw_retain](https://developer.apple.com/documentation/network/nw_retain)
- [Apple: send and final message contexts](https://developer.apple.com/documentation/network/nwconnection/send(content:contentcontext:iscomplete:completion:)-3mfmt)
- [Clang: Apple Blocks ABI specification](https://clang.llvm.org/docs/Block-ABI-Apple.html)
- [Apple Security source: SecProtocolTypes.m](https://github.com/apple-oss-distributions/Security/blob/main/protocol/SecProtocolTypes.m)
  (`initWithIdentityAndCertificates` retains the array; the array's callbacks
  determine whether its certificate entries are retained.)
