<!--
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
-->

# Platform services

MiniLang exposes the same application-facing system interfaces on
`windows-x64` and `linux-x64`. The modules select native Win32 or POSIX/glibc
operations at compile time. Existing Windows projects remain source-compatible:
`windows-x64` is still the default target and no new library is linked unless a
source module imports it.

## Platform, paths, processes and consoles

- `std.platform` reports the target OS and architecture plus path separators,
  line endings and executable/shared-library extensions.
- `std.path` provides target-aware absolute-path detection, joining, file and
  directory names, extensions and extension replacement. These functions are
  lexical and do not touch the filesystem.
- `std.process` provides the process ID, environment lookup, current directory
  lookup and current-directory changes.
- `std.process.exec(command)` returns a shell command's exit code.
  `capture(command)` combines stdout and stderr into
  `CaptureResult.output`. `captureOut(command)` captures stdout and inherits
  stderr. Both capture helpers return the exit code and drain output into
  memory. `where(name)` resolves an executable through the platform search path.
- `std.console` detects interactive input, disables Windows QuickEdit when
  requested, and reads echo-free secrets or confirmed passwords. Linux secret
  input uses `getpass`; the native temporary buffer is explicitly wiped before
  returning. Call `wipe` on caller-owned secret byte arrays after use.

`std.process.spawn(executable, args, workingDirectory)` starts an executable
directly on Windows and Linux. It preserves empty arguments, spaces and
literal shell metacharacters. The child inherits the environment and receives
EOF on stdin. The returned child exposes nonblocking `readStdout(limit)` and
`readStderr(limit)` as separate byte streams. Each returns `void` while no
bytes are ready and empty bytes at EOF. Drain both streams while a child may
still be writing. Call `wait(milliseconds)` to obtain the exit code, or pass
`-1` for an indefinite wait. `close()` terminates a still-running direct
child, waits for it and releases its handles. Coordinate access before sharing
a child between threads.

## Durable random-access files

`std.io.file` complements the convenience-oriented `std.fs` module. Its
`FileHandle` supports positional `readAt`, `readExactAt` and `writeAt`, append,
size, truncate, explicit flush and close. Durable open/create variants request
write-through semantics. Windows uses `CreateFileW`, `FlushFileBuffers`,
`LockFileEx` and `MoveFileExW`; Linux uses `open`, `pread`, `pwrite`, `fsync`,
`flock` and `rename`.

The existing `FileHandle` also has object methods for those operations, plus
`lock`, `unlock` and `isClosed`. `FileHandle.openRead(path)`,
`FileHandle.openReadWrite(path, createIfMissing)` and
`FileHandle.create(path)` construct the same handle type as the module
functions. The durable and create-new variants are also static methods.
Method calls delegate to the existing implementation and add no
second handle allocation. `handle.close()` is idempotent; the older module
functions retain their established behavior. Close handles explicitly rather
than relying on garbage collection.

```ml
import std.io.file as file

function main(args)
  handle = file.FileHandle.create("sample.bin")
  payload = bytes([1, 2, 3])
  handle.writeAt(0, payload, 0, len(payload))
  handle.flush()
  handle.close()
  return 0
end function
```

`readAt` and `writeAt` pass validated ranges of caller-owned byte buffers
directly to the native file APIs, including nonzero buffer offsets and
short-write retries. The requested `count` may be smaller than the buffer;
`readAt` leaves bytes outside the bytes actually read unchanged. Reuse buffers
for hot positional I/O loops. The native call is synchronous; callers must not
mutate a buffer concurrently while a read or write is in progress.

`lock(file, mode, wait)` takes a whole-file advisory shared or exclusive lock.
A non-blocking conflict returns error code `264`. Every participant must obey
the advisory-lock protocol. On Windows, cursor-based operations on one handle
are serialized by the caller; servers should use separate handles per worker.

`atomicMove` atomically replaces a path within the guarantees of the host
filesystem. For durable metadata updates, flush the file, perform the move and
then call `syncDirectory` on the containing directory. `readAllBytes` and
`readAllText` require an explicit maximum size to prevent accidental unbounded
allocations.

The convenience `std.fs.copyFile` uses Win32 `CopyFileW` on Windows. On
Linux it uses `copy_file_range` when the filesystem supports a fast kernel
copy, with a 1-MiB reusable buffer fallback (selected directly for WSL
DrvFS). It rejects a source and destination that resolve to the same inode
before truncating, including hard links and symlinks.

Use `std.io.file.createDirectories(path)` to create missing parents. It
succeeds when the directory already exists. `std.fs.metadata(path)` returns
`isDirectory`, `size` and `modifiedUnixMillis`. The current MinUX backend
returns `void` for the modification timestamp. `std.io.temp.createFile()`
creates an exclusive temporary file and returns its open `FileHandle`. Close
it and delete `handle.path` when done.

`std.io.buffered.openRead(path, bufferSize)` opens an owned sequential reader.
Use `readInto(buffer, offset, count)` for bytes or `readLine(maximumBytes)`
for a validated UTF-8 line. `readLineBytes(maximumBytes)` exposes its raw bytes.
Both line methods remove LF or CRLF and return `void` at EOF. The line can be
retried with a higher bound after a size-limit error. Close the reader when
done.

## Networking and TLS

`std.net` now exposes reusable-address, keepalive, TCP no-delay and send/receive
timeout options. `tcpListenAddress(host, port, backlog)` binds an explicit IPv4
address; `tcpListen` keeps its established all-interface behavior. Public TCP
and UDP helpers accept ports from `0` through `65535` and reject values outside
that range. TCP listeners and ordinary bound UDP sockets request exclusive port
ownership on Windows to avoid cross-process traffic routing; Linux TCP
listeners retain `SO_REUSEADDR` restart semantics. An explicit
`setReuseAddress(socket, true)` call opts a Windows UDP socket out of the
exclusive default before it is bound, so intentional shared-port designs keep
working. Process-wide socket initialization and cleanup are serialized; as
before, applications must not call `cleanup()` while sockets are still in use.
Native socket timeouts are portable for integer millisecond values in
`0..2147483647`; negative, oversized and non-integer values return a managed
network error rather than being truncated by the platform ABI.

IPv6 is available next to the IPv4 helpers: `parseIPv6(text)` and
`formatIPv6(bytes)` implement RFC 4291 text form with RFC 5952 canonical
output (lowercase, no leading zeros, longest zero run compressed, IPv4-mapped
forms preserved). `resolve(host)` returns a deduplicated list of address
strings, with IPv6 before IPv4. `poll(sockets, timeoutMilliseconds)` waits for
readiness through `WSAPoll` on Windows and `poll(2)` on Linux and returns
`[socket, readable, writable, failed]` for each input socket.
`tcpConnectHost(host, port, milliseconds)` accepts a host name or either
numeric address family and applies a shared connection timeout after
the system resolver returns.

`tcpSendAll` sends directly from the source byte buffer even after a partial
send. For allocation-free receives into an existing buffer, use
`tcpRecvInto(socket, destination, offset, count)`, which returns the received
byte count (zero on orderly TCP shutdown), or
`udpRecvFromInto(socket, destination, offset, count)`, which returns
`[receivedCount, peerIp, peerPort]`. Both validate the destination range and
leave bytes outside the received range unchanged. The older `tcpRecv` and
`udpRecvFrom` APIs remain available and return newly allocated payloads.

For explicit resource ownership, `std.net.TcpConnection.connect`,
`TcpListener.listen`/`listenAddress`, and `UdpSocket.open` return optional
object-oriented wrappers around the same native sockets. Connection methods
cover send, receive, receive-into, timeouts and TCP options. Listener `accept`
returns an owned connection; `acceptPeer` returns
`[connection, peerIp, peerPort]`. UDP methods cover bind, send and both receive
forms. Each wrapper owns exactly one socket, adds one small struct allocation,
and has an idempotent `close()` and `isClosed()`. `rawHandle()` lends the socket
for legacy helpers or TLS without transferring ownership; do not close a
borrowed handle separately. Existing raw-handle functions remain available.
These wrappers do not serialize concurrent use or a concurrent `close()`;
coordinate shared access with `synchronized` or a lock.

`std.tls` includes a native provider selected at compile time: Windows uses
Schannel and the system certificate stores; Linux uses OpenSSL 3
(`libssl.so.3` and `libcrypto.so.3`). `nativeProviderName()` reports the active
backend. The callback-based `provider(...)`, `connectClient(...)` and
`acceptServer(...)` contract remains available for application-specific
transports, while normal applications use `connect(socket, options)` and
`accept(socket, options)`.

Client options default to TLS 1.3, system trust and mandatory DNS-name
verification. The minimum may be changed to TLS 1.2. A 32-byte SHA-256 leaf
certificate pin is an additional fail-closed check; pinning cannot disable peer
verification. Linux optionally accepts a PEM CA bundle through `caFile`.
Schannel intentionally rejects `caFile`; install that CA in a Windows store or
use a leaf pin. Neither backend silently falls back below the configured
minimum.

Linux server options are PEM certificate-chain and private-key paths. Windows
accepts `store:<SHA1-thumbprint>` (searched in CurrentUser and LocalMachine
`MY`) or `pfx:<path>`. A PFX password is read from
`MINILANG_TLS_PFX_PASSWORD`; alternatively set `privateKeyReference` to
`env:VARIABLE_NAME`. Secret buffers and imported PFX payloads are wiped during
release. `requireClientCertificate` requests native client-certificate
validation.

TLS streams own their native security context, but never own the TCP socket.
Call `shutdown(stream)` to send `close_notify`, then `close(stream)`, and
finally `std.net.close(socket)`. `sendAll` handles partial provider writes,
passes the original byte buffer to the provider on the first attempt, and
copies only the unsent tail after a partial write. Providers must treat the
input buffer as read-only. `receive` returns empty bytes after a clean peer
shutdown. The native Schannel provider grows incomplete-record buffers
geometrically and encrypts each outgoing record in one contiguous buffer;
the Linux OpenSSL provider avoids copying exact-size receive results.

The same operations are now methods on the existing `tls.Stream` struct:
`stream.sendAll(data)`, `stream.receive(limit)`, `stream.shutdown()`,
`stream.close()` and `stream.isClosed()`. Closing a stream remains idempotent
and still does not close its borrowed TCP socket. A `TcpConnection` wrapper
can provide that socket through `connection.rawHandle()`; close the stream
before closing the connection.

### HTTP URLs and streamed responses

`std.net.url.parse` separates an absolute HTTP or HTTPS URL into its host,
port, request target and optional fragment. Its percent helpers handle raw
bytes and preserve literal plus signs on decoding.

`std.net.http.open(method, address, headers, body, timeoutMilliseconds)`
returns an owned response with its HTTP status and header pairs. Use
`response.read(maximumBytes)` for incremental body reads, or
`response.readAll(maximumBytes)` to collect a bounded body. The client handles
HTTP/1.0 and HTTP/1.1 responses with Content-Length, chunked framing, or EOF
framing. HTTPS inherits the native TLS provider's trust and hostname checks.
The client uses one connection per request. Redirect statuses and their
headers are returned to the caller. Close the response when finished.

## Bytes, floats and native memory

`std.bytes` reads and writes 64-bit words (`readU64LE`, `readU64BE`,
`writeU64LE`, `writeU64BE`, plus `readU64Parts`/`writeU64Parts` for the two
unsigned 32-bit halves and the signed `readI64LE`/`writeI64LE` forms) and IEEE-754
values (`readF32LE`/`writeF32LE`, `readF64LE`/`writeF64LE`). Floats travel
through a `binary struct` carrier, so the exact bit pattern survives even for
magnitudes that MiniLang float arithmetic would fold into the 61-bit int range.
Values above `2^60` therefore arrive bit-exact but must be inspected through the
float codecs rather than through arithmetic. `std.memory.readNative(address, count)` and
`std.memory.writeNative(address, value)` copy between native addresses and
managed bytes through `RtlMoveMemory`/`memmove`; both reject invalid ranges with
`error(1604, ...)` before touching memory.

## Identifiers, derivation, and signatures

`std.uuid` creates RFC 4122 version-4 UUIDs with `std.crypto.secureRandom` and
provides byte/string format, parse and validation helpers. `std.crypto` adds
PBKDF2-HMAC-SHA-256 and PBKDF2-HMAC-SHA-384 backed by Windows CNG or OpenSSL 3.
The signature modules stay provider-backed as well: `std.crypto.ecdsa_p256`
generates P-256 keys and signs/verifies SHA-256 digests, `std.crypto.rsa`
verifies PKCS#1 v1.5 and PSS signatures over raw modulus/exponent keys, and
`std.crypto.ed25519` verifies RFC 8032 signatures. Only Ed25519 verification on
Windows uses a portable MiniLang path, because CNG exposes no Ed25519 provider;
see [native primitives](NATIVE_PRIMITIVES.md#cryptography).

`std.crypto.ed25519` completes the key pair story: `keyPair()` draws a 32-byte
seed from the platform CSPRNG and derives the RFC 8032 public key,
`publicKeyFromSeed(seed)` reproduces that derivation deterministically, and
`sign(privateKey, message)` signs on Windows through the portable RFC 8032
implementation and on Linux through OpenSSL raw Ed25519 keys. `std.crypto.rsa`
adds `generateKeyPair(bits)`, which exports raw big-endian modulus, exponent,
`d`, `p` and `q` (prime candidates from the platform CSPRNG, confirmed by
Miller-Rabin in MiniLang), plus `signPkcs1` and
`signPss`. RSA signatures are computed in MiniLang from `n`, `e` and `d` with
`std.math.bigint` modular exponentiation, so the same key produces the same
PKCS#1 v1.5 signature on every target and PSS salts come from
`std.crypto.secureRandom`.

Symmetric cryptography adds `std.crypto.aes_ctr` (`seal`, `open`, 16/24/32-byte
keys, 16-byte initial counter) and `std.crypto.chacha20poly1305` (`seal`,
`open`, 32-byte key, 12-byte nonce, additional authenticated data). AES-CTR is
implemented as an AES-ECB keystream XORed in MiniLang, because CNG has no CTR
chaining mode; ChaCha20-Poly1305 is implemented in MiniLang from RFC 8439, so
it also works on MinUX. `open` authenticates before it returns plaintext and
never exposes a partially decrypted buffer.

## Portable compression

`std.compress.fast(bytes)` tries a standard LZ4 block, retaining raw bytes
when that is smaller. `std.compress.compact(bytes)` additionally tries
`std.compress.rle`, a simple byte-run format suited to long equal-byte runs.
Both return the same `MLC1` container on Windows and Linux: four magic bytes,
one algorithm byte, three reserved zero bytes, a little-endian 32-bit decoded
length, a little-endian CRC-32C, then the chosen payload. Algorithm 0 is raw,
1 is an LZ4 block, and 2 is MiniLang RLE. The container is not an LZ4 frame,
ZIP archive, or gzip stream.

Call `std.compress.decompress(container, maxOutputBytes)` with an explicit
application limit. The decoder checks the header, limit, payload bounds,
exact decoded length, and checksum. CRC-32C detects accidental corruption
but provides no authenticity; authenticate data separately when it may be
modified by an attacker. The APIs are one-shot and hold input and output in
memory; split very large files into application-level chunks. Raw
`std.compress.lz4.encode/decode` blocks interoperate with liblz4 when the
caller supplies the exact uncompressed size.

`std.compress.deflate`, `std.compress.zlib` and `std.compress.gzip` compress
with fixed Huffman coding and a 32 KiB match window, with stored blocks as a
fallback. Their decoders accept stored, fixed and dynamic DEFLATE blocks and
require an output limit. The zlib and gzip decoders verify checksums. The gzip
decoder also handles concatenated members.

`std.compress.zip.open(data)` indexes a classic single-disk archive. Use
`archive.entries` to enumerate metadata and `archive.read(index, maximumBytes)`
to verify and read stored or DEFLATE entries. ZIP support is read-only and
operates on caller-provided bytes.

## Text and application utilities

- `std.encoding.utf8` validates UTF-8, encodes scalars and provides
  `cursor(text)`, `length(text)`, `sub(text, start, count)` and `reverse(text)`.
  These operations count Unicode scalars. Native string indexing and
  `std.string.reverse` operate on UTF-8 bytes.
- `std.encoding.csv` parses and writes CSV rows with quoting, doubled quotes
  and embedded line endings.
- `std.encoding.toml.parse` reads tables, arrays of tables, nested keys,
  arrays, strings and scalar values into a configuration tree. Use
  `table.get(key)` for literal field names. Integer and calendar ranges follow
  MiniLang, floats must be finite, and timestamps have millisecond precision.
- `std.time.rfc3339` parses and formats timestamps with explicit UTC offsets.
- `std.cli.parse` accepts a set of `Option` specifications and returns named
  option occurrences and positional arguments.
- `std.log.create` returns a level-filtered logger with a console sink or a
  caller-provided record callback.

## Target diagnostics and testing

An unguarded Windows `.dll` import is a compile error for `--target linux-x64`.
Use conditional compilation around platform-specific providers. The shared
`tests/platform_services.ml` acceptance fixture exercises both native targets.
`tests/process_direct.ml` checks arguments and separate output streams,
`tests/http_client.ml` uses loopback sockets to test HTTP framing, and
`tests/app_stdlib.ml` covers the application utilities.
`tests/stdlib_oop_services.ml` covers the resource-owning methods and wrappers,
including PBKDF2 vectors, UUIDs, socket options, durable file operations,
advisory lock conflicts and the TLS provider lifecycle. Run
`tests/run_tls_native.ps1 -Compiler <compiler>` with WSL/OpenSSL installed for
real positive and wrong-hostname Schannel/OpenSSL client/server handshakes.
