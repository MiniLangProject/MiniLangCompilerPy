# macOS standard-library providers

The `macos-arm64` target selects native Darwin implementations. The emitted
program uses Apple's installed `libSystem`, Security, CoreFoundation,
AVFoundation, AudioToolbox, Network, AppKit and Objective-C runtime. It does not need Homebrew, OpenSSL,
GStreamer, an SDL library, a compiler-supplied helper dylib, or a C compiler at
runtime. A module only requires the system frameworks used by its provider.

This describes the source implementation and its validation boundaries. A
successful cross-compilation or portable algorithm test is not a successful
execution on macOS. Run the native gates below before describing a particular
macOS release and hardware combination as supported.

## Platform and system services

| Module | Darwin implementation and important ABI differences |
| --- | --- |
| `std.platform` | Reports `macos`, `arm64`, `/`, and `.dylib`; `isMacOS()` is available. |
| `std.fs` | Dedicated `_macos_fs` provider. LP64 `stat` is 144 bytes, file size is at byte 96, mode at byte 4, modification time at byte 48, and inode at byte 8. `readdir` copies the 21-byte header and the actual name length, without reading beyond a short directory record. |
| `std.io.file` | Darwin open flags, `open(..., flags, mode)` with a two-argument C variadic boundary, `pread`/`pwrite`, `flock`, truncation and directory synchronization. Durable writes use `F_FULLFSYNC`; unsupported storage returns an error. `renamex_np(RENAME_EXCL)` implements atomic no-replace without an existence-check race; replacement uses one rename, with no preceding unlink. |
| `std.process` | `getpid`, environment, directory and shell-based subprocess calls from libSystem. `_NSGetExecutablePath` plus `realpath` obtains the executable path; there is no `/proc` dependency. The new direct `ChildProcess` API currently returns an unavailable error on macOS. |
| `std.console` | `isatty` and `readpassphrase` with a required terminal, a bounded caller-owned buffer, and explicit wiping of that temporary buffer. |
| `std.time` | Darwin `CLOCK_MONOTONIC = 6`, native timespec fields and libc calendar conversion. |
| `std.net` | Darwin sockaddr length/family bytes, socket-option constants, `__error`, and Darwin timeval layout. IPv4/IPv6 resolution and interface enumeration use libSystem; readiness polling uses Darwin `poll`. Timed TCP connects read `SO_ERROR` after polling. TCP socket creation and accepted sockets enable `SO_NOSIGPIPE`. |
| `std.memory` | `mmap`/`munmap`/`mprotect` with Darwin `MAP_ANON`; page rounding queries `getpagesize()` rather than assuming 4 KiB. |
| `std.math` | libSystem math functions; no `libm.so` import. |
| `std.math.bigint`, `std.math.vector`, `std.math.matrix` | BigInt modular arithmetic uses the portable division path on ARM64. Vector and matrix floating operations use libSystem `fma` to preserve float results. |
| `std.threading` | Darwin pthread mutex and condition storage sizes. Relative condition waits use `pthread_cond_timedwait_relative_np`; timed predicates are rechecked under their mutex. Counting semaphores use a mutex and condition, since macOS does not implement unnamed `sem_init` semaphores. |
| Byte algorithms | Portable ARM64 source paths for byte XOR, format escaping, Base64, RLE and LZ4 replace the existing explicit x64 inline-assembly paths. |

Public class and function contracts stay shared with the existing targets.
Synchronization primitives must be closed only after their users and waiters
have stopped. Destruction does not constitute a cancellation mechanism.

## Cryptography

`std.crypto`, `std.crypto.aes_gcm` and `std.crypto.ecdsa_p256` select
`std.crypto._macos`:

- SHA-256, SHA-384, HMAC and PBKDF2 call public CommonCrypto functions.
- Secure random bytes come from `SecRandomCopyBytes`.
- HKDF is composed from the public HMAC primitive.
- AES-256-GCM uses public CommonCrypto AES-ECB for block encryption and native
  MiniLang CTR/GHASH code following NIST SP 800-38D. It supports the existing
  std nonce and tag sizes, checks the tag before decrypting, and clears the
  output on authentication failure. It does not call private CommonCrypto GCM
  entry points or corecrypto SPI.
- P-256 ECDSA verification uses `SecKeyCreateWithData` and
  `SecKeyVerifySignature`, converting the existing raw `r || s` signature to
  DER and preserving the std SHA-256 contract.
- X25519 uses native MiniLang field arithmetic and the RFC 7748 Montgomery
  ladder. No public raw C CommonCrypto/Security X25519 API is assumed.

### Side-channel and secret-lifetime boundary

The X25519 ladder executes 255 fixed iterations. Conditional swaps and GHASH
multiplication use masks, with no secret-indexed lookup tables or
secret-dependent source-level branches. The final all-zero X25519 result and
the final authentication result are deliberately tested. Branches on public
lengths, public loop indices, and native API success are also present.

This is **not a constant-time guarantee** for the generated code. The tagged
value runtime, arithmetic dispatch, allocator, garbage collector, compiler
transformations and underlying hardware have not been independently audited
for that property. Known-answer tests and interoperability tests establish
functional behavior, not side-channel resistance. This distinction also applies
to the public API name `constantTimeEquals` when assessing an entire operation.

The provider wipes the copied private scalar, every superseded X25519 field
buffer, inversion and multiplication work buffers, HKDF intermediate byte
buffers, GCM authentication state and keystream buffers on ordinary completion.
The caller retains ownership of caller-supplied secret inputs and returned
outputs. Register and stack copies, immutable strings, native framework
internals and abnormal process termination are outside that wiping guarantee.
An application requiring independently audited constant-time X25519/GCM
construction must treat these software constructions as an explicit remaining
validation requirement.

## TLS on an existing socket

The existing `std.tls` API takes an already-connected socket. The Darwin provider
uses the public SecureTransport API to preserve that ownership contract.
SecureTransport is deprecated by Apple and provides **TLS 1.2 only**. It cannot
provide TLS 1.3. The shared `ClientOptions` and `ServerOptions` defaults remain
`"1.3"`; the Darwin provider returns an explicit error for that request and does
not silently lower it.

An application intentionally allowing TLS 1.2 must select it explicitly:

```minilang
import std.net as net
import std.tls as tls

function main(args)
  options = tls.clientOptions("example.com")
  options.minimumVersion = "1.2"
  socket = net.tcpConnect("example.com", 443)
  stream = try(tls.connect(socket, options))
  if typeof(stream) == "error" then net.close(socket); return stream end if
  // Use stream here; release both independently owned resources afterward.
  stream.shutdown()
  stream.close()
  net.close(socket)
  return 0
end function
```

The synchronous C read/write callbacks report short transfers and native errors,
retry interrupted syscalls, distinguish would-block from TLS `close_notify`, and
do not capture managed objects. The handshake expects a connected blocking
socket; a timeout or nonblocking would-block during the handshake is an explicit
failure, rather than a resumable handshake object.

Peer verification uses `SecPolicyCreateSSL` with the requested hostname,
`SecTrustEvaluateWithError`, and `SSLSetPeerDomainName` for SNI. It checks trust
when SecureTransport pauses for server authentication and again before exposing
a completed session, including resumed sessions. Verification is enabled by
shared std defaults. Setting `verifyPeer = false` is the caller's existing
explicit override; a pin cannot be combined with that override.

The default trust source is the macOS trust store. `caFile` accepts PEM or DER
certificates as explicit anchors. A SHA-256 leaf pin acts as the explicit anchor,
matching the existing native provider contract, and still checks the hostname,
validity dates and SSL usage. Explicit pin validity checks use public APIs
introduced in **macOS 15**; on older versions pinning fails explicitly.

For a server, the certificate reference is `pfx:/absolute/path/identity.p12`.
The optional private-key reference is `env:VARIABLE`; the default variable is
`MINILANG_TLS_PFX_PASSWORD`, with an empty password when absent. Exactly one
identity is required. `kSecImportToMemoryOnly` avoids an implicit persistent
Keychain import and requires **macOS 15 or later**. The provider does not silently
import separate PEM private keys into the user's Keychain. Native identity and
certificate-array references remain alive until session close. A required
client certificate is verified by SecureTransport against the system trust
store.

## TLS 1.3 with owned transport

`std.tls.dial(host, port, options, timeout)` creates an owned Network.framework
connection. `std.tls.listen(port, serverOptions, timeout)` creates an owned
listener, and `listener.accept(timeout)` returns the same public Stream type.
The default minimum is TLS 1.3; SNI, system trust, custom roots, leaf pins and
server identities use the shared options and Security validation. The provider
uses real Objective-C Blocks with explicit native copy/dispose contexts,
operation leases, bounded listener queues, timeout cancellation and independent
ownership for accepted streams.

Use these entry points for TLS 1.3. Network.framework does not transparently
adopt the socket passed to `tls.connect`; that existing API retains its TLS 1.2
contract. No implicit reconnect or downgrade is performed. The memory-only
PKCS12 and pin requirements described above still apply. The complete contract,
examples, timeout behavior and nine-case native loopback runner are in
[MACOS_TLS13.md](../docs/MACOS_TLS13.md).

## Audio and video

`std.video` selects `std._macos_media`; `std.audio` uses the shared media provider.
AVQueuePlayer/AVPlayerItem perform playback, AVPlayerLooper owns automatic
looping, and AVPlayerLayer renders video. No bundled codec or platform helper
library is needed. Actual format support depends on AVFoundation and the media
asset. WAV/MP3 and AVFoundation-supported audio/video use this path. Unsupported
assets report a native failure.

A loop request made while the item is loading remains pending. Polling activates
the public `playerLooperWithPlayer:templateItem:` factory once the item is ready
and has a positive finite duration; it does not block the main thread waiting
for the asset. A ready item with zero, negative, indefinite or invalid duration
fails before the playback queue is changed. Pending loops can be cancelled.

Local `.mid`, `.midi` and `.rmi` sources select `std._macos_midi`, which uses
AudioToolbox MusicSequence/MusicPlayer and the sequence-owned default GM/GS
synthesizer graph. Rate, beat/second conversion, seeking, pause/stop, and native
track looping are implemented. All music tracks and the tempo track share the
same loop period so short tracks do not wrap early. Volume and mute use the
private graph's output-unit gain with a real C `float32` parameter, not the
system-wide device volume. The player is disposed before its sequence; the
sequence owns and releases its default graph. Network MIDI URLs fail explicitly.

MusicPlayer does not stop itself at the end of a sequence. Polling observes the
end position, explicitly stops it and queues the public Ended event. Native Mac
validation must cover multi-track and tempo-change loops, audible output,
seek/pause behavior, output gain, error cleanup and repeated open/close; an ABI
test double does not establish Apple's synthesizer behavior.

Operations require the macOS main thread. A visible player attaches to an
existing valid `NSView*`, owns one AVPlayerLayer sublayer, and keeps the view
alive until detachment/close. It does not own the application's window. The
caller can use `std.macos.application` for the Cocoa window and event loop. `pollEvent()` services
the main run loop without waiting and reports observed status, format and error
transitions through a bounded 32-event queue. The oldest queued event is dropped
on overflow; polling is not an exhaustive recording of every native transition.
MIDI operation failures stop further playback operations, but their queued Error
events remain readable until close. Reattaching the same view retains the
incoming reference before releasing the previously held reference.

Objective-C sends have explicit fixed ABI signatures. NSInvocation transfers
CMTime (24 bytes), CGSize (16 bytes), CGRect (32 bytes) and float32 (4 bytes)
through their real binary layouts, rather than calling an x64 stret convention
on ARM64. Native object pointers preserve all 64 bits, including Objective-C
tagged pointers: values outside the ordinary integer range use the runtime's
opaque `pointer` value, and CF pointer vectors use nativePointerRead/Write.
Media close releases native objects and removes the owned layer. Retain/release,
autorelease pools, typed selector calls and real framework behavior remain part
of the native Mac gate.

## Native application and window context

`std.macos.application` initializes AppKit on the process main thread, creates
owned NSWindow instances and exposes their content views. `pumpEvents()` has an
explicit event count and initial wait bound; `run()` returns after Quit or the
last window closes. Actual delegate close notifications update managed state;
window release is deferred until the enclosing native callback/send returns.
`shutdown()` releases owned instances and allows later reinitialization.

The included `examples/macos_window.ml` opens a window without any media file.
An optional video path attaches `std.video` to the same content view. A graphical
macOS login session is required. See [the AppKit guide](macos/README.md) for
ownership, main-thread guards, API details and native acceptance.

## Tests and native acceptance gates

From the Python compiler checkout:

```sh
python3 -m unittest tests.test_macos_std -v
```

The suite covers target selection, platform constants, source/extern contracts,
identical providers in both checkouts, portable binary-record and byte-algorithm
execution, RFC 7748 vectors, a GHASH known-answer case, and 1,650 GCM combinations
compared with an independent OpenSSL test oracle. OpenSSL is used **only by the
Linux test**, after replacing the three AES-ECB primitive adapter functions in
a temporary test tree; it is not a macOS application dependency. Complete
provider function bodies are also compiled with the managed ARM64 backend and
checked for Mach-O architecture and foreign-platform imports. With the optional
Unicorn test dependency, full-width CF pointer vectors are exercised across GC,
recursive locks, semaphore bounds, event timeouts and a managed-thread handoff
run through Darwin ABI doubles, and a compiled MIDI provider is driven through
independent C-ABI doubles for
playback controls, float32 gain, track record layouts, failure cleanup and
player/sequence disposal order. An Objective-C contract model checks deferred
loop activation, invalid-duration rejection before queue mutation, the public
looper factory and autorelease lifetime, and repeated attachment of the same
view. MIDI failure queues are drained after failed volume, rate and loop edits.
Those doubles model the contracts they assert;
they are not Apple's framework implementation.

Set `MINILANG_MACOS_ML_COMPILER` to a built self-hosted compiler to run the same
provider compile gates through it and select it for the framework ABI execution
tests. The portable Linux fixtures do not call
libSystem or Apple frameworks; they cannot validate dyld, code signing,
framework availability, a real Darwin kernel, real concurrency or playback.

The new dedicated gates also cover Network.framework TLS 1.3, AppKit windows,
C aggregate/capturing callback ABI, background SATB, dylib loading and native
compiler self-rebuild. They are prepared scripts, not recorded native passes.

Before a release, a real Apple Silicon Mac must exercise:

1. File and directory operations with Unicode names, durable writes, destination
   conflicts, same-file copy rejection and atomic replacement.
2. Socket loopback, partial I/O, receive/send timeouts and peer closure without
   a SIGPIPE process termination; process paths and monotonic/calendar time.
3. Concurrent managed threads, recursive locks, bounded semaphore permits,
   event timeouts and races with frequent garbage collection.
4. CommonCrypto/Security known-answer vectors, P-256 verification, random bytes
   and crypto failure cleanup through the actual native ABI.
5. TLS 1.2 client/server with valid, wrong-host, untrusted, expired and pinned
   certificates; explicit TLS 1.3 rejection by this socket API; handshake failure, TLS close_notify,
   truncated transport, mutual TLS and memory-only PKCS12 import.
6. AVFoundation audio/video on the main thread: attach/resize, seek, pause,
   rate, volume/mute, loop, EOS, invalid assets, close and native object lifetime;
   AudioToolbox MIDI with several tracks, tempo changes, loop alignment, seek,
   output gain/mute and player/sequence disposal.

## Primary contracts

The constants and layouts are taken from Apple's public source/header contracts:

- [XNU stat.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h),
  [dirent.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/dirent.h),
  [fcntl.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fcntl.h),
  [socket.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/socket.h),
  [stdio.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stdio.h).
- [libpthread public headers](https://github.com/apple-oss-distributions/libpthread/tree/main/include),
  [Libc time declarations](https://github.com/apple-oss-distributions/Libc/blob/main/include/_time.h).
- [CommonCrypto public headers](https://github.com/apple-oss-distributions/CommonCrypto/tree/main/include),
  [Security source](https://github.com/apple-oss-distributions/Security),
  [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final),
  [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748).
- [Apple Secure Transport](https://developer.apple.com/documentation/security/secure-transport),
  [TN3151: Choosing the right networking API](https://developer.apple.com/documentation/technotes/tn3151-choosing-the-right-networking-api).
- [NSInvocation](https://developer.apple.com/documentation/foundation/nsinvocation?language=objc),
  [AVPlayerLooper](https://developer.apple.com/documentation/avfoundation/avplayerlooper),
  [AVPlayerLayer](https://developer.apple.com/documentation/avfoundation/avplayerlayer),
  [Music Player](https://developer.apple.com/documentation/audiotoolbox/music-player),
  [MusicSequenceGetAUGraph](https://developer.apple.com/documentation/audiotoolbox/musicsequencegetaugraph(_:_:)),
  [MusicPlayerStop](https://developer.apple.com/documentation/audiotoolbox/musicplayerstop(_:)),
  [Apple ARM64 ABI](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms).
