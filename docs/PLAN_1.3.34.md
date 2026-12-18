# MiniLang 1.3.34 – scope and API plan

Status: planned, not implemented. Target release: 1.3.34 on top of 1.3.33.

This plan closes the gaps reported by the MiniSecureSSHClient project: JSON
parsing/serialization, 64-bit and float byte access, native input/output
buffers, child processes with pipes, IPv6 networking, and the missing crypto
operations (AES-CTR, Ed25519/RSA signing, RSA key generation,
ChaCha20-Poly1305). SSH and MCP themselves stay in userland.

Every item lists the public signatures, the contract, and the tests that must be
registered in both compilers. Definition of done is always: Python and
self-hosted compiler emit byte-identical images for the new tests, and both
harnesses pass.

## 1. `std.bytes` – 64-bit and float access

Current state: `readU8..readU32BE`, `writeU8..writeU32BE`; no 64-bit or float
helpers.

```minilang
function readU64LE(b, off)            // void on invalid type/range, like readU32LE
function readU64BE(b, off)
function writeU64LE(b, off, value)    // returns b or void on invalid input
function writeU64BE(b, off, value)
function readI64LE(b, off) / readI64BE(b, off) / writeI64LE / writeI64BE
function readF32LE(b, off) / readF32BE(b, off) / writeF32LE / writeF32BE
function readF64LE(b, off) / readF64BE(b, off) / writeF64LE / writeF64BE
```

Contract: identical validation to the 32-bit helpers (`void` on wrong type,
negative offset, or out-of-range). `I64` uses two's complement; `F32`/`F64`
use IEEE-754 bit patterns and must round-trip `-0.0`, `NaN` payloads and
`Inf` unchanged.

Implementation note (final): MiniLang integers are signed 61-bit values, so
`readU64LE`/`writeU64LE` cover `0 .. 2^60-1` and additionally accept the
negative bit patterns that fit the register. The full unsigned 64-bit range
uses the split helpers `readU64Parts`/`writeU64Parts` (`[low, high]` words).
Floats move through `binary struct` carriers with `f32`/`f64` fields and
`nativeBinaryPtr`; plain arithmetic would normalize exact integral doubles to
61-bit ints and destroy large magnitudes. Because of that bit-exact transport,
signed zero and NaN payloads are preserved as encoded, which a plain literal
cannot express (`-0.0` folds to `0`).

Tests: round-trip for 0, 1, `2^60-1`, `-2^60`, `0x8000_0000_0000_0000`
via the parts API, `-1`/all-ones; float round-trips including `NaN` payloads,
`Inf`, `-0.0` and the smallest subnormal; range/type failures; SQLite-style
`readU64LE(pointerBytes, 0)` case from MiniSecureSSHClient.

## 2. Native memory wrappers

Current state: `nativeBytesPtr(bytes)` exists; there was no way to copy a
native region *into* managed bytes without `extern _copy`/RtlCopyMemory
handwork.

Decision (final): no new codegen builtin. `std.memory` already binds
`RtlMoveMemory`/`memmove` as `_copyNative(destination as ptr, source as ptr,
count as u64)`, so the public wrappers live in `std.memory` and work on both
targets without touching the compiler:

```minilang
function readNative(address, count)           // new bytes copy, error(1604) on bad arguments
function writeNative(address, value as bytes) // bytes written, error(1604) on bad arguments
```

Contract: `address == 0` with `count > 0` is `error(1604, ...)`, negative or
oversized counts are rejected before any read/write, and the result never
aliases native memory. Error codes stay compatible with the internal
`__ml_lib_bytes`/`__ml_lib_copy_bytes` helpers in `mlc/library_support.ml`.

Tests: `nativeBytesPtr` round-trip in both directions, zero length, null guard
and type guard; exercised through `tests/bytes_64bit.ml`. Allocation and
protection paths stay covered by the existing `std.memory` suite.

## 3. `std.json`

Current state: no JSON module; `std/test.ml` hand-rolls `_jsonEscape` and
`_jsonStringArray`, and `tools/mltest.ml` builds JSON by string concatenation.

```minilang
package std.json

function parse(text)                      // DOM value or error(27xx, "... at byte N")
function tryParse(text)                   // error-free variant: DOM or void
function stringify(value)                 // compact, object keys sorted, deterministic
function stringifyPretty(value, indent = 2)
function stringifyOrdered(value, keys)    // caller-provided key order per level
function typeName(value)                  // "null" | "boolean" | "int" | "float" | "string" | "array" | "object"
function get(value, path)                 // "a.b[0].c" lookup, void when absent
function set(value, path, item)           // returns a new DOM value
function escape(text)                     // JSON string escaping without quotes
function newBuilder()                     // incremental writer for streaming payloads
builder.appendObject() / appendArray() / appendKey(name) / appendValue(value) / toString()
```

DOM mapping: `void` → null, `bool` → boolean, `int`/`float` → number, `string`,
`array` → array, `struct`/map-like `{key, value}` pairs → object. Objects keep
insertion order when parsed; `stringify` sorts keys for byte-deterministic
output, `stringifyOrdered` keeps a requested order (JSON-RPC requires no
ordering, but deterministic output keeps our own tests and caches stable).

Contract:

- RFC 8259 only: no comments, no trailing commas, no `NaN`/`Inf` literals.
- Integers without fraction/exponent that fit `int64` stay `int`; everything
  else becomes `float`. Documented precision limit for values beyond 2^53.
- Duplicate object keys: last one wins (documented).
- Nesting depth limit 512 → error, never a runtime stack overflow.
- Errors carry the byte offset and a short reason: `error(2701, "invalid JSON
  at byte 12: expected ':'")`.
- UTF-8 input, `\uXXXX` including surrogate pairs, rejects lone surrogates.
- `stringify` of very deep DOMs is iterative to stay inside the same limit.

Tests: RFC 8259 examples, MCP/JSON-RPC 2.0 request and response payloads,
unicode escapes and surrogate pairs, duplicate keys, depth limit, invalid
documents (trailing comma, comment, bare `NaN`, unterminated string, bad UTF-8),
round-trip of a generated DOM corpus, `std/test.ml` JSON output refactored onto
`std.json` with unchanged snapshots.

## 4. `std.process` – spawn, pipes, wait

Current state: `std.process` exposes only `id`, `executablePath`,
`environment`, `currentDirectory`, `setCurrentDirectory`. There is no way to
start a child with redirected stdio.

```minilang
package std.process

struct Child
  handle as ptr
  pid as int
  stdin as ptr        // writable pipe handle, zero when not requested
  stdout as ptr       // readable pipe handle
  stderr as ptr
end struct

function spawn(path, args = [], options = void)   // options: { cwd, env, inheritEnv, captureStdout, ... }
function wait(child) -> int                        // exit code
function tryWait(child, timeoutMilliseconds) -> int // exit code or -1 on timeout
function kill(child, exitCode = 1)
function closeInput(child)
function readLine(child) -> string                 // without trailing newline
function readBytes(child, count) -> bytes
function readAll(child) -> bytes
function run(path, args = [], options = void) -> { exitCode, stdout, stderr }
```

Contract: `spawn` returns an `error(...)` value when the executable is missing
or the pipes cannot be created. `run` drains stdout and stderr concurrently so
large outputs cannot deadlock, and always waits for the child. Handles are
closed by `wait`/`kill` (double close is a documented no-op). Children are
created in their own job object on Windows so `kill` also terminates the
process tree; on Linux the child is `fork`+`execvp` with SIGTERM then SIGKILL.

Tests: echo round-trip, stderr capture, exit codes 0/1/42, `cwd` and `env`
override, missing binary error, `kill` of a sleeping child, 64 MiB stdout
without deadlock, UTF-8 output, process tree kill (child spawns a grandchild),
`tryWait` timeout, both targets.

## 5. `std.net` – IPv6 and generic resolution

Current state: IPv4 only (`std/net/_ipv4.ml`), `resolveIPv4`, `tcpConnect(host,
port)` with an IPv4 sockaddr, no `::1`, no dual-stack listeners.

```minilang
function resolve(host) -> array            // all addresses as text, IPv6 first when available
function resolveIPv6(host) -> array
function parseIPv6(text) -> bytes          // 16-byte address
function formatIPv6(address) -> string     // RFC 5952 compressed form
function parseAddress(text) -> { family, address, scopeId }
function tcpConnectAddress(address, port)  // family-aware connect
function tcpListenAddress(address, port, backlog)  // "::" listens dual-stack
function udpBindAddress(address, port)
```

Contract: `getaddrinfo` with `AF_UNSPEC`; `%scope` suffixes
(`fe80::1%3`) are parsed into `scopeId` and passed through to the sockaddr.
A socket bound to `::` accepts IPv4 peers through IPv4-mapped addresses unless
the caller disables dual-stack explicitly. Existing IPv4 functions keep their
signatures and behaviour.

Tests: `::1` loopback echo, dual-stack listener reached over `127.0.0.1`,
formatting/parsing (`::`, `::1`, `2001:db8::1`, IPv4-mapped
`::ffff:192.0.2.1`, zone id), resolution of `localhost` returning both families,
IPv4-only host still working, connection refused/error mapping, both targets.

## 6. Crypto additions

Current state: `aes_gcm`, `ecdsa_p256` (keygen+sign), `ed25519` (verify only),
`rsa` (verify only), `x509`.

```minilang
// std/crypto/aes_ctr.ml – CNG BCryptEncrypt(BCRYPT_CHAIN_MODE_CTR) / OpenSSL EVP_aes_256_ctr
function seal(key as bytes, counter as bytes, plaintext as bytes) -> bytes
function open(key as bytes, counter as bytes, ciphertext as bytes) -> bytes

// std/crypto/ed25519.ml
function keyPair() -> { publicKey as bytes, privateKey as bytes }   // 32-byte seed
function sign(privateKey as bytes, message as bytes) -> bytes       // RFC 8032, soft fallback

// std/crypto/rsa.ml
function generateKeyPair(bits = 2048) -> { modulus, exponent, d, p, q }  // CNG/OpenSSL
function signPkcs1(modulus, exponent, d, message, hashName = "SHA256") -> bytes
function signPss(modulus, exponent, d, message, hashName = "SHA256", saltLength = 32) -> bytes

// std/crypto/chacha20poly1305.ml – OpenSSL EVP on Linux, portable implementation elsewhere
function seal(key as bytes, nonce as bytes, aad as bytes, plaintext as bytes) -> bytes
function open(key as bytes, nonce as bytes, aad as bytes, ciphertext as bytes) -> bytes
```

Contract: key/nonce/IV lengths are validated with the module error code;
`open` returns `error(...)` on authentication failure and never partial
plaintext. Ed25519 signing extends the existing `_ed25519_soft.ml` (RFC 8032
section 5.1) so Windows behaves like Linux. RSA key generation uses
`BCryptGenerateKeyPair` with `e = 65537`; MinUX keeps reporting an unsupported
target for the operations the mbedTLS build cannot provide, exactly like today.
ECDSA P-256 signing is complete; Ed25519 keygen must produce the same public
key from a given seed on both platforms (test vector).

Tests: NIST AES-CTR vectors (SP 800-38A), RFC 8032 §7.1 vectors for
keygen/sign/verify, RFC 8439 §2.8.2 for ChaCha20-Poly1305, RSA PKCS#1 v1.5 and
PSS sign→verify round-trips plus OpenSSL cross-verification, auth-failure
paths, unsupported-target reporting on MinUX, key material zeroization via
`secureZero` on error paths.

## 7. `std.net` – poll/select (optional, last)

```minilang
function poll(sockets, timeoutMilliseconds) -> array   // [{ socket, readable, writable, error }]
```

Windows `WSAPoll`, Linux `poll(2)`. Tests: one readable of two sockets,
timeout, closed socket reported as error. Only implement after items 1–6 are
green; it is not a blocker for MiniSecureSSHClient.

## Cross-cutting definition of done

- Both compilers implement every builtin; parity images for all new tests are
  byte-identical (`COMPILER_PARITY.md`).
- New stdlib entry points documented in the API reference, platforms and
  error codes included.
- Tests registered in `tests/runtests.ml` and `tests/run_tests.py`; crypto
  vectors added to `tests/crypto_modern.ml`.
- Release notes, `CHANGELOG.md`, version constants, `docs/reports/release-1.3.34-version-matrix.json`.
- No import-alias or ABI regressions: the 1.3.33 regression programs keep
  passing unchanged.

## Work packages

| # | Package | Estimate |
| --- | --- | --- |
| 1 | `std.bytes` 64-bit/float | 0.5 h |
| 2 | `nativeReadBytes`/`nativeWriteBytes` + `std.memory` wrappers | 2 h |
| 3 | `std.json` | 1–2 d |
| 4 | `std.process` spawn/pipes | 1–2 d |
| 5 | `std.net` IPv6 + `resolve` | 1 d |
| 6 | AES-CTR | 0.5 d |
| 7 | Ed25519 sign/keygen | 1 d |
| 8 | RSA sign/keygen | 1 d |
| 9 | ChaCha20-Poly1305 | 1–2 d |
| 10 | `poll`/`select` | 1 d |
| 11 | Docs, version, release, parity record | 0.5 d |

## Explicit non-goals

- SSH transport (RFC 4251–4258) and MCP stay in userland projects.
- `std.http` is a 1.3.35 candidate: it depends on `std.json` for bodies and
  `std.net` for IPv6/dual-stack, and needs a separate design for chunked
  transfer, redirects and connection reuse.
