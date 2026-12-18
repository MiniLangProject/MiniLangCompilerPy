# MiniLang 1.3.34

## Language

- The Python reference compiler and the self-hosted compiler keep byte-identical
  image output. The parity corpus now also covers the 1.3.34 standard-library
  additions (`bytes_64bit`, `json_runtime`, `process_spawn`, `net_ipv6`,
  `crypto_stream`, `crypto_keys`).
- Documentation comments were completed across the compiler and the standard
  library. Strict MiniDoc 0.5.0 validation of the standard library reports no
  warnings for the documented sources; the only remaining findings are class
  methods with a visibility modifier, which MiniDoc 0.5.0 cannot associate with
  a comment block (reproducible with a minimal class).

## Standard library

- `std.bytes` reads and writes 64-bit words in both byte orders
  (`readU64LE`, `readU64BE`, `writeU64LE`, `writeU64BE`), exposes the two
  unsigned 32-bit halves through `readU64Parts`/`writeU64Parts`, adds signed
  `readI64LE`/`readI64BE`/`writeI64LE`/`writeI64BE` and IEEE-754 access through
  `readF32LE`, `readF32BE`, `readF64LE`, `readF64BE` and the matching writers.
  Floats travel through `binary struct` carriers, so bit patterns of any
  magnitude survive transport exactly.
- `std.memory` adds `readNative(address, count)` and
  `writeNative(address, value)`. Both reuse the existing `_copyNative`
  (`RtlMoveMemory`/`memmove`) binding, validate the ranges first and report
  `error(1604, ...)` instead of touching invalid memory.
- `std.json` is new: `parse`, `tryParse`, `stringify`, `stringifyPretty`, `get`,
  `escape` and `typeName` implement RFC 8259 with `void` for `null`, `int` for
  integral numbers inside the 61-bit range, `float` for every other number and
  `std.ds.hashmap.HashMap` for objects. Numbers are converted with `bigint`
  arithmetic and assembled from/to their IEEE-754 bit pattern, so parsing is
  correctly rounded over the full double range and rendering emits the shortest
  digit string that reparses to the same bits. Errors carry
  `error(2701, "invalid JSON at byte N: ...")`, nesting is capped at 512
  levels, object keys stay sorted by UTF-8 bytes for deterministic output.
- `std.process` runs child processes with pipes: `exec`, `capture`,
  `captureOut` return a `CaptureResult` with exit code, standard output and
  standard error, and `where` resolves executables through `PATH`/`PATHEXT`.
- `std.net` gains IPv6 and readiness polling: `parseIPv6`, `formatIPv6`,
  `resolveAddress` and `pollSockets` implement RFC 4291/RFC 5952 text handling,
  system name resolution for both families and `WSAPoll`/`poll(2)` based
  readiness reporting.
- `std.crypto.aes_ctr` adds AES-128/192/256 in CTR mode (`seal`, `open`) on top
  of an AES-ECB keystream, because CNG has no CTR chaining mode.
- `std.crypto.chacha20poly1305` adds RFC 8439 authenticated encryption (`seal`,
  `open`) implemented in MiniLang, so it also works on MinUX.
- `std.crypto.ed25519` adds `keyPair`, `publicKeyFromSeed` and `sign` next to
  `verify`: portable RFC 8032 on Windows, OpenSSL raw Ed25519 keys on Linux,
  unsupported-target errors on MinUX.
- `std.crypto.rsa` adds `generateKeyPair`, `signPkcs1` and `signPss`. Keys are
  exported as raw big-endian modulus, exponent, `d`, `p` and `q`; signatures are
  computed in MiniLang with `std.math.bigint` modular exponentiation, so the
  same key produces the same PKCS#1 v1.5 signature on every target.
- `docs/PLATFORM_SERVICES.md` documents the new byte, memory, process,
  networking and crypto surfaces.

## Tests

- New fixtures cover 64-bit and float byte access, the JSON parser and
  serializer (extremes, unicode escapes, JSON-RPC payloads, depth limits,
  error contract), process capture with large output, IPv6 loopback with
  polling, AES-CTR NIST SP 800-38A vectors with ChaCha20-Poly1305 RFC 8439
  vectors, and Ed25519 RFC 8032 vectors plus RSA PKCS#1 v1.5/PSS signing.

## Known issues

- The Linux runtime prints floats through its embedded `_gcvt` replacement.
  Integral values omit the trailing `.` that the Windows runtime emits, and
  values with a decimal exponent (for example `1e20`) are formatted
  incorrectly. This is pre-existing, affects only float-to-text output on
  Linux, and leaves generated images, `std.json` and the parity corpus
  untouched. A corrected formatter is planned for 1.3.35.

## Downloads

The Python reference compiler is distributed as source with a SHA-256 sidecar.
The [self-hosted release](https://github.com/MiniLangProject/MiniLangCompilerML/releases/tag/v1.3.34)
provides Windows x64 and Linux x64 binaries.
