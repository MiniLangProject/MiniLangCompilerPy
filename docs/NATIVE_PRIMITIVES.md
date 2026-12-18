<!--
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
-->

# Native checksums, cryptography, and SIMD search

MiniLang exposes reusable public modules in `std` and keeps native hot paths
behind compiler/runtime intrinsics. Argument validation stays in the public
wrapper. Programs that do not use a checksum intrinsic do not include its
helper or lookup table. Search accelerates existing first-class builtins, whose
runtime entry points remain available under the established builtin model.

## Checksums

`std.checksum.crc32c` and `std.checksum.crc32` each provide:

- `compute(buffer)`
- `computeRange(buffer, offset, length)`
- `update(previous, buffer, offset, length)`
- `verify(buffer, expected)`
- `verifyRange(buffer, offset, length, expected)`

CRC-32C uses the reflected Castagnoli polynomial `0x82F63B78`
(`0x1EDC6F41` in normal form). CRC-32/IEEE uses the reflected polynomial
`0xEDB88320` (`0x04C11DB7` in normal form). Both use initial value
`0xFFFFFFFF`, reflected input/output, and final XOR `0xFFFFFFFF`.

CRC-32C dispatches to x64 SSE4.2 `CRC32` instructions, processing eight bytes
per main-loop iteration. The bit-compatible table implementation is selected
when SSE4.2 is unavailable or disabled. CRC-32/IEEE uses runtime-gated PCLMULQDQ
folding for ranges of at least 64 bytes. Short inputs, disabled/unsupported
PCLMUL, and the last 0–15 bytes use its separate table. The x86 `CRC32`
instruction itself does not implement IEEE CRC-32. Incremental seeds and
zero-length updates have identical semantics in both paths. No AVX, SSSE3 or
SSE4.1 capability is needed by the IEEE folding path.
Range and tag checks occur once before the allocation-free raw update loop.

The IEEE folding/reduction implementation is derived from Intel ISA-L.
Distribute [its notice](../THIRD_PARTY_NOTICES.md) with generated programs that
include that helper. See the [measurements](reports/ISA_RUNTIME_2026-10-20.md).

## Cryptography

`std.crypto` provides SHA-256, SHA-384, SHA-512, HMAC-SHA-256,
HMAC-SHA-384, HMAC-SHA-512, HKDF-SHA-256, HKDF-SHA-384, HKDF-SHA-512,
PBKDF2-HMAC-SHA-256, PBKDF2-HMAC-SHA-384, X25519, secure random bytes,
`constantTimeEquals`, and `secureZero`.
`std.crypto.aes_gcm` provides AES-256-GCM `seal`/`open` and
`encrypt`/`decrypt`.
`std.crypto.ecdsa_p256` provides `generateKeyPair`, `sign`, `signDigest`,
`verify`, and `verifyDigest` for ECDSA P-256/SHA-256. Private keys are 32-byte
big-endian scalars, public keys use the 64-byte big-endian `X || Y`
representation, and signatures use the fixed-width 64-byte IEEE-P1363
`r || s` representation.
`std.crypto.rsa` verifies and produces RSA PKCS#1 v1.5 and PSS signatures
over SHA-256, SHA-384, or SHA-512. Keys are passed as raw big-endian modulus,
exponent and private exponent byte strings, which is the representation used by
SSH `rsa-sha2-*` and JWK, so no DER/SPKI parser runs in MiniLang.
`generateKeyPair(bits)` returns `modulus`, `exponent`, `d`, `p` and `q`.
`std.crypto.aes_ctr` provides AES-128/192/256 CTR `seal`/`open` with a 16-byte
initial counter; `std.crypto.chacha20poly1305` provides RFC 8439 `seal`/`open`
with a 32-byte key, 12-byte nonce and additional authenticated data.
`std.crypto.ed25519` offers `verify(publicKey, message, signature)`,
`keyPair()`, `publicKeyFromSeed(seed)` and `sign(privateKey, message)` over RFC
8032 (32-byte seeds and public keys, 64-byte `R || S` signatures).

Cryptographic operations are delegated to Windows CNG (`bcrypt.dll`) or Linux
OpenSSL 3 (`libcrypto.so.3`) rather than application-level MiniLang loops, with
a few documented exceptions. AES-CTR is built as an AES-ECB keystream XORed in
MiniLang, because CNG has no CTR chaining mode; the keystream blocks are
encrypted by the platform cipher in one call, so only the XOR runs in MiniLang.
ChaCha20-Poly1305 is implemented in MiniLang from RFC 8439 and therefore works
on every target, including MinUX. No tested Windows build exposes an Ed25519
CNG algorithm (`BCryptOpenAlgorithmProvider` reports `STATUS_NOT_SUPPORTED` for
`Ed25519`, `EdDSA`, and `Ed448`, including on Windows 11 26H2), so Windows uses
the portable RFC 8032 implementation in `std/crypto/_ed25519_soft.ml` for key
derivation, signing and verification. Its verifier processes only public data;
its signer runs on secret seeds and is not constant-time, so it is intended for
handshake-rate traffic rather than bulk signing. Linux uses OpenSSL's raw
Ed25519 EVP keys.

The public API, validation and result layout are identical on Windows and
Linux. Windows one-shot SHA-256/384/512 and HMAC use CNG algorithm
pseudo-handles, so repeated calls do not reopen a provider; PBKDF2 and AES-GCM
still create their own required native state. Concurrent hash/HMAC calls are
regression tested on both targets. AES-GCM accepts
exactly 32-byte keys, nonces from 12 through 16 bytes, and tags from 12 through
16 bytes. Decryption returns an error and wipes its temporary output when native
authentication fails, so unauthenticated plaintext is never returned.
Ciphertext, tag, nonce, AAD, or key changes therefore fail authentication.
AES-GCM stays a one-shot AEAD: the API holds no nonce counter and no traffic-key
state, so callers encrypting several messages under one key must track the GCM
per-key limits (2^32 invocations and 2^39-256 bits of plaintext) and rekey
before reaching them.

ECDSA signing requires both the private scalar and the matching public point
because CNG imports a private key only as a complete `X || Y || d` blob, so
`sign`/`signDigest` reject a zero, malformed, or wrong-length public key instead
of signing with an incomplete key. Verification hashes the message with SHA-256
in the public wrapper and delegates curve operations to CNG or OpenSSL. The
wrappers return `false` for malformed arguments, invalid points, backend
failures, and signature mismatch, and a typed `error(...)` for arguments that
violate the documented key, digest, or signature layout.

RSA verification imports public material only. PKCS#1 v1.5 and PSS use CNG
`BCryptImportKeyPair`/`BCryptVerifySignature` with `BCRYPT_PAD_PKCS1` or
`BCRYPT_PAD_PSS`, and OpenSSL `RSA_verify`/`RSA_verify_PKCS1_PSS_mgf1`. OpenSSL's
PSS entry point expects the encoded message rather than the signature, so the
Linux backend first recovers it with a raw public exponentiation
(`RSA_public_decrypt` with `RSA_NO_PADDING`).

RSA signing does not call the platform provider at all: `signPkcs1` and
`signPss` build the encoded message in MiniLang and raise it to `d` with
`std.math.bigint.modPow`, so `n`, `e` and `d` produce the same signature on
every target, including MinUX. PSS salts come from `std.crypto.secureRandom`.
`generateKeyPair` also runs in MiniLang: it draws candidates from the platform
CSPRNG, rejects small factors, confirms them with Miller-Rabin rounds and
computes `d = e^-1 mod (p-1)(q-1)`, so key generation needs no provider beyond
secure random bytes. A 2048-bit key takes roughly 0.7 s and a 1024-bit key
roughly 0.05 s on the reference machine.

X25519 uses CNG's `curve25519` provider on Windows and EVP raw X25519 keys on
Linux. The Windows bridge converts CNG's raw-secret byte order to RFC 7748
order; both backends clamp a temporary private-key copy and reject an all-zero
shared secret. Random bytes use CNG's system-preferred RNG or OpenSSL
`RAND_bytes`.

`pbkdf2Sha256(password, salt, iterations, length)` and
`pbkdf2Sha384(password, salt, iterations, length)` validate positive iteration
and output counts, then call CNG `BCryptDeriveKeyPBKDF2` or OpenSSL
`PKCS5_PBKDF2_HMAC`. Password and salt are byte arrays; callers remain
responsible for choosing a protocol-specific iteration count and wiping
caller-owned secret buffers.

MinUX uses its mbedTLS shim for hashes, HMAC, HKDF, PBKDF2, AES-GCM, X25519 and
P-256 verification. SHA-512/HMAC-SHA-512 require the rebuilt
`native/minux/crypto.c` shim. P-256 key generation and signing, RSA
verification, AES-CTR and Ed25519 have no MinUX provider yet: the corresponding
`supported()`/`supportedSigning()` predicates return `false` and the typed
wrappers report an unsupported-target error instead of silently degrading. RSA
signing, RSA key generation and ChaCha20-Poly1305 are portable MiniLang code and
do work on MinUX.

Security boundaries:

- `constantTimeEquals` has no content-dependent early exit for equal-length
  byte arrays; a public length mismatch is rejected immediately.
- `secureZero` calls a platform wipe primitive that generated code cannot
  elide: `RtlZeroMemory` on Windows and `explicit_bzero` (glibc or the MinUX
  shim) elsewhere. It still cannot erase earlier language/runtime copies.
  Avoid unnecessary secret copies and wipe caller-owned key buffers as soon as
  possible.
- Errors never include keys, plaintext, derived secrets, or random material.
- Linux crypto images require an x64 OpenSSL 3 installation providing
  `libcrypto.so.3`; Windows uses the system-provided CNG library.
- Protocol-level nonce uniqueness, key rotation, transcript construction, and
  trust decisions remain the caller's responsibility. The new signing APIs do
  not add certificate, SPKI, or key-store handling; callers supply raw keys.

## Search dispatch

Byte and byte-indexed string `indexOf`/`lastIndexOf` use AVX2 candidate
scans in 32-byte blocks, SSE2 scans in 16-byte blocks, or a scalar fallback.
A candidate is confirmed by the existing exact memory comparison, so multi-byte
patterns and overlapping reverse matches preserve previous semantics.
`startsWith`, `endsWith`, and equality continue using the SIMD memory
comparison path. Empty patterns, clamped start positions, embedded zero bytes,
and invalid argument behavior remain unchanged.

## CPU features and testing

`std.cpu` publishes these flags: `SSE2`, `SSE42`, `AVX`, `AVX2`,
`AES_NI`, `PCLMULQDQ`, `SHA`, `ERMS` (128), and `FSRM` (256).
The existing flag values are unchanged. Detection runs once during process
startup. AVX and AVX2 are active only when CPUID and XGETBV confirm OS support
for XMM/YMM state.

`features()` returns detected capabilities and `activeFeatures()` returns
the current dispatch mask. `setDispatchMaskForTesting(mask)` can only remove
detected features; passing `-1` restores them. It exists for deterministic
fallback tests and benchmarks, not for application feature spoofing.

Copy helpers use bounded scalar/SSE2 loads for small ranges, unrolled AVX
copies where available, and ERMS `REP MOVSB` starting at 64 KiB. FSRM does not
unconditionally select short REP: it was slower for unaligned short copies on
the evaluation CPU. Fill helpers use SIMD through 256 bytes and retain the
established `REP STOSB` path above that, bypassing redundant vector setup.
FSRM is a MOVSB capability, not a guarantee about STOSB. Baseline x64 remains
supported; no new minimum CPU requirement is introduced. The internal fast
copy helper requires non-overlapping ranges. Public `copyBytes` and `copyArray`
operations use an overlap-safe move helper: disjoint ranges use the fast copy,
while overlapping ranges are copied in a safe direction without allocating a
temporary buffer. Identical source and destination ranges are a no-op. Array
copies remain shallow and retain the GC write barrier.

The shared overlap, UTF-8 byte-length and compiler-parity regressions are
documented in the [native copy and length validation](reports/NATIVE_COPY_AND_LENGTH_2026-11-25.md).

The focused suites are `tests/isa_runtime.ml`, `tests/checksum_runtime.ml`,
`tests/crypto_cng.ml`, `tests/crypto_modern.ml`, `tests/ecdsa_p256.ml`, and
`tests/simd_search.ml`. Reproducible diagnostic
benchmarks and comparison guidance are in `benchmarks/`.
