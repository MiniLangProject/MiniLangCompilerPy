# MiniLang 1.3.33

## Language

- `import ... as <alias>` is file-local in both the Python reference compiler
  and the self-hosted compiler. Two files may reuse the same alias for
  different packages, and an alias declared in an imported file is no longer
  visible to its importers. Declaring the same alias for two packages inside
  one file still fails with
  `alias ... refers to multiple packages: ... in this file`.
- The Python and self-hosted compilers keep byte-identical image output; the
  parity corpus covers the language suite, codegen optimizations, crypto,
  binary memory, compression, array equality and checksum programs.

## Standard library

- `std.crypto` adds SHA-512, HMAC-SHA-512, HKDF-SHA-512 and
  `RtlZeroMemory`/`explicit_bzero`-backed `secureZero`.
- `std.crypto.ecdsa_p256` adds P-256 key generation and signing
  (`generateKeyPair`, `sign`, `signDigest`, `verifyDigest`) on CNG and OpenSSL.
- `std.crypto.rsa` verifies PKCS#1 v1.5 and PSS signatures over raw big-endian
  modulus/exponent keys for SHA-256/384/512.
- `std.crypto.ed25519.verify` implements RFC 8032 verification with OpenSSL EVP
  on Linux and a portable fallback on Windows, where CNG has no Ed25519
  provider.
- MinUX keeps the mbedTLS primitives and gains SHA-512 from the rebuilt
  `native/minux/crypto.c`; P-256 signing, RSA and Ed25519 report an unsupported
  target instead of failing silently.
- `std._native_memory._copy` now declares `ptr` parameters, so importing
  `std.net` and `std.memory` in the same program no longer reports
  `incompatible ABI signature ... RtlMoveMemory`.

## Tests

- The import-alias regressions run on both compilers: equal aliases in
  different files compile and run, an alias from an imported file is rejected
  in the entry file, and a duplicate alias inside one file is rejected.

## Downloads

The Python reference compiler is distributed as source with a SHA-256 sidecar.
The [self-hosted release](https://github.com/MiniLangProject/MiniLangCompilerML/releases/tag/v1.3.33)
provides Windows x64 and Linux x64 binaries.
