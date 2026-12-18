# `std/crypto/chacha20poly1305.ml`

[Home](README.md) · [Files](Files.md)

Provides the std crypto chacha20poly1305 package.

Package: [`std.crypto.chacha20poly1305`](Package-std-crypto-chacha20poly1305-527852778.md)

Reachable from entry: **no**

## Declarations

<a id="constant-constant-std-crypto-chacha20poly1305-chacha20poly1305-auth-err-const-chacha20poly1305-auth-err-282-std-crypto-chacha20poly1305-ml-1228909470"></a>
### CHACHA20POLY1305_AUTH_ERR

```ml
const CHACHA20POLY1305_AUTH_ERR = 282
```

Track the chacha20poly1305 auth err value used by this standard-library module.


Source: `std/crypto/chacha20poly1305.ml:31`

<a id="constant-constant-std-crypto-chacha20poly1305-chacha20poly1305-err-const-chacha20poly1305-err-281-std-crypto-chacha20poly1305-ml-1992307533"></a>
### CHACHA20POLY1305_ERR

```ml
const CHACHA20POLY1305_ERR = 281
```

Track the chacha20poly1305 argument err value used by this standard-library module.


Source: `std/crypto/chacha20poly1305.ml:29`

<a id="constant-constant-std-crypto-chacha20poly1305-m26-const-m26-67108863-std-crypto-chacha20poly1305-ml-28118769"></a>
### M26

```ml
const M26 = 67108863
```

Track the 26-bit mask used for Poly1305 limbs.


Source: `std/crypto/chacha20poly1305.ml:35`

<a id="constant-constant-std-crypto-chacha20poly1305-m32-const-m32-4294967295-std-crypto-chacha20poly1305-ml-202080691"></a>
### M32

```ml
const M32 = 4294967295
```

Track the 32-bit mask used for ChaCha20 word arithmetic.


Source: `std/crypto/chacha20poly1305.ml:33`

<a id="function-function-std-crypto-chacha20poly1305-open-function-open-key-nonce-aad-ciphertext-std-crypto-chacha20poly1305-ml-1505326203"></a>
### open

```ml
function open(key, nonce, aad, ciphertext)
```

Verify and decrypt a ChaCha20-Poly1305 seal output. The authentication tag is checked before any plaintext is produced; a mismatch returns error(282, "authentication failed") and never yields plaintext.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `key` | `dynamic` | — | 32-byte ChaCha20 key. |
| `nonce` | `dynamic` | — | 12-byte nonce. |
| `aad` | `dynamic` | — | Additional authenticated data; may be empty. |
| `ciphertext` | `dynamic` | — | seal output: ciphertext followed by a 16-byte tag. |


Source: `std/crypto/chacha20poly1305.ml:346`

<a id="function-function-std-crypto-chacha20poly1305-seal-function-seal-key-nonce-aad-plaintext-std-crypto-chacha20poly1305-ml-714669808"></a>
### seal

```ml
function seal(key, nonce, aad, plaintext)
```

Encrypt and authenticate a message with ChaCha20-Poly1305 (RFC 8439). The result is the ciphertext followed by the 16-byte Poly1305 tag.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `key` | `dynamic` | — | 32-byte ChaCha20 key. |
| `nonce` | `dynamic` | — | 12-byte nonce. |
| `aad` | `dynamic` | — | Additional authenticated data; may be empty. |
| `plaintext` | `dynamic` | — | Data to encrypt; any length. |


Source: `std/crypto/chacha20poly1305.ml:325`
