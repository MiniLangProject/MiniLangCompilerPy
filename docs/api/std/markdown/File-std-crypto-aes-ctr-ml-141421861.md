# `std/crypto/aes_ctr.ml`

[Home](README.md) · [Files](Files.md)

Provides the std crypto aes_ctr package.

Package: [`std.crypto.aes_ctr`](Package-std-crypto-aes-ctr-2118774172.md)

Reachable from entry: **no**

## Declarations

<a id="constant-constant-std-crypto-aes-ctr-aes-ctr-err-const-aes-ctr-err-281-std-crypto-aes-ctr-ml-509511405"></a>
### AES_CTR_ERR

```ml
const AES_CTR_ERR = 281
```

Track the aes ctr err value used by this standard-library module.


Source: `std/crypto/aes_ctr.ml:36`

<a id="function-function-std-crypto-aes-ctr-open-function-open-key-counter-ciphertext-std-crypto-aes-ctr-ml-163321008"></a>
### open

```ml
function open(key, counter, ciphertext)
```

Decrypt data with AES-CTR; identical to seal because CTR is symmetric.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `key` | `dynamic` | — | AES key of 16, 24 or 32 bytes. |
| `counter` | `dynamic` | — | 16-byte initial counter block. |
| `ciphertext` | `dynamic` | — | Data to decrypt; any length. |


Source: `std/crypto/aes_ctr.ml:305`

<a id="function-function-std-crypto-aes-ctr-seal-function-seal-key-counter-plaintext-std-crypto-aes-ctr-ml-466513663"></a>
### seal

```ml
function seal(key, counter, plaintext)
```

Encrypt data with AES-CTR using a 16-byte initial counter block. The counter is treated as a big-endian 128-bit value and incremented for every 16-byte block, wrapping modulo 2^128. This mode provides confidentiality only, not authentication.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `key` | `dynamic` | — | AES key of 16, 24 or 32 bytes. |
| `counter` | `dynamic` | — | 16-byte initial counter block. |
| `plaintext` | `dynamic` | — | Data to encrypt; any length. |


Source: `std/crypto/aes_ctr.ml:288`
