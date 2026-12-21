# `std/crypto/ed25519.ml`

[Home](README.md) · [Files](Files.md)

Provides Ed25519 key generation, signing and verification.

Package: [`std.crypto.ed25519`](Package-std-crypto-ed25519-2118027786.md)

Reachable from entry: **no**

## Imports

- `std/crypto.ml` as `crypto` → [std/crypto.ml](File-std-crypto-ml-1263151193.md)
- `std/crypto/_ed25519_soft.ml` as `edbackend` → [std/crypto/_ed25519_soft.ml](File-std-crypto-ed25519-soft-ml-160008625.md)

## Declarations

<a id="constant-constant-std-crypto-ed25519-ed25519-err-const-ed25519-err-244-std-crypto-ed25519-ml-1244298010"></a>
### ED25519_ERR

```ml
const ED25519_ERR = 244
```

Error code returned for invalid Ed25519 arguments.


Source: `std/crypto/ed25519.ml:75`

<a id="function-function-std-crypto-ed25519-keypair-function-keypair-std-crypto-ed25519-ml-701694129"></a>
### keyPair

```ml
function keyPair()
```

Generate a fresh Ed25519 key pair from the platform CSPRNG. The private key is the 32-byte seed, the public key the compressed point `[seed]B` of RFC 8032.


Source: `std/crypto/ed25519.ml:142`

- [std.crypto.ed25519.KeyPair](Type-std-crypto-ed25519-keypair-1013564107.md) — struct
<a id="function-function-std-crypto-ed25519-publickeyfromseed-function-publickeyfromseed-seed-std-crypto-ed25519-ml-1802960778"></a>
### publicKeyFromSeed

```ml
function publicKeyFromSeed(seed)
```

Derive the Ed25519 public key for a 32-byte private seed.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `seed` | `dynamic` | — | 32-byte RFC 8032 private seed. |


Source: `std/crypto/ed25519.ml:159`

<a id="function-function-std-crypto-ed25519-sign-function-sign-privatekey-message-std-crypto-ed25519-ml-1932174512"></a>
### sign

```ml
function sign(privateKey, message)
```

Sign a message with a 32-byte private seed (RFC 8032, section 5.1.6). The result is the 64-byte `R || S` signature.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `privateKey` | `dynamic` | — | 32-byte Ed25519 private seed. |
| `message` | `dynamic` | — | Message that is signed. |


Source: `std/crypto/ed25519.ml:192`

<a id="function-function-std-crypto-ed25519-supported-function-supported-std-crypto-ed25519-ml-835023263"></a>
### supported

```ml
function supported()
```

Report whether this target provides Ed25519 verification.


Source: `std/crypto/ed25519.ml:114`

<a id="function-function-std-crypto-ed25519-verify-function-verify-publickey-message-signature-std-crypto-ed25519-ml-465689330"></a>
### verify

```ml
function verify(publicKey, message, signature)
```

Verify an Ed25519 signature over a raw message. Public keys are 32-byte compressed points and signatures are 64 bytes (`R || S`), matching RFC 8032 and OpenSSH wire encoding.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `publicKey` | `dynamic` | — | 32-byte Ed25519 public key. |
| `message` | `dynamic` | — | Message that was signed. |
| `signature` | `dynamic` | — | 64-byte Ed25519 signature. |


Source: `std/crypto/ed25519.ml:128`
