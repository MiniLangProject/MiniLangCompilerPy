# `std/crypto/ecdsa_p256.ml`

[Home](README.md) · [Files](Files.md)

Provides ECDSA-P256 key generation, signing and verification backed by the platform crypto provider.

Package: [`std.crypto.ecdsa_p256`](Package-std-crypto-ecdsa-p256-1946688473.md)

Reachable from entry: **no**

## Imports

- `std/crypto.ml` as `crypto` → [std/crypto.ml](File-std-crypto-ml-1263151193.md)
- `std/crypto/_cng.ml` as `backend` → [std/crypto/_cng.ml](File-std-crypto-cng-ml-1099901917.md)

## Declarations

<a id="constant-constant-std-crypto-ecdsa-p256-ecdsa-p256-err-const-ecdsa-p256-err-242-std-crypto-ecdsa-p256-ml-403266780"></a>
### ECDSA_P256_ERR

```ml
const ECDSA_P256_ERR = 242
```

Error code returned for invalid ECDSA-P256 arguments or backend failures.


Source: `std/crypto/ecdsa_p256.ml:34`

<a id="function-function-std-crypto-ecdsa-p256-generatekeypair-function-generatekeypair-std-crypto-ecdsa-p256-ml-1537756245"></a>
### generateKeyPair

```ml
function generateKeyPair()
```

Generate a P-256 key pair with the platform provider.


Source: `std/crypto/ecdsa_p256.ml:71`

- [std.crypto.ecdsa_p256.KeyPair](Type-std-crypto-ecdsa-p256-keypair-1866952080.md) — struct
<a id="function-function-std-crypto-ecdsa-p256-sign-function-sign-privatekey-publickey-message-std-crypto-ecdsa-p256-ml-978232432"></a>
### sign

```ml
function sign(privateKey, publicKey, message)
```

Hash a message with SHA-256 and sign it.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `privateKey` | `dynamic` | — | Nonzero 32-byte private scalar. |
| `publicKey` | `dynamic` | — | Matching 64-byte X\|\|Y public point. |
| `message` | `dynamic` | — | Message whose SHA-256 digest is signed. |


Source: `std/crypto/ecdsa_p256.ml:112`

<a id="function-function-std-crypto-ecdsa-p256-signdigest-function-signdigest-privatekey-publickey-digest-std-crypto-ecdsa-p256-ml-844750761"></a>
### signDigest

```ml
function signDigest(privateKey, publicKey, digest)
```

Sign a precomputed 32-byte digest. The public key is required because Windows CNG imports a private key only as a complete X||Y||d blob.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `privateKey` | `dynamic` | — | Nonzero 32-byte private scalar. |
| `publicKey` | `dynamic` | — | Matching 64-byte X\|\|Y public point. |
| `digest` | `dynamic` | — | 32-byte digest to sign. |


Source: `std/crypto/ecdsa_p256.ml:92`

<a id="function-function-std-crypto-ecdsa-p256-supportedsigning-function-supportedsigning-std-crypto-ecdsa-p256-ml-1412518925"></a>
### supportedSigning

```ml
function supportedSigning()
```

Report whether this target provides native P-256 key generation and signing.


Source: `std/crypto/ecdsa_p256.ml:62`

<a id="function-function-std-crypto-ecdsa-p256-verify-function-verify-publickey-message-signature-std-crypto-ecdsa-p256-ml-1397114268"></a>
### verify

```ml
function verify(publicKey, message, signature)
```

Verify a SHA-256 ECDSA-P256 signature. Public keys use the 64-byte big-endian X||Y representation. Signatures use the fixed-width 64-byte IEEE-P1363 r||s representation.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `publicKey` | `dynamic` | — | Raw P-256 public key. |
| `message` | `dynamic` | — | Message whose signature is checked. |
| `signature` | `dynamic` | — | Raw IEEE-P1363 signature. |


Source: `std/crypto/ecdsa_p256.ml:138`

<a id="function-function-std-crypto-ecdsa-p256-verifydigest-function-verifydigest-publickey-digest-signature-std-crypto-ecdsa-p256-ml-2141623655"></a>
### verifyDigest

```ml
function verifyDigest(publicKey, digest, signature)
```

Verify a precomputed 32-byte digest.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `publicKey` | `dynamic` | — | Raw P-256 public key. |
| `digest` | `dynamic` | — | 32-byte digest that was signed. |
| `signature` | `dynamic` | — | Raw IEEE-P1363 signature. |


Source: `std/crypto/ecdsa_p256.ml:125`
