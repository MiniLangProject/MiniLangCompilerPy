# `std/crypto/rsa.ml`

[Home](README.md) · [Files](Files.md)

Provides RSA PKCS#1 v1.5 and PSS signature verification.

Package: [`std.crypto.rsa`](Package-std-crypto-rsa-1408729101.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `bin` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/crypto.ml` as `crypto` → [std/crypto.ml](File-std-crypto-ml-1263151193.md)
- `std/crypto/_cng.ml` as `backend` → [std/crypto/_cng.ml](File-std-crypto-cng-ml-1099901917.md)
- `std/math/bigint.ml` as `bigint` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)

## Declarations

<a id="function-function-std-crypto-rsa-generatekeypair-function-generatekeypair-bits-2048-std-crypto-rsa-ml-1075229944"></a>
### generateKeyPair

```ml
function generateKeyPair(bits = 2048)
```

Generate an RSA key pair with the requested modulus size.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `bits` | `dynamic` | <code>2048</code> | Modulus size in bits, a multiple of 8 between 512 and 4096. |


Source: `std/crypto/rsa.ml:330`

- [std.crypto.rsa.KeyPair](Type-std-crypto-rsa-keypair-1866027732.md) — struct
<a id="constant-constant-std-crypto-rsa-rsa-err-const-rsa-err-243-std-crypto-rsa-ml-2083527341"></a>
### RSA_ERR

```ml
const RSA_ERR = 243
```

Error code returned for invalid RSA arguments or backend failures.


Source: `std/crypto/rsa.ml:55`

<a id="function-function-std-crypto-rsa-signpkcs1-function-signpkcs1-modulus-exponent-d-message-hashname-sha256-std-crypto-rsa-ml-1996604155"></a>
### signPkcs1

```ml
function signPkcs1(modulus, exponent, d, message, hashName = "SHA256")
```

Sign a message with PKCS#1 v1.5 padding (rsa-sha2-256/384/512).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `d` | `dynamic` | — | Big-endian RSA private exponent. |
| `message` | `dynamic` | — | Message to sign. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |


Source: `std/crypto/rsa.ml:477`

<a id="function-function-std-crypto-rsa-signpkcs1digest-function-signpkcs1digest-modulus-exponent-d-digest-hashname-sha256-std-crypto-rsa-ml-830621546"></a>
### signPkcs1Digest

```ml
function signPkcs1Digest(modulus, exponent, d, digest, hashName = "SHA256")
```

Sign a precomputed digest with PKCS#1 v1.5 padding.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `d` | `dynamic` | — | Big-endian RSA private exponent. |
| `digest` | `dynamic` | — | Digest to sign. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |


Source: `std/crypto/rsa.ml:406`

<a id="function-function-std-crypto-rsa-signpss-function-signpss-modulus-exponent-d-message-hashname-sha256-saltlength-32-std-crypto-rsa-ml-1376244413"></a>
### signPss

```ml
function signPss(modulus, exponent, d, message, hashName = "SHA256", saltLength = 32)
```

Sign a message with PSS padding.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `d` | `dynamic` | — | Big-endian RSA private exponent. |
| `message` | `dynamic` | — | Message to sign. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |
| `saltLength` | `dynamic` | <code>32</code> | PSS salt length in bytes. |


Source: `std/crypto/rsa.ml:494`

<a id="function-function-std-crypto-rsa-signpssdigest-function-signpssdigest-modulus-exponent-d-digest-hashname-sha256-saltlength-32-std-crypto-rsa-ml-1592453306"></a>
### signPssDigest

```ml
function signPssDigest(modulus, exponent, d, digest, hashName = "SHA256", saltLength = 32)
```

Sign a precomputed digest with PSS padding (RFC 8017).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `d` | `dynamic` | — | Big-endian RSA private exponent. |
| `digest` | `dynamic` | — | Digest to sign. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |
| `saltLength` | `dynamic` | <code>32</code> | PSS salt length in bytes. |


Source: `std/crypto/rsa.ml:435`

<a id="function-function-std-crypto-rsa-supported-function-supported-std-crypto-rsa-ml-1345644307"></a>
### supported

```ml
function supported()
```

Report whether this target provides native RSA verification.


Source: `std/crypto/rsa.ml:64`

<a id="function-function-std-crypto-rsa-verifypkcs1-function-verifypkcs1-modulus-exponent-message-signature-hashname-sha256-std-crypto-rsa-ml-1784801003"></a>
### verifyPkcs1

```ml
function verifyPkcs1(modulus, exponent, message, signature, hashName = "SHA256")
```

Verify a PKCS#1 v1.5 signature over a message (rsa-sha2-256/384/512).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `message` | `dynamic` | — | Message that was signed. |
| `signature` | `dynamic` | — | Big-endian signature of modulus length. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |


Source: `std/crypto/rsa.ml:126`

<a id="function-function-std-crypto-rsa-verifypkcs1digest-function-verifypkcs1digest-modulus-exponent-digest-signature-hashname-sha256-std-crypto-rsa-ml-1089600604"></a>
### verifyPkcs1Digest

```ml
function verifyPkcs1Digest(modulus, exponent, digest, signature, hashName = "SHA256")
```

Verify a PKCS#1 v1.5 signature over a precomputed digest.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `digest` | `dynamic` | — | Digest of the signed message. |
| `signature` | `dynamic` | — | Big-endian signature of modulus length. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |


Source: `std/crypto/rsa.ml:115`

<a id="function-function-std-crypto-rsa-verifypss-function-verifypss-modulus-exponent-message-signature-hashname-sha256-saltlength-32-std-crypto-rsa-ml-2141169861"></a>
### verifyPss

```ml
function verifyPss(modulus, exponent, message, signature, hashName = "SHA256", saltLength = 32)
```

Verify a PSS signature over a message.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `message` | `dynamic` | — | Message that was signed. |
| `signature` | `dynamic` | — | Big-endian signature of modulus length. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |
| `saltLength` | `dynamic` | <code>32</code> | PSS salt length in bytes. |


Source: `std/crypto/rsa.ml:160`

<a id="function-function-std-crypto-rsa-verifypssdigest-function-verifypssdigest-modulus-exponent-digest-signature-hashname-sha256-saltlength-32-std-crypto-rsa-ml-1521329644"></a>
### verifyPssDigest

```ml
function verifyPssDigest(modulus, exponent, digest, signature, hashName = "SHA256", saltLength = 32)
```

Verify a PSS signature over a precomputed digest.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Big-endian RSA modulus n. |
| `exponent` | `dynamic` | — | Big-endian RSA public exponent e. |
| `digest` | `dynamic` | — | Digest of the signed message. |
| `signature` | `dynamic` | — | Big-endian signature of modulus length. |
| `hashName` | `dynamic` | <code>&#34;SHA256&#34;</code> | `SHA256`, `SHA384` or `SHA512`. |
| `saltLength` | `dynamic` | <code>32</code> | PSS salt length in bytes. |


Source: `std/crypto/rsa.ml:143`
