# `std.crypto.ecdsa_p256.KeyPair`

[Home](README.md) · [Source file](File-std-crypto-ecdsa-p256-ml-1815373426.md)

<a id="struct-struct-std-crypto-ecdsa-p256-keypair-struct-keypair-std-crypto-ecdsa-p256-ml-983707872"></a>
## KeyPair

```ml
struct KeyPair
```

A raw P-256 key pair. The private key is a 32-byte big-endian scalar and the public key is the 64-byte big-endian affine point X||Y.


Source: `std/crypto/ecdsa_p256.ml:38`

## Members

<a id="field-field-std-crypto-ecdsa-p256-keypair-privatekey-privatekey-std-crypto-ecdsa-p256-ml-144420419"></a>
### privateKey

```ml
privateKey
```

Nonzero 32-byte private scalar.


Source: `std/crypto/ecdsa_p256.ml:40`

<a id="field-field-std-crypto-ecdsa-p256-keypair-publickey-publickey-std-crypto-ecdsa-p256-ml-696137559"></a>
### publicKey

```ml
publicKey
```

Public point as X||Y.


Source: `std/crypto/ecdsa_p256.ml:42`
