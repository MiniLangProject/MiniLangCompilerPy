# `std.crypto.ed25519.KeyPair`

[Home](README.md) · [Source file](File-std-crypto-ed25519-ml-2142286831.md)

<a id="struct-struct-std-crypto-ed25519-keypair-struct-keypair-std-crypto-ed25519-ml-1984171326"></a>
## KeyPair

```ml
struct KeyPair
```

A raw Ed25519 key pair.


Source: `std/crypto/ed25519.ml:78`

## Members

<a id="field-field-std-crypto-ed25519-keypair-privatekey-privatekey-std-crypto-ed25519-ml-1333451771"></a>
### privateKey

```ml
privateKey
```

32-byte Ed25519 private seed (RFC 8032 scalar prefix input).


Source: `std/crypto/ed25519.ml:82`

<a id="field-field-std-crypto-ed25519-keypair-publickey-publickey-std-crypto-ed25519-ml-707961679"></a>
### publicKey

```ml
publicKey
```

32-byte Ed25519 public key (compressed point).


Source: `std/crypto/ed25519.ml:80`
