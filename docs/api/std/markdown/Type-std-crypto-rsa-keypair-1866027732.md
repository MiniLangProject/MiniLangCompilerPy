# `std.crypto.rsa.KeyPair`

[Home](README.md) · [Source file](File-std-crypto-rsa-ml-163118302.md)

<a id="struct-struct-std-crypto-rsa-keypair-struct-keypair-std-crypto-rsa-ml-317427678"></a>
## KeyPair

```ml
struct KeyPair
```

A raw RSA key pair in big-endian encoding.


Source: `std/crypto/rsa.ml:41`

## Members

<a id="field-field-std-crypto-rsa-keypair-d-d-std-crypto-rsa-ml-1857190121"></a>
### d

```ml
d
```

Private exponent d.


Source: `std/crypto/rsa.ml:47`

<a id="field-field-std-crypto-rsa-keypair-exponent-exponent-std-crypto-rsa-ml-514836963"></a>
### exponent

```ml
exponent
```

Public exponent e (65537 for generated keys).


Source: `std/crypto/rsa.ml:45`

<a id="field-field-std-crypto-rsa-keypair-modulus-modulus-std-crypto-rsa-ml-526874941"></a>
### modulus

```ml
modulus
```

Modulus n.


Source: `std/crypto/rsa.ml:43`

<a id="field-field-std-crypto-rsa-keypair-p-p-std-crypto-rsa-ml-2020455825"></a>
### p

```ml
p
```

First prime factor p.


Source: `std/crypto/rsa.ml:49`

<a id="field-field-std-crypto-rsa-keypair-q-q-std-crypto-rsa-ml-340970077"></a>
### q

```ml
q
```

Second prime factor q.


Source: `std/crypto/rsa.ml:51`
