# `std.crypto.x509.RsaIdentity`

[Home](README.md) · [Source file](File-std-crypto-x509-ml-1892319682.md)

<a id="class-class-std-crypto-x509-rsaidentity-class-rsaidentity-std-crypto-x509-ml-1746401540"></a>
## RsaIdentity

```ml
class RsaIdentity
```

An owned RSA identity imported with an ephemeral private key. Call close() when done. Available on Windows x64.


Source: `std/crypto/x509.ml:348`

## Members

<a id="field-field-std-crypto-x509-rsaidentity-certificate-private-certificate-0-std-crypto-x509-ml-1681348810"></a>
### certificate

```ml
private certificate = 0
```


Source: `std/crypto/x509.ml:350`

<a id="method-method-std-crypto-x509-rsaidentity-certificateder-synchronized-function-certificateder-std-crypto-x509-ml-1988677520"></a>
### certificateDer

```ml
synchronized function certificateDer()
```

Return a copy of the certificate DER, or an error if the identity is closed.


Source: `std/crypto/x509.ml:400`

<a id="method-method-std-crypto-x509-rsaidentity-close-synchronized-function-close-std-crypto-x509-ml-1703397008"></a>
### close

```ml
synchronized function close()
```

Release the private key and certificate. Safe to call again.


Source: `std/crypto/x509.ml:430`

<a id="static_method-static-method-std-crypto-x509-rsaidentity-importpkcs12-static-function-importpkcs12-pfx-password-std-crypto-x509-ml-1134253396"></a>
### importPkcs12

```ml
static function importPkcs12(pfx, password)
```

Import the first RSA certificate with a private key in a PKCS#12 bundle, or return an error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `pfx` | `dynamic` | — | PKCS#12 bundle bytes containing certificates and a private key. |
| `password` | `dynamic` | — | String password protecting the PKCS#12 bundle. |


Source: `std/crypto/x509.ml:357`

<a id="field-field-std-crypto-x509-rsaidentity-key-private-key-0-std-crypto-x509-ml-990253454"></a>
### key

```ml
private key = 0
```


Source: `std/crypto/x509.ml:351`

<a id="field-field-std-crypto-x509-rsaidentity-releasekey-private-releasekey-false-std-crypto-x509-ml-310738481"></a>
### releaseKey

```ml
private releaseKey = false
```


Source: `std/crypto/x509.ml:352`

<a id="method-method-std-crypto-x509-rsaidentity-signpkcs1sha256-synchronized-function-signpkcs1sha256-message-std-crypto-x509-ml-2143735503"></a>
### signPkcs1Sha256

```ml
synchronized function signPkcs1Sha256(message)
```

Sign a byte message using RSASSA-PKCS1-v1_5 with SHA-256.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `message` | `dynamic` | — | Bytes whose SHA-256 hash is signed with the identity key. |


Source: `std/crypto/x509.ml:409`

<a id="field-field-std-crypto-x509-rsaidentity-store-private-store-0-std-crypto-x509-ml-301425634"></a>
### store

```ml
private store = 0
```


Source: `std/crypto/x509.ml:349`
