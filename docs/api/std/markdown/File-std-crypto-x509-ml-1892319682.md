# `std/crypto/x509.ml`

[Home](README.md) · [Files](Files.md)

X.509 certificate inspection and trust, PKCS#12 RSA identities, and RSA/SHA-256 signatures.

Package: [`std.crypto.x509`](Package-std-crypto-x509-1932500933.md)

Reachable from entry: **no**

## Imports

- `std/_native_memory.ml` as `memory` → [std/_native_memory.ml](File-std-native-memory-ml-2143220010.md)
- `std/bytes.ml` as `bin` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/crypto.ml` as `crypto` → [std/crypto.ml](File-std-crypto-ml-1263151193.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

<a id="constant-constant-std-crypto-x509-cert-chain-cache-only-url-retrieval-const-cert-chain-cache-only-url-retrieval-4-std-crypto-x509-ml-432829818"></a>
### CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL

```ml
const CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL = 4
```


Source: `std/crypto/x509.ml:19`

<a id="constant-constant-std-crypto-x509-cert-chain-disable-aia-const-cert-chain-disable-aia-8192-std-crypto-x509-ml-59658788"></a>
### CERT_CHAIN_DISABLE_AIA

```ml
const CERT_CHAIN_DISABLE_AIA = 8192
```


Source: `std/crypto/x509.ml:21`

<a id="constant-constant-std-crypto-x509-cert-chain-disable-auth-root-auto-update-const-cert-chain-disable-auth-root-auto-update-256-std-crypto-x509-ml-1352154145"></a>
### CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE

```ml
const CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE = 256
```


Source: `std/crypto/x509.ml:20`

<a id="constant-constant-std-crypto-x509-cert-chain-offline-const-cert-chain-offline-cert-chain-cache-only-url-retrieval-cert-chain-disable-auth-root-auto-update-cert-chain-disable-aia-std-crypto-x509-ml-821699413"></a>
### CERT_CHAIN_OFFLINE

```ml
const CERT_CHAIN_OFFLINE = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE | CERT_CHAIN_DISABLE_AIA
```


Source: `std/crypto/x509.ml:22`

<a id="constant-constant-std-crypto-x509-cert-find-has-private-key-const-cert-find-has-private-key-1376256-std-crypto-x509-ml-1735289268"></a>
### CERT_FIND_HAS_PRIVATE_KEY

```ml
const CERT_FIND_HAS_PRIVATE_KEY = 1376256
```


Source: `std/crypto/x509.ml:12`

<a id="constant-constant-std-crypto-x509-cert-ncrypt-key-spec-const-cert-ncrypt-key-spec-4294967295-std-crypto-x509-ml-1555075289"></a>
### CERT_NCRYPT_KEY_SPEC

```ml
const CERT_NCRYPT_KEY_SPEC = 4294967295
```


Source: `std/crypto/x509.ml:18`

<a id="constant-constant-std-crypto-x509-cert-store-add-always-const-cert-store-add-always-4-std-crypto-x509-ml-615648914"></a>
### CERT_STORE_ADD_ALWAYS

```ml
const CERT_STORE_ADD_ALWAYS = 4
```


Source: `std/crypto/x509.ml:14`

<a id="constant-constant-std-crypto-x509-cert-store-prov-memory-const-cert-store-prov-memory-2-std-crypto-x509-ml-236874506"></a>
### CERT_STORE_PROV_MEMORY

```ml
const CERT_STORE_PROV_MEMORY = 2
```


Source: `std/crypto/x509.ml:13`

<a id="constant-constant-std-crypto-x509-cert-x500-name-str-reverse-const-cert-x500-name-str-reverse-33554435-std-crypto-x509-ml-1497067392"></a>
### CERT_X500_NAME_STR_REVERSE

```ml
const CERT_X500_NAME_STR_REVERSE = 33554435
```


Source: `std/crypto/x509.ml:15`

- [std.crypto.x509.CertificateInfo](Type-std-crypto-x509-certificateinfo-968970208.md) — struct
<a id="constant-constant-std-crypto-x509-crypt-acquire-silent-cng-cached-const-crypt-acquire-silent-cng-cached-262209-std-crypto-x509-ml-2010537897"></a>
### CRYPT_ACQUIRE_SILENT_CNG_CACHED

```ml
const CRYPT_ACQUIRE_SILENT_CNG_CACHED = 262209
```


Source: `std/crypto/x509.ml:17`

<a id="function-function-std-crypto-x509-inspect-function-inspect-der-std-crypto-x509-ml-269079556"></a>
### inspect

```ml
function inspect(der)
```

Inspect a DER certificate. Subject uses Windows' reversed X.500 display order. Returns CertificateInfo or an error. Currently available on Windows x64.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `der` | `dynamic` | — | DER-encoded certificate bytes to decode and inspect. |


Source: `std/crypto/x509.ml:258`

<a id="constant-constant-std-crypto-x509-pad-pkcs1-const-pad-pkcs1-2-std-crypto-x509-ml-776790444"></a>
### PAD_PKCS1

```ml
const PAD_PKCS1 = 2
```


Source: `std/crypto/x509.ml:23`

<a id="constant-constant-std-crypto-x509-pkcs12-ephemeral-cng-const-pkcs12-ephemeral-cng-33280-std-crypto-x509-ml-1966900170"></a>
### PKCS12_EPHEMERAL_CNG

```ml
const PKCS12_EPHEMERAL_CNG = 33280
```


Source: `std/crypto/x509.ml:16`

<a id="constant-constant-std-crypto-x509-rsa-encryption-oid-const-rsa-encryption-oid-1-2-840-113549-1-1-1-std-crypto-x509-ml-234975885"></a>
### RSA_ENCRYPTION_OID

```ml
const RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1"
```


Source: `std/crypto/x509.ml:24`

- [std.crypto.x509.RsaIdentity](Type-std-crypto-x509-rsaidentity-1441921667.md) — class
- [std.crypto.x509.TrustAnchor](Type-std-crypto-x509-trustanchor-692838480.md) — class
<a id="function-function-std-crypto-x509-verifypkcs1sha256-function-verifypkcs1sha256-der-message-signature-std-crypto-x509-ml-345163311"></a>
### verifyPkcs1Sha256

```ml
function verifyPkcs1Sha256(der, message, signature)
```

Check an RSASSA-PKCS1-v1_5/SHA-256 signature with a DER certificate's public key. Call TrustAnchor.verifies separately when certificate trust is required.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `der` | `dynamic` | — | DER bytes of the certificate whose public key verifies the signature. |
| `message` | `dynamic` | — | Signed message bytes. |
| `signature` | `dynamic` | — | Signature bytes produced over the message hash. |


Source: `std/crypto/x509.ml:448`

<a id="constant-constant-std-crypto-x509-x509-asn-encoding-const-x509-asn-encoding-1-std-crypto-x509-ml-238797135"></a>
### X509_ASN_ENCODING

```ml
const X509_ASN_ENCODING = 1
```


Source: `std/crypto/x509.ml:11`

<a id="constant-constant-std-crypto-x509-x509-err-const-x509-err-243-std-crypto-x509-ml-1689005585"></a>
### X509_ERR

```ml
const X509_ERR = 243
```

Error code for certificate, key and platform failures.


Source: `std/crypto/x509.ml:186`
