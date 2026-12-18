# `std.crypto.x509.CertificateInfo`

[Home](README.md) · [Source file](File-std-crypto-x509-ml-1892319682.md)

<a id="struct-struct-std-crypto-x509-certificateinfo-struct-certificateinfo-std-crypto-x509-ml-620921428"></a>
## CertificateInfo

```ml
struct CertificateInfo
```

The formatted subject and uppercase hexadecimal serial number from a DER certificate.


Source: `std/crypto/x509.ml:189`

## Members

<a id="field-field-std-crypto-x509-certificateinfo-serial-serial-std-crypto-x509-ml-851016955"></a>
### serial

```ml
serial
```

Uppercase hexadecimal serial number from the certificate's ASN.1 integer.


Source: `std/crypto/x509.ml:193`

<a id="field-field-std-crypto-x509-certificateinfo-subject-subject-std-crypto-x509-ml-1229380959"></a>
### subject

```ml
subject
```

Formatted subject distinguished name in reversed X.500 display order.


Source: `std/crypto/x509.ml:191`
