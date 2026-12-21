# `std.crypto.x509.TrustAnchor`

[Home](README.md) · [Source file](File-std-crypto-x509-ml-1892319682.md)

<a id="class-class-std-crypto-x509-trustanchor-class-trustanchor-std-crypto-x509-ml-115321180"></a>
## TrustAnchor

```ml
class TrustAnchor
```

An owned trust anchor for offline chain validation. Call close() when done. Available on Windows x64.


Source: `std/crypto/x509.ml:273`

## Members

<a id="method-method-std-crypto-x509-trustanchor-close-synchronized-function-close-std-crypto-x509-ml-1781983857"></a>
### close

```ml
synchronized function close()
```

Release the chain engine and its trust store. Safe to call again.


Source: `std/crypto/x509.ml:336`

<a id="field-field-std-crypto-x509-trustanchor-engine-private-engine-0-std-crypto-x509-ml-929326917"></a>
### engine

```ml
private engine = 0
```


Source: `std/crypto/x509.ml:275`

<a id="static_method-static-method-std-crypto-x509-trustanchor-open-static-function-open-rootder-std-crypto-x509-ml-503937757"></a>
### open

```ml
static function open(rootDer)
```

Open a trust anchor from a DER-encoded root certificate, or return an error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `rootDer` | `dynamic` | — | DER bytes of the root certificate defining the trust anchor. |


Source: `std/crypto/x509.ml:279`

<a id="field-field-std-crypto-x509-trustanchor-store-private-store-0-std-crypto-x509-ml-1819681571"></a>
### store

```ml
private store = 0
```


Source: `std/crypto/x509.ml:274`

<a id="method-method-std-crypto-x509-trustanchor-verifies-synchronized-function-verifies-der-std-crypto-x509-ml-1863303266"></a>
### verifies

```ml
synchronized function verifies(der)
```

Check that a DER certificate has a valid chain to this anchor. Uses the current time. This offline check does not perform revocation or application-policy checks.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `der` | `dynamic` | — | DER bytes of the certificate whose chain is validated. |


Source: `std/crypto/x509.ml:313`
