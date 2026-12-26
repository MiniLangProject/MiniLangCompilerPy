# `std.net.url.Url`

[Home](README.md) · [Source file](File-std-net-url-ml-640964499.md)

<a id="struct-struct-std-net-url-url-struct-url-std-net-url-ml-1161352616"></a>
## Url

```ml
struct Url
```

Parsed HTTP or HTTPS URL.


Source: `std/net/url.ml:13`

## Members

<a id="field-field-std-net-url-url-authority-authority-std-net-url-ml-719679887"></a>
### authority

```ml
authority
```

Host authority as it should appear in an HTTP Host field.


Source: `std/net/url.ml:21`

<a id="field-field-std-net-url-url-fragment-fragment-std-net-url-ml-2003797011"></a>
### fragment

```ml
fragment
```

Fragment text, or void if absent.


Source: `std/net/url.ml:25`

<a id="field-field-std-net-url-url-host-host-std-net-url-ml-1048170631"></a>
### host

```ml
host
```

Host name or IPv6 literal without brackets.


Source: `std/net/url.ml:17`

<a id="field-field-std-net-url-url-port-port-std-net-url-ml-1921323645"></a>
### port

```ml
port
```

Explicit or default port.


Source: `std/net/url.ml:19`

<a id="field-field-std-net-url-url-scheme-scheme-std-net-url-ml-1350703437"></a>
### scheme

```ml
scheme
```

Lowercase scheme.


Source: `std/net/url.ml:15`

<a id="field-field-std-net-url-url-target-target-std-net-url-ml-913572149"></a>
### target

```ml
target
```

Origin-form request target, including an optional query.


Source: `std/net/url.ml:23`
