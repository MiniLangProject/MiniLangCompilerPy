# `std/math/ec/curves.ml`

[Home](README.md) · [Files](Files.md)

Named elliptic-curve parameter sets with verified field and point construction.

Package: [`std.math.ec.curves`](Package-std-math-ec-curves-1922234442.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `bin` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/math/bigint.ml` as `big` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)
- `std/math/ec.ml` as `ec` → [std/math/ec.ml](File-std-math-ec-ml-1208508325.md)
- `std/math/ec/_parameters.ml` as `parameters` → [std/math/ec/_parameters.ml](File-std-math-ec-parameters-ml-524344567.md)
- `std/math/ec/field.ml` as `fields` → [std/math/ec/field.ml](File-std-math-ec-field-ml-268487580.md)
- `std/string.ml` as `strs` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

- [std.math.ec.curves.Domain](Type-std-math-ec-curves-domain-996866360.md) — struct
<a id="function-function-std-math-ec-curves-fromhexinteger-function-fromhexinteger-text-std-math-ec-curves-ml-2003376515"></a>
### fromHexInteger

```ml
function fromHexInteger(text)
```

Parse an unsigned hexadecimal integer, optionally prefixed with 0x.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | Hexadecimal digits, with or without a leading 0x. |


Source: `std/math/ec/curves.ml:24`

<a id="function-function-std-math-ec-curves-get-function-get-name-std-math-ec-curves-ml-661135615"></a>
### get

```ml
function get(name)
```

Look up a named curve. Model aliases such as X25519 return curve parameters, with scalar and point encoding left to the calling protocol.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Curve name or alias, matched case-insensitively. |


Source: `std/math/ec/curves.ml:91`

<a id="function-function-std-math-ec-curves-names-function-names-std-math-ec-curves-ml-1366436434"></a>
### names

```ml
function names()
```

Return the canonical parameter-set names, including historic teaching curves.


Source: `std/math/ec/curves.ml:37`
