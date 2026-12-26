# `std.encoding.utf8.Cursor`

[Home](README.md) · [Source file](File-std-encoding-utf8-ml-79988031.md)

<a id="struct-struct-std-encoding-utf8-cursor-struct-cursor-std-encoding-utf8-ml-1192569838"></a>
## Cursor

```ml
struct Cursor
```

An owned cursor over the UTF-8 bytes of a string.


Source: `std/encoding/utf8.ml:82`

## Members

<a id="field-field-std-encoding-utf8-cursor-data-data-std-encoding-utf8-ml-1217382440"></a>
### data

```ml
data
```

Bytes of the original string.


Source: `std/encoding/utf8.ml:84`

<a id="method-method-std-encoding-utf8-cursor-next-function-next-std-encoding-utf8-ml-350376672"></a>
### next

```ml
function next()
```

Return the next code point, void at EOF, or an error for malformed UTF-8.


Source: `std/encoding/utf8.ml:89`

<a id="field-field-std-encoding-utf8-cursor-offset-offset-std-encoding-utf8-ml-657513226"></a>
### offset

```ml
offset
```

Byte index of the next scalar or the malformed sequence.


Source: `std/encoding/utf8.ml:86`
