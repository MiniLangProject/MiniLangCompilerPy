# `std.reflect._module_image.Reader`

[Home](README.md) · [Source file](File-std-reflect-module-image-ml-1666129083.md)

<a id="struct-struct-std-reflect-module-image-reader-struct-reader-std-reflect-module-image-ml-801217872"></a>
## Reader

```ml
struct Reader
```

Bounded cursor over one encoded metadata payload.


Source: `std/reflect/_module_image.ml:16`

## Members

<a id="field-field-std-reflect-module-image-reader-data-data-std-reflect-module-image-ml-1675690509"></a>
### data

```ml
data
```

Encoded payload bytes being consumed.


Source: `std/reflect/_module_image.ml:18`

<a id="field-field-std-reflect-module-image-reader-pos-pos-std-reflect-module-image-ml-2076078621"></a>
### pos

```ml
pos
```

Current read offset inside the payload.


Source: `std/reflect/_module_image.ml:20`

<a id="field-field-std-reflect-module-image-reader-remaining-remaining-std-reflect-module-image-ml-1351833109"></a>
### remaining

```ml
remaining
```

Remaining node budget for nested values.


Source: `std/reflect/_module_image.ml:24`

<a id="field-field-std-reflect-module-image-reader-valid-valid-std-reflect-module-image-ml-1061544077"></a>
### valid

```ml
valid
```

Cleared as soon as malformed input is detected.


Source: `std/reflect/_module_image.ml:22`
