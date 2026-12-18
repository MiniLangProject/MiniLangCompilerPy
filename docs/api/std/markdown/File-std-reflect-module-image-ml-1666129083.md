# `std/reflect/_module_image.ml`

[Home](README.md) · [Files](Files.md)

Bounded data-only reader shared by discovery and the native compiler.

Package: [`std.reflect._module_image`](Package-std-reflect-module-image-667424644.md)

Reachable from entry: **no**

## Imports

- `std/checksum/crc32.ml` as `crc32` → [std/checksum/crc32.ml](File-std-checksum-crc32-ml-1964480723.md)
- `std/checksum/crc32c.ml` as `crc32c` → [std/checksum/crc32c.ml](File-std-checksum-crc32c-ml-144026660.md)
- `std/io/file.ml` as `fileio` → [std/io/file.ml](File-std-io-file-ml-2074692665.md)

## Declarations

<a id="function-function-std-reflect-module-image-decode-data-function-decode-data-raw-std-reflect-module-image-ml-425788493"></a>
### decode_data

```ml
function decode_data(raw)
```

Reject malformed records, including invalid UTF-8, range wrap and suffixes.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `raw` | `dynamic` | — | Encoded payload bytes to decode. |


Source: `std/reflect/_module_image.ml:134`

<a id="constant-constant-std-reflect-module-image-footer-size-const-footer-size-24-std-reflect-module-image-ml-1438808938"></a>
### FOOTER_SIZE

```ml
const FOOTER_SIZE = 24
```


Source: `std/reflect/_module_image.ml:13`

<a id="function-function-std-reflect-module-image-image-target-function-image-target-image-std-reflect-module-image-ml-1369719544"></a>
### image_target

```ml
function image_target(image)
```

Inspect the shared-image header without loading or initializing the image.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `image` | `dynamic` | — | Header bytes of the candidate library. |


Source: `std/reflect/_module_image.ml:162`

<a id="constant-constant-std-reflect-module-image-magic-const-magic-mlnmir01-std-reflect-module-image-ml-189934524"></a>
### MAGIC

```ml
const MAGIC = "MLNMIR01"
```


Source: `std/reflect/_module_image.ml:8`

<a id="constant-constant-std-reflect-module-image-max-depth-const-max-depth-128-std-reflect-module-image-ml-959825967"></a>
### MAX_DEPTH

```ml
const MAX_DEPTH = 128
```


Source: `std/reflect/_module_image.ml:11`

<a id="constant-constant-std-reflect-module-image-max-nodes-const-max-nodes-2000000-std-reflect-module-image-ml-126493254"></a>
### MAX_NODES

```ml
const MAX_NODES = 2000000
```


Source: `std/reflect/_module_image.ml:12`

<a id="constant-constant-std-reflect-module-image-max-payload-const-max-payload-67108864-std-reflect-module-image-ml-879432740"></a>
### MAX_PAYLOAD

```ml
const MAX_PAYLOAD = 67108864
```


Source: `std/reflect/_module_image.ml:10`

<a id="function-function-std-reflect-module-image-read-header-function-read-header-file-image-size-std-reflect-module-image-ml-843705216"></a>
### read_header

```ml
function read_header(file, image_size)
```

Read only the bounded header, including an out-of-page PE signature.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `file` | `dynamic` | — | Open file handle positioned at the image start. |
| `image_size` | `dynamic` | — | Total size of the image being inspected. |


Source: `std/reflect/_module_image.ml:187`

<a id="function-function-std-reflect-module-image-read-module-function-read-module-path-target-std-reflect-module-image-ml-2036128172"></a>
### read_module

```ml
function read_module(path, target = "")
```

Read metadata using bounded positional I/O, never a DLL loader or eval.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | File path of the native library. |
| `target` | `dynamic` | <code>&#34;&#34;</code> | Required image target; empty accepts any supported target. |


Source: `std/reflect/_module_image.ml:243`

- [std.reflect._module_image.Reader](Type-std-reflect-module-image-reader-1911988769.md) — struct
<a id="function-function-std-reflect-module-image-valid-utf8-function-valid-utf8-raw-start-count-std-reflect-module-image-ml-1137360840"></a>
### valid_utf8

```ml
function valid_utf8(raw, start, count)
```

Validate Unicode before a raw byte sequence becomes a metadata string.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `raw` | `dynamic` | — | Byte buffer containing the candidate text. |
| `start` | `dynamic` | — | Index of the first byte to validate. |
| `count` | `dynamic` | — | Number of bytes to validate. |


Source: `std/reflect/_module_image.ml:52`

<a id="constant-constant-std-reflect-module-image-version-const-version-1-std-reflect-module-image-ml-907429585"></a>
### VERSION

```ml
const VERSION = 1
```


Source: `std/reflect/_module_image.ml:9`
