# `std/compress/deflate.ml`

[Home](README.md) · [Files](Files.md)

Portable raw DEFLATE codec. The decoder derives from MiniIDE's Apache-2.0 Git inflater and the MiniPixels PNG reader.

Package: [`std.compress.deflate`](Package-std-compress-deflate-1827788013.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)

## Declarations

<a id="function-function-std-compress-deflate-decode-function-decode-data-maximumbytes-std-compress-deflate-ml-412733632"></a>
### decode

```ml
function decode(data, maximumBytes)
```

Decode one complete raw DEFLATE stream.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Raw DEFLATE bytes. |
| `maximumBytes` | `dynamic` | — | Hard limit on decoded output. |


Source: `std/compress/deflate.ml:368`

<a id="constant-constant-std-compress-deflate-deflate-err-const-deflate-err-2730-std-compress-deflate-ml-218621816"></a>
### DEFLATE_ERR

```ml
const DEFLATE_ERR = 2730
```

Deflate decoding error code.


Source: `std/compress/deflate.ml:11`

<a id="function-function-std-compress-deflate-encode-function-encode-data-std-compress-deflate-ml-1755776379"></a>
### encode

```ml
function encode(data)
```

Encode a raw DEFLATE stream with a fixed tree and a 32 KiB match window. Incompressible input falls back to stored blocks.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Source bytes. |


Source: `std/compress/deflate.ml:457`

<a id="function-function-std-compress-deflate-encodestored-function-encodestored-data-std-compress-deflate-ml-80192891"></a>
### encodeStored

```ml
function encodeStored(data)
```

Encode input as raw DEFLATE using interoperable uncompressed blocks.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Source bytes. |


Source: `std/compress/deflate.ml:377`

<a id="constant-constant-std-compress-deflate-max-bits-const-max-bits-15-std-compress-deflate-ml-628920934"></a>
### MAX_BITS

```ml
const MAX_BITS = 15
```

Maximum canonical Deflate Huffman code length.


Source: `std/compress/deflate.ml:13`
