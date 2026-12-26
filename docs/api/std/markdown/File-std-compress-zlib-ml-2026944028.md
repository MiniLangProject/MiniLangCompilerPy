# `std/compress/zlib.ml`

[Home](README.md) · [Files](Files.md)

RFC 1950 zlib framing for the portable DEFLATE codec.

Package: [`std.compress.zlib`](Package-std-compress-zlib-270350135.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/compress/deflate.ml` as `deflate` → [std/compress/deflate.ml](File-std-compress-deflate-ml-1543531770.md)

## Declarations

<a id="function-function-std-compress-zlib-decode-function-decode-data-maximumbytes-std-compress-zlib-ml-1159122592"></a>
### decode

```ml
function decode(data, maximumBytes)
```

Decode a complete zlib stream, checking its Adler-32 trailer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Zlib-framed DEFLATE. |
| `maximumBytes` | `dynamic` | — | Hard limit on decoded output. |


Source: `std/compress/zlib.ml:11`

<a id="function-function-std-compress-zlib-encode-function-encode-data-std-compress-zlib-ml-1331406717"></a>
### encode

```ml
function encode(data)
```

Compress bytes in zlib format.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Source bytes. |


Source: `std/compress/zlib.ml:37`

<a id="function-function-std-compress-zlib-encodestored-function-encodestored-data-std-compress-zlib-ml-1194346797"></a>
### encodeStored

```ml
function encodeStored(data)
```

Wrap interoperable uncompressed DEFLATE blocks in a zlib stream.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Source bytes. |


Source: `std/compress/zlib.ml:29`
