# `std/compress/gzip.ml`

[Home](README.md) · [Files](Files.md)

RFC 1952 gzip framing, including concatenated members.

Package: [`std.compress.gzip`](Package-std-compress-gzip-1018939110.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/checksum/crc32.ml` as `crc` → [std/checksum/crc32.ml](File-std-checksum-crc32-ml-1964480723.md)
- `std/compress/deflate.ml` as `deflate` → [std/compress/deflate.ml](File-std-compress-deflate-ml-1543531770.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)

## Declarations

<a id="function-function-std-compress-gzip-decode-function-decode-data-maximumbytes-std-compress-gzip-ml-1080561566"></a>
### decode

```ml
function decode(data, maximumBytes)
```

Decode one or more complete gzip members, checking size and CRC-32.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Gzip-framed DEFLATE. |
| `maximumBytes` | `dynamic` | — | Hard limit on combined decoded output. |


Source: `std/compress/gzip.ml:45`

<a id="function-function-std-compress-gzip-encode-function-encode-data-std-compress-gzip-ml-1886968119"></a>
### encode

```ml
function encode(data)
```

Compress bytes into a single gzip member.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Source bytes. |


Source: `std/compress/gzip.ml:87`

<a id="function-function-std-compress-gzip-encodestored-function-encodestored-data-std-compress-gzip-ml-635791223"></a>
### encodeStored

```ml
function encodeStored(data)
```

Wrap interoperable uncompressed DEFLATE blocks in one gzip member.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Source bytes. |


Source: `std/compress/gzip.ml:79`
