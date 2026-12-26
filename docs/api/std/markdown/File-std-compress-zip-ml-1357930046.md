# `std/compress/zip.ml`

[Home](README.md) · [Files](Files.md)

Read classic single-disk ZIP archives from a byte buffer.

Package: [`std.compress.zip`](Package-std-compress-zip-1909887209.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/checksum/crc32.ml` as `crc` → [std/checksum/crc32.ml](File-std-checksum-crc32-ml-1964480723.md)
- `std/compress/deflate.ml` as `deflate` → [std/compress/deflate.ml](File-std-compress-deflate-ml-1543531770.md)
- `std/encoding/utf8.ml` as `utf8` → [std/encoding/utf8.ml](File-std-encoding-utf8-ml-79988031.md)

## Declarations

- [std.compress.zip.Archive](Type-std-compress-zip-archive-537399781.md) — struct
- [std.compress.zip.Entry](Type-std-compress-zip-entry-1076162483.md) — struct
<a id="function-function-std-compress-zip-open-function-open-data-std-compress-zip-ml-909615567"></a>
### open

```ml
function open(data)
```

Index a classic ZIP archive. Supports stored and DEFLATE data.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | Entire ZIP archive, kept by the returned Archive. |


Source: `std/compress/zip.ml:85`
