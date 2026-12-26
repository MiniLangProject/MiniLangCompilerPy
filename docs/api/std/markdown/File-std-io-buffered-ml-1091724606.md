# `std/io/buffered.ml`

[Home](README.md) · [Files](Files.md)

Buffered sequential reads from files.

Package: [`std.io.buffered`](Package-std-io-buffered-419973565.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/encoding/utf8.ml` as `utf8` → [std/encoding/utf8.ml](File-std-encoding-utf8-ml-79988031.md)
- `std/io/file.ml` as `file` → [std/io/file.ml](File-std-io-file-ml-2074692665.md)

## Declarations

<a id="function-function-std-io-buffered-openread-function-openread-path-buffersize-16384-std-io-buffered-ml-902124654"></a>
### openRead

```ml
function openRead(path, bufferSize = 16384)
```

Open a file for buffered sequential reads.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | File path to open. |
| `bufferSize` | `dynamic` | <code>16384</code> | Number of reusable bytes to allocate. |


Source: `std/io/buffered.ml:123`

- [std.io.buffered.Reader](Type-std-io-buffered-reader-1662224642.md) — struct
