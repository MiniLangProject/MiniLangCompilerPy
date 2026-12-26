# `std.compress.zip.Archive`

[Home](README.md) · [Source file](File-std-compress-zip-ml-1357930046.md)

<a id="struct-struct-std-compress-zip-archive-struct-archive-std-compress-zip-ml-1724382512"></a>
## Archive

```ml
struct Archive
```

An indexed ZIP archive backed by a caller-provided byte buffer.


Source: `std/compress/zip.ml:29`

## Members

<a id="field-field-std-compress-zip-archive-centraloffset-centraloffset-std-compress-zip-ml-1807374932"></a>
### centralOffset

```ml
centralOffset
```

Offset of the central directory.


Source: `std/compress/zip.ml:33`

<a id="field-field-std-compress-zip-archive-data-data-std-compress-zip-ml-617995652"></a>
### data

```ml
data
```

Input bytes, which must remain unchanged while the archive is in use.


Source: `std/compress/zip.ml:31`

<a id="field-field-std-compress-zip-archive-entries-entries-std-compress-zip-ml-1749892656"></a>
### entries

```ml
entries
```

Entries in central-directory order.


Source: `std/compress/zip.ml:35`

<a id="method-method-std-compress-zip-archive-read-function-read-index-maximumbytes-std-compress-zip-ml-736060409"></a>
### read

```ml
function read(index, maximumBytes)
```

Read and validate an entry by its index in entries.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `index` | `dynamic` | — | Zero-based entry index. |
| `maximumBytes` | `dynamic` | — | Hard limit on decoded output. |


Source: `std/compress/zip.ml:40`
