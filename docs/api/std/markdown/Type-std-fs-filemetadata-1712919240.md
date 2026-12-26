# `std.fs.FileMetadata`

[Home](README.md) · [Source file](File-std-fs-ml-1285967051.md)

<a id="struct-struct-std-fs-filemetadata-struct-filemetadata-std-fs-ml-1314362081"></a>
## FileMetadata

```ml
struct FileMetadata
```

Directory status, size and last-write timestamp for a filesystem entry.


Source: `std/fs.ml:22`

## Members

<a id="field-field-std-fs-filemetadata-isdirectory-isdirectory-std-fs-ml-303637476"></a>
### isDirectory

```ml
isDirectory
```

Whether this entry is a directory.


Source: `std/fs.ml:24`

<a id="field-field-std-fs-filemetadata-modifiedunixmillis-modifiedunixmillis-std-fs-ml-1098232482"></a>
### modifiedUnixMillis

```ml
modifiedUnixMillis
```

Last modification as Unix milliseconds, or void if unavailable.


Source: `std/fs.ml:28`

<a id="field-field-std-fs-filemetadata-size-size-std-fs-ml-232198934"></a>
### size

```ml
size
```

Size in bytes. Zero for directories.


Source: `std/fs.ml:26`
