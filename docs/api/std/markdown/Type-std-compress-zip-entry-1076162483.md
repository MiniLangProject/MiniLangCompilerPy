# `std.compress.zip.Entry`

[Home](README.md) · [Source file](File-std-compress-zip-ml-1357930046.md)

<a id="struct-struct-std-compress-zip-entry-struct-entry-std-compress-zip-ml-483515028"></a>
## Entry

```ml
struct Entry
```

One central-directory entry. Its name is metadata, not a local path.


Source: `std/compress/zip.ml:11`

## Members

<a id="field-field-std-compress-zip-entry-checksum-checksum-std-compress-zip-ml-909867308"></a>
### checksum

```ml
checksum
```

Expected CRC-32 of the decoded contents.


Source: `std/compress/zip.ml:23`

<a id="field-field-std-compress-zip-entry-compressedsize-compressedsize-std-compress-zip-ml-231782610"></a>
### compressedSize

```ml
compressedSize
```

Size of the compressed data.


Source: `std/compress/zip.ml:19`

<a id="field-field-std-compress-zip-entry-method-method-std-compress-zip-ml-1253760692"></a>
### method

```ml
method
```

Compression method number.


Source: `std/compress/zip.ml:17`

<a id="field-field-std-compress-zip-entry-name-name-std-compress-zip-ml-1091594976"></a>
### name

```ml
name
```

Entry name as UTF-8, or void if encoded in a legacy code page.


Source: `std/compress/zip.ml:13`

<a id="field-field-std-compress-zip-entry-namebytes-namebytes-std-compress-zip-ml-1090954802"></a>
### nameBytes

```ml
nameBytes
```

Original entry name bytes.


Source: `std/compress/zip.ml:15`

<a id="field-field-std-compress-zip-entry-offset-offset-std-compress-zip-ml-1642046244"></a>
### offset

```ml
offset
```

Offset of the local header.


Source: `std/compress/zip.ml:25`

<a id="field-field-std-compress-zip-entry-size-size-std-compress-zip-ml-118071596"></a>
### size

```ml
size
```

Decoded entry size.


Source: `std/compress/zip.ml:21`
