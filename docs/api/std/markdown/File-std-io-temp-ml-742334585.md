# `std/io/temp.ml`

[Home](README.md) · [Files](Files.md)

Exclusive creation of temporary files.

Package: [`std.io.temp`](Package-std-io-temp-594378168.md)

Reachable from entry: **no**

## Imports

- `std/fs.ml` as `fs` → [std/fs.ml](File-std-fs-ml-1285967051.md)
- `std/io/file.ml` as `file` → [std/io/file.ml](File-std-io-file-ml-2074692665.md)
- `std/path.ml` as `paths` → [std/path.ml](File-std-path-ml-701536411.md)
- `std/process.ml` as `process` → [std/process.ml](File-std-process-ml-507069519.md)
- `std/uuid.ml` as `uuid` → [std/uuid.ml](File-std-uuid-ml-1903850359.md)

## Declarations

<a id="function-function-std-io-temp-createfile-function-createfile-parent-void-std-io-temp-ml-1637274940"></a>
### createFile

```ml
function createFile(parent = void)
```

Create and open a temporary file, returning an owned FileHandle. Close the handle and delete its path when finished.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `parent` | `dynamic` | <code>void</code> | Parent directory, or void for the default temporary directory. |


Source: `std/io/temp.ml:35`

<a id="function-function-std-io-temp-directory-function-directory-std-io-temp-ml-539060721"></a>
### directory

```ml
function directory()
```

Return the default temporary directory, or an error if it is unavailable.


Source: `std/io/temp.ml:18`
