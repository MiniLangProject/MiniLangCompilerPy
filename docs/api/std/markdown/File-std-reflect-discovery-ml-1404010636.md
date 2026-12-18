# `std/reflect/discovery.ml`

[Home](README.md) · [Files](Files.md)

Inspect native MiniLang libraries without loading executable code.

Package: [`std.reflect.discovery`](Package-std-reflect-discovery-474865029.md)

Reachable from entry: **no**

## Imports

- `std/checksum/crc32.ml` as `crc32` → [std/checksum/crc32.ml](File-std-checksum-crc32-ml-1964480723.md)
- `std/checksum/crc32c.ml` as `crc32c` → [std/checksum/crc32c.ml](File-std-checksum-crc32c-ml-144026660.md)
- `std/ds/hashmap.ml` as `maps` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/fs.ml` as `fs` → [std/fs.ml](File-std-fs-ml-1285967051.md)
- `std/reflect/_module_image.ml` as `image` → [std/reflect/_module_image.ml](File-std-reflect-module-image-ml-1666129083.md)
- `std/reflect/resources.ml` as `resourceReader` → [std/reflect/resources.ml](File-std-reflect-resources-ml-1952886713.md)
- `std/sort.ml` as `order` → [std/sort.ml](File-std-sort-ml-1000391650.md)
- `std/string.ml` as `str` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

- [std.reflect.discovery.DiscoveryFailure](Type-std-reflect-discovery-discoveryfailure-2017306141.md) — struct
- [std.reflect.discovery.DiscoveryResult](Type-std-reflect-discovery-discoveryresult-1496006424.md) — struct
- [std.reflect.discovery.FunctionAttribute](Type-std-reflect-discovery-functionattribute-84473375.md) — struct
<a id="function-function-std-reflect-discovery-inspectlibrary-function-inspectlibrary-path-as-string-target-as-string-std-reflect-discovery-ml-857275334"></a>
### inspectLibrary

```ml
function inspectLibrary(path as string, target as string = "")
```

Read one MiniLang library as data. Pass a target to require its image format.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | File path of the native library to inspect. |
| `target` | `string` | <code>&#34;&#34;</code> | Required image target; empty accepts any supported target. |


Source: `std/reflect/discovery.ml:322`

- [std.reflect.discovery.LibraryDependency](Type-std-reflect-discovery-librarydependency-1688556293.md) — struct
- [std.reflect.discovery.LibraryFunction](Type-std-reflect-discovery-libraryfunction-60913092.md) — struct
- [std.reflect.discovery.LibraryManifest](Type-std-reflect-discovery-librarymanifest-1728245865.md) — struct
- [std.reflect.discovery.LibraryType](Type-std-reflect-discovery-librarytype-1320813396.md) — struct
<a id="function-function-std-reflect-discovery-scan-function-scan-directory-as-string-std-reflect-discovery-ml-460752279"></a>
### scan

```ml
function scan(directory as string)
```

Inspect the immediate directory, preserving per-file errors in filename order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `directory` | `string` | — | Directory to enumerate for native library files. |


Source: `std/reflect/discovery.ml:391`
