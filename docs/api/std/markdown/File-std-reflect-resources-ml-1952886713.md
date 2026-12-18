# `std/reflect/resources.ml`

[Home](README.md) · [Files](Files.md)

Read portable embedded resources from an executable or library as data.

Package: [`std.reflect.resources`](Package-std-reflect-resources-998174658.md)

Reachable from entry: **no**

## Imports

- `std/checksum/crc32.ml` as `crc32` → [std/checksum/crc32.ml](File-std-checksum-crc32-ml-1964480723.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/io/file.ml` as `fileio` → [std/io/file.ml](File-std-io-file-ml-2074692665.md)
- `std/process.ml` as `process` → [std/process.ml](File-std-process-ml-507069519.md)
- `std/reflect/_module_image.ml` as `image` → [std/reflect/_module_image.ml](File-std-reflect-module-image-ml-1666129083.md)

## Declarations

<a id="constant-constant-std-reflect-resources-footer-size-const-footer-size-24-std-reflect-resources-ml-143035918"></a>
### FOOTER_SIZE

```ml
const FOOTER_SIZE = 24
```


Source: `std/reflect/resources.ml:12`

<a id="function-function-std-reflect-resources-list-function-list-path-std-reflect-resources-ml-579513961"></a>
### list

```ml
function list(path = "")
```

Enumerate names and sizes without loading or initializing the image.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | <code>&#34;&#34;</code> | File to inspect; empty means the running executable. |


Source: `std/reflect/resources.ml:129`

<a id="constant-constant-std-reflect-resources-magic-const-magic-mlres001-std-reflect-resources-ml-1450753624"></a>
### MAGIC

```ml
const MAGIC = "MLRES001"
```


Source: `std/reflect/resources.ml:11`

<a id="constant-constant-std-reflect-resources-max-bytes-const-max-bytes-268435456-std-reflect-resources-ml-1134389713"></a>
### MAX_BYTES

```ml
const MAX_BYTES = 268435456
```


Source: `std/reflect/resources.ml:14`

<a id="constant-constant-std-reflect-resources-max-count-const-max-count-4096-std-reflect-resources-ml-1954424705"></a>
### MAX_COUNT

```ml
const MAX_COUNT = 4096
```


Source: `std/reflect/resources.ml:13`

<a id="constant-constant-std-reflect-resources-max-directory-const-max-directory-1093632-std-reflect-resources-ml-1822256208"></a>
### MAX_DIRECTORY

```ml
const MAX_DIRECTORY = 1093632
```


Source: `std/reflect/resources.ml:15`

<a id="function-function-std-reflect-resources-readbytes-function-readbytes-path-name-std-reflect-resources-ml-2028945583"></a>
### readBytes

```ml
function readBytes(path, name)
```

Return an owned byte array. An empty path means the running executable.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | File to read; empty means the running executable. |
| `name` | `dynamic` | — | Resource name to extract. |


Source: `std/reflect/resources.ml:150`

<a id="function-function-std-reflect-resources-readtext-function-readtext-path-name-std-reflect-resources-ml-2019242277"></a>
### readText

```ml
function readText(path, name)
```

Decode a resource as strict UTF-8.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | File to read; empty means the running executable. |
| `name` | `dynamic` | — | Resource name to decode. |


Source: `std/reflect/resources.ml:158`

- [std.reflect.resources.ResourceInfo](Type-std-reflect-resources-resourceinfo-1358657252.md) — struct
<a id="function-function-std-reflect-resources-validname-function-validname-name-std-reflect-resources-ml-754251268"></a>
### validName

```ml
function validName(name)
```

Report whether a name may be used for an embedded resource. Names are limited to letters, digits, dot, underscore, dash and slash.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Candidate resource name. |


Source: `std/reflect/resources.ml:34`
