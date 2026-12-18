# `std.memory.Space`

[Home](README.md) · [Source file](File-std-memory-ml-1319876651.md)

<a id="struct-struct-std-memory-space-struct-space-std-memory-ml-1520761927"></a>
## Space

```ml
struct Space
```

A named group of values with stable addresses and bulk release.


Source: `std/memory.ml:194`

## Members

<a id="method-method-std-memory-space-add-function-add-name-value-std-memory-ml-1996728331"></a>
### add

```ml
function add(name, value)
```

Clone a supported MiniLang value graph into this space. Returns: The region-owned clone, or an error; failed allocations are rolled back.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `value` | `dynamic` | — | Supported self-contained MiniLang value graph to clone. |


Source: `std/memory.ml:248`

<a id="method-method-std-memory-space-addblob-function-addblob-name-data-std-memory-ml-201204944"></a>
### addBlob

```ml
function addBlob(name, data)
```

Copies bytes into this space as a native Blob view. Returns: The new Blob, or an error for invalid input or unavailable storage.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty asset name not already registered in this space. |
| `data` | `dynamic` | — | Managed bytes value to copy. |


Source: `std/memory.ml:240`

<a id="method-method-std-memory-space-addbytes-function-addbytes-name-data-std-memory-ml-1560390420"></a>
### addBytes

```ml
function addBytes(name, data)
```

Clones managed bytes into this space under a new asset name. Returns: Region-owned bytes, or an error for invalid input or unavailable storage.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty asset name not already registered in this space. |
| `data` | `dynamic` | — | Managed bytes value to clone. |


Source: `std/memory.ml:232`

<a id="field-field-std-memory-space-blocks-blocks-std-memory-ml-307517207"></a>
### blocks

```ml
blocks
```


Source: `std/memory.ml:196`

<a id="field-field-std-memory-space-bytesreserved-bytesreserved-std-memory-ml-1347607183"></a>
### bytesReserved

```ml
bytesReserved
```


Source: `std/memory.ml:202`

<a id="field-field-std-memory-space-bytesused-bytesused-std-memory-ml-1882136415"></a>
### bytesUsed

```ml
bytesUsed
```


Source: `std/memory.ml:201`

<a id="method-method-std-memory-space-close-function-close-std-memory-ml-1100048585"></a>
### close

```ml
function close()
```

Release every native block and remove the global name. Returns: True if already closed or all block releases succeeded; false on release failure.


Source: `std/memory.ml:312`

<a id="field-field-std-memory-space-closed-closed-std-memory-ml-1603637999"></a>
### closed

```ml
closed
```


Source: `std/memory.ml:204`

<a id="static_method-static-method-std-memory-space-fromfile-static-function-fromfile-path-std-memory-ml-1981776637"></a>
### fromFile

```ml
static function fromFile(path)
```

Restores a named space from an MLSPACE1 or MLSPACE2 snapshot. Returns: The restored Space, or an I/O, format or duplicate-name error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | Snapshot file to read. |


Source: `std/memory.ml:224`

<a id="method-method-std-memory-space-get-function-get-name-std-memory-ml-91154356"></a>
### get

```ml
function get(name)
```

Looks up a named asset in this space. Returns: The stored value, or void if absent or this space is closed.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Asset name to look up. |


Source: `std/memory.ml:279`

<a id="method-method-std-memory-space-has-function-has-name-std-memory-ml-1657117820"></a>
### has

```ml
function has(name)
```

Checks whether this open space contains an asset name. Returns: True when the name is present; false for missing names or a closed space.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Asset name to test. |


Source: `std/memory.ml:286`

<a id="field-field-std-memory-space-index-index-std-memory-ml-1248522427"></a>
### index

```ml
index
```


Source: `std/memory.ml:197`

<a id="method-method-std-memory-space-load-function-load-name-loader-std-memory-ml-363442121"></a>
### load

```ml
function load(name, loader)
```

Build a value and then clone its graph into this space. Returns: The cloned result, or the loader or storage error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unused name for the generated asset. |
| `loader` | `dynamic` | — | Zero-argument function producing the value graph. |


Source: `std/memory.ml:256`

<a id="method-method-std-memory-space-loadblob-function-loadblob-name-path-std-memory-ml-157352441"></a>
### loadBlob

```ml
function loadBlob(name, path)
```

Loads file contents directly into a native Blob in this space. Returns: The new Blob, or an I/O, validation or allocation error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `path` | `dynamic` | — | File whose complete contents are loaded. |


Source: `std/memory.ml:272`

<a id="method-method-std-memory-space-loadbytes-function-loadbytes-name-path-std-memory-ml-583536599"></a>
### loadBytes

```ml
function loadBytes(name, path)
```

Loads a file directly into a region-owned MiniLang bytes object. Returns: Region-owned bytes, or an I/O, validation or allocation error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `path` | `dynamic` | — | File whose complete contents are loaded. |


Source: `std/memory.ml:264`

<a id="field-field-std-memory-space-name-name-std-memory-ml-1312368745"></a>
### name

```ml
name
```


Source: `std/memory.ml:195`

<a id="field-field-std-memory-space-names-names-std-memory-ml-1794796783"></a>
### names

```ml
names
```


Source: `std/memory.ml:198`

<a id="static_method-static-method-std-memory-space-new-static-function-new-name-std-memory-ml-1369826829"></a>
### new

```ml
static function new(name)
```

Registers an empty named space with the default initial block capacity. Returns: The new Space, or an error for an invalid or duplicate name.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unique name for the live space. |


Source: `std/memory.ml:209`

<a id="field-field-std-memory-space-nextblockbytes-nextblockbytes-std-memory-ml-781487353"></a>
### nextBlockBytes

```ml
nextBlockBytes
```


Source: `std/memory.ml:200`

<a id="field-field-std-memory-space-objectinfo-objectinfo-std-memory-ml-1430551317"></a>
### objectInfo

```ml
objectInfo
```


Source: `std/memory.ml:199`

<a id="method-method-std-memory-space-remove-function-remove-name-std-memory-ml-76889912"></a>
### remove

```ml
function remove(name)
```

Removes an asset name without reclaiming its backing allocation. Returns: True when removed; false for a missing asset or a closed or sealed space.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Asset name to remove. |


Source: `std/memory.ml:293`

<a id="method-method-std-memory-space-save-function-save-path-std-memory-ml-1818119336"></a>
### save

```ml
function save(path)
```

Writes this space and its named assets to a versioned snapshot. Returns: Number of snapshot bytes written, or an error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | Destination file, created or replaced by the file API. |


Source: `std/memory.ml:306`

<a id="method-method-std-memory-space-seal-function-seal-std-memory-ml-932699377"></a>
### seal

```ml
function seal()
```

Reject further writes and protect completed OS memory mappings. Returns: True when sealed, or an error; MinUX uses a logical seal without page protection.


Source: `std/memory.ml:299`

<a id="field-field-std-memory-space-sealed-sealed-std-memory-ml-1444289407"></a>
### sealed

```ml
sealed
```


Source: `std/memory.ml:203`

<a id="static_method-static-method-std-memory-space-withcapacity-static-function-withcapacity-name-minimumbytes-std-memory-ml-215438552"></a>
### withCapacity

```ml
static function withCapacity(name, minimumBytes)
```

Registers a space with a requested minimum initial block capacity. Returns: The new Space with page-rounded capacity, or a validation error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unique name for the live space. |
| `minimumBytes` | `dynamic` | — | Requested initial capacity in bytes, from 1 through MAX_SNAPSHOT_ASSET_BYTES. |


Source: `std/memory.ml:217`
