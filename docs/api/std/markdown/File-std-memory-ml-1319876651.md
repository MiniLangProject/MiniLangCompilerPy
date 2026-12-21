# `std/memory.ml`

[Home](README.md) · [Files](Files.md)

Named, bulk-released storage for MiniLang values and binary assets.

Package: [`std.memory`](Package-std-memory-416298807.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `by` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/ds/hashmap.ml` as `hm` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/io/file.ml` as `fileio` → [std/io/file.ml](File-std-io-file-ml-2074692665.md)

## Declarations

<a id="global-global-std-memory-spaces-spaces-std-memory-ml-2073036284"></a>
### _spaces

```ml
_spaces
```

Imported module globals must have constexpr initializers.


Source: `std/memory.ml:318`

<a id="function-function-std-memory-add-synchronized-function-add-space-name-value-std-memory-ml-748761042"></a>
### add

```ml
synchronized function add(space, name, value)
```

Copy a self-contained value graph so ordinary MiniLang field/array access works on the returned region-owned value. Returns: The region-owned graph root, or an error after rolling back provisional allocations.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open, unsealed Space receiving the graph. |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `value` | `dynamic` | — | Supported self-contained MiniLang value graph to clone. |


Source: `std/memory.ml:683`

<a id="function-function-std-memory-addblob-synchronized-function-addblob-space-name-data-std-memory-ml-493251025"></a>
### addBlob

```ml
synchronized function addBlob(space, name, data)
```

Copy a byte sequence as a native Blob for pointer-based APIs. Returns: The registered Blob, or a validation or allocation error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open, unsealed destination Space. |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `data` | `dynamic` | — | Managed bytes value copied into the native payload. |


Source: `std/memory.ml:731`

<a id="function-function-std-memory-addbytes-function-addbytes-space-name-data-std-memory-ml-720785901"></a>
### addBytes

```ml
function addBytes(space, name, data)
```

Copy a byte sequence as an ordinary region-owned MiniLang bytes object. Returns: Region-owned bytes, or a validation or storage error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open, unsealed destination Space. |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `data` | `dynamic` | — | Managed bytes value to copy. |


Source: `std/memory.ml:721`

<a id="function-function-std-memory-asset-synchronized-function-asset-space-name-std-memory-ml-1156157725"></a>
### asset

```ml
synchronized function asset(space, name)
```

Looks up an asset in an open memory space. Returns: The stored value, or void if the space is invalid, closed or the name is absent.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Space owning the named asset. |
| `name` | `dynamic` | — | Asset key to look up. |


Source: `std/memory.ml:355`

- [std.memory.Blob](Type-std-memory-blob-1179798916.md) — struct
<a id="function-function-std-memory-close-synchronized-function-close-space-std-memory-ml-229977188"></a>
### close

```ml
synchronized function close(space)
```

Unregisters a space, invalidates its assets and releases every native backing block. Returns: True if already closed or all releases succeeded; false for an invalid Space or release failure.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Space to close; repeated closure is accepted. |


Source: `std/memory.ml:871`

<a id="function-function-std-memory-create-synchronized-function-create-name-std-memory-ml-2029822673"></a>
### create

```ml
synchronized function create(name)
```

Creates and registers an empty space using the default block capacity. Returns: The new Space, or an invalid-name or duplicate-name error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unique live-space name. |


Source: `std/memory.ml:323`

<a id="function-function-std-memory-createwithcapacity-synchronized-function-createwithcapacity-name-minimumbytes-std-memory-ml-763986568"></a>
### createWithCapacity

```ml
synchronized function createWithCapacity(name, minimumBytes)
```

Creates a named space with page-rounded initial block capacity. Returns: The new Space, or an invalid-name, duplicate-name or capacity error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Non-empty unique live-space name. |
| `minimumBytes` | `dynamic` | — | Minimum first-block capacity, between 1 and MAX_SNAPSHOT_ASSET_BYTES. |


Source: `std/memory.ml:331`

<a id="constant-constant-std-memory-default-block-bytes-const-default-block-bytes-1048576-std-memory-ml-1643598960"></a>
### DEFAULT_BLOCK_BYTES

```ml
const DEFAULT_BLOCK_BYTES = 1048576
```


Source: `std/memory.ml:11`

<a id="function-function-std-memory-fromfile-function-fromfile-path-std-memory-ml-591469877"></a>
### fromFile

```ml
function fromFile(path)
```

Restore a snapshot as a newly registered space. Returns: The newly registered Space, or an I/O, format, allocation or duplicate-name error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | Path to an MLSPACE1 or MLSPACE2 snapshot file. |


Source: `std/memory.ml:960`

<a id="function-function-std-memory-fromgraphfile-function-fromgraphfile-path-std-memory-ml-309384309"></a>
### fromGraphFile

```ml
function fromGraphFile(path)
```

Restore MLSPACE2 records and patch every managed reference after loading. Returns: A newly registered Space with restored references, or an I/O, validation or allocation error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `dynamic` | — | Path to a complete MLSPACE2 graph snapshot. |


Source: `std/memory.ml:1231`

<a id="function-function-std-memory-get-synchronized-function-get-name-std-memory-ml-1303123301"></a>
### get

```ml
synchronized function get(name)
```

Find a live space by name, or return void. Returns: The matching Space, or void when no such space is registered.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Registered live-space name to look up. |


Source: `std/memory.ml:346`

<a id="function-function-std-memory-has-synchronized-function-has-space-name-std-memory-ml-575930893"></a>
### has

```ml
synchronized function has(space, name)
```

Tests for an asset name in a live space. Returns: True if the name exists; false for invalid or closed spaces and missing names.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Space whose asset index is queried. |
| `name` | `dynamic` | — | Asset name to test. |


Source: `std/memory.ml:364`

<a id="function-function-std-memory-load-function-load-space-name-loader-std-memory-ml-1152452952"></a>
### load

```ml
function load(space, name, loader)
```

Invokes a loader and stores a clone of its successful value graph. Returns: The cloned value, or a callback, argument or storage error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Destination Space passed to add after the callback succeeds. |
| `name` | `dynamic` | — | Name for the new asset. |
| `loader` | `dynamic` | — | Zero-argument function producing the value to store. |


Source: `std/memory.ml:709`

<a id="function-function-std-memory-loadblob-synchronized-function-loadblob-space-name-path-std-memory-ml-1949882434"></a>
### loadBlob

```ml
synchronized function loadBlob(space, name, path)
```

Loads an entire file into native region memory and registers a Blob. Returns: The registered Blob, or an error; provisional allocations are rolled back on read or close failure.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open, unsealed destination Space. |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `path` | `dynamic` | — | Input file whose contents must fit MAX_SNAPSHOT_ASSET_BYTES. |


Source: `std/memory.ml:772`

<a id="function-function-std-memory-loadbytes-synchronized-function-loadbytes-space-name-path-std-memory-ml-1862634004"></a>
### loadBytes

```ml
synchronized function loadBytes(space, name, path)
```

Load a file as an ordinary bytes value, directly into region memory. Returns: The region-owned bytes object, or an I/O, validation or allocation error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open, unsealed destination Space. |
| `name` | `dynamic` | — | Non-empty unused asset name. |
| `path` | `dynamic` | — | Input file whose contents must fit the region bytes-object size limit. |


Source: `std/memory.ml:811`

<a id="constant-constant-std-memory-max-block-bytes-const-max-block-bytes-16777216-std-memory-ml-343992996"></a>
### MAX_BLOCK_BYTES

```ml
const MAX_BLOCK_BYTES = 16777216
```


Source: `std/memory.ml:12`

<a id="constant-constant-std-memory-max-snapshot-asset-bytes-const-max-snapshot-asset-bytes-1073741824-std-memory-ml-1214366918"></a>
### MAX_SNAPSHOT_ASSET_BYTES

```ml
const MAX_SNAPSHOT_ASSET_BYTES = 1073741824
```


Source: `std/memory.ml:13`

<a id="function-function-std-memory-readblob-synchronized-function-readblob-blob-offset-count-std-memory-ml-270380377"></a>
### readBlob

```ml
synchronized function readBlob(blob, offset, count)
```

Copies a validated range from a live native blob into managed bytes. Returns: The copied managed bytes, or an error for a closed space or invalid range.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `blob` | `dynamic` | — | Blob whose owning space must still be open. |
| `offset` | `dynamic` | — | Zero-based start position in the blob. |
| `count` | `dynamic` | — | Non-negative number of bytes within the blob bounds. |


Source: `std/memory.ml:389`

<a id="function-function-std-memory-readnative-function-readnative-address-count-std-memory-ml-96207989"></a>
### readNative

```ml
function readNative(address, count)
```

Copy a native byte range into newly allocated MiniLang bytes. The result never aliases the native region; invalid arguments yield `error(1604, ...)` instead of a partial copy.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `address` | `dynamic` | — | Native source address. |
| `count` | `dynamic` | — | Byte count to read. |


Source: `std/memory.ml:1442`

<a id="function-function-std-memory-remove-synchronized-function-remove-space-name-std-memory-ml-1263367389"></a>
### remove

```ml
synchronized function remove(space, name)
```

Remove a name. Storage is retained until close(), as with an arena. Returns: True if the name was removed; otherwise false. The underlying allocation remains owned by the space.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open, unsealed Space containing the asset. |
| `name` | `dynamic` | — | Asset name to remove. |


Source: `std/memory.ml:373`

<a id="function-function-std-memory-save-synchronized-function-save-space-path-std-memory-ml-1774864087"></a>
### save

```ml
synchronized function save(space, path)
```

Write a versioned snapshot of all named binary assets. Returns: Number of bytes written, or a validation or I/O error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open Space whose named assets are serialized; value graphs select MLSPACE2 automatically. |
| `path` | `dynamic` | — | Destination snapshot file to create or replace. |


Source: `std/memory.ml:896`

<a id="function-function-std-memory-savegraph-synchronized-function-savegraph-space-path-std-memory-ml-154317825"></a>
### saveGraph

```ml
synchronized function saveGraph(space, path)
```

Write names, object payloads and relocations without copying whole assets. Returns: Number of bytes written, or an ownership, validation or I/O error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open Space containing the graph roots and their owned objects. |
| `path` | `dynamic` | — | Destination MLSPACE2 snapshot file to create or replace. |


Source: `std/memory.ml:1051`

<a id="function-function-std-memory-seal-synchronized-function-seal-space-std-memory-ml-1690103094"></a>
### seal

```ml
synchronized function seal(space)
```

Prevents new assets and protects existing native blocks against writes where supported. Returns: True when sealed, or an invalid-space or protection error. MinUX uses a logical seal.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `space` | `dynamic` | — | Open Space to seal; an already sealed space succeeds immediately. |


Source: `std/memory.ml:855`

<a id="constant-constant-std-memory-snapshot-chunk-bytes-const-snapshot-chunk-bytes-1048576-std-memory-ml-278655678"></a>
### SNAPSHOT_CHUNK_BYTES

```ml
const SNAPSHOT_CHUNK_BYTES = 1048576
```


Source: `std/memory.ml:14`

- [std.memory.Space](Type-std-memory-space-607530231.md) — struct
<a id="function-function-std-memory-writenative-function-writenative-address-value-std-memory-ml-1379750175"></a>
### writeNative

```ml
function writeNative(address, value)
```

Copy MiniLang bytes into a native region. Returns the number of bytes written; invalid arguments yield `error(1604, ...)` before any native write.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `address` | `dynamic` | — | Native destination address. |
| `value` | `dynamic` | — | Bytes to write. |


Source: `std/memory.ml:1464`
