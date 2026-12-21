# `std.memory.Blob`

[Home](README.md) · [Source file](File-std-memory-ml-1319876651.md)

<a id="struct-struct-std-memory-blob-struct-blob-std-memory-ml-1913438657"></a>
## Blob

```ml
struct Blob
```

A view into a Space. The address is invalid after Space.close().


Source: `std/memory.ml:160`

## Members

<a id="field-field-std-memory-blob-address-address-std-memory-ml-1091532528"></a>
### address

```ml
address
```


Source: `std/memory.ml:162`

<a id="method-method-std-memory-blob-len-function-len-std-memory-ml-1703873344"></a>
### len

```ml
function len()
```

Returns the byte length recorded for this blob. Returns: The blob payload length, including after its owning space is closed.


Source: `std/memory.ml:167`

<a id="method-method-std-memory-blob-nativeptr-function-nativeptr-std-memory-ml-1807817136"></a>
### nativePtr

```ml
function nativePtr()
```

Native payload address for APIs that accept ptr. Caller owns its lifetime. Returns: The native payload address, or zero when the owning space is closed.


Source: `std/memory.ml:187`

<a id="method-method-std-memory-blob-read-function-read-offset-count-std-memory-ml-220286094"></a>
### read

```ml
function read(offset, count)
```

Copy a range to an ordinary MiniLang bytes object. Returns: A managed bytes copy, or an error for a closed space or invalid range.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `offset` | `dynamic` | — | Zero-based byte offset within this blob. |
| `count` | `dynamic` | — | Number of bytes to copy, including zero. |


Source: `std/memory.ml:175`

<a id="field-field-std-memory-blob-size-size-std-memory-ml-910140226"></a>
### size

```ml
size
```


Source: `std/memory.ml:163`

<a id="field-field-std-memory-blob-space-space-std-memory-ml-1033017556"></a>
### space

```ml
space
```


Source: `std/memory.ml:161`

<a id="method-method-std-memory-blob-tobytes-function-tobytes-std-memory-ml-1633885254"></a>
### toBytes

```ml
function toBytes()
```

Copies this entire blob into an ordinary managed bytes value. Returns: The copied bytes, or an error if the owning space is closed.


Source: `std/memory.ml:181`
