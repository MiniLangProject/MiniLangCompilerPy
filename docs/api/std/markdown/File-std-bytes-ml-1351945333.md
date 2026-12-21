# `std/bytes.ml`

[Home](README.md) · [Files](Files.md)

Provides the std bytes package.

Package: [`std.bytes`](Package-std-bytes-172183927.md)

Reachable from entry: **no**

## Imports

- `std/encoding/hex.ml` as `hx` → [std/encoding/hex.ml](File-std-encoding-hex-ml-900742095.md)

## Declarations

<a id="function-function-std-bytes-alloc-function-alloc-size-std-bytes-ml-1457681591"></a>
### alloc

```ml
function alloc(size)
```

Std.bytes Bytes helpers built on top of the built-in `bytes` type and operations.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `size` | `dynamic` | — | Value supplied for `size`. |


Source: `std/bytes.ml:38`

<a id="function-function-std-bytes-allocfill-function-allocfill-size-fill-std-bytes-ml-871437864"></a>
### allocFill

```ml
function allocFill(size, fill)
```

Allocate size bytes initialized to the low eight bits of fill.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `size` | `dynamic` | — | Value supplied for `size`. |
| `fill` | `dynamic` | — | Value supplied for `fill`. |


Source: `std/bytes.ml:51`

<a id="constant-constant-std-bytes-bytes-err-const-bytes-err-211-std-bytes-ml-888551107"></a>
### BYTES_ERR

```ml
const BYTES_ERR = 211
```

Track the bytes err value used by this standard-library module.


Source: `std/bytes.ml:22`

<a id="function-function-std-bytes-compare-function-compare-a-b-std-bytes-ml-1567382625"></a>
### compare

```ml
function compare(a, b)
```

Return a lexicographic three-way comparison result.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First input value. |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:340`

<a id="function-function-std-bytes-concat-function-concat-a-b-std-bytes-ml-1927135267"></a>
### concat

```ml
function concat(a, b)
```

Concatenate two byte sequences into newly allocated storage.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First input value. |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:133`

<a id="function-function-std-bytes-copy-function-copy-b-std-bytes-ml-1693844616"></a>
### copy

```ml
function copy(b)
```

Return a detached copy of a bytes value.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:66`

<a id="function-function-std-bytes-ctequals-function-ctequals-a-b-std-bytes-ml-959200415"></a>
### ctEquals

```ml
function ctEquals(a, b)
```

Compare equal-length sequences without data-dependent early exit.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First input value. |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:159`

<a id="function-function-std-bytes-decodeutf16z-function-decodeutf16z-b-std-bytes-ml-1507867896"></a>
### decodeUtf16Z

```ml
function decodeUtf16Z(b)
```

Decode little-endian UTF-16 bytes up to the first zero code unit.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:405`

<a id="function-function-std-bytes-decodeutf8-function-decodeutf8-b-std-bytes-ml-1587911928"></a>
### decodeUtf8

```ml
function decodeUtf8(b)
```

Decode UTF-8 bytes, returning void on invalid input.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:378`

<a id="function-function-std-bytes-decodeutf8orerror-function-decodeutf8orerror-b-std-bytes-ml-396718180"></a>
### decodeUtf8OrError

```ml
function decodeUtf8OrError(b)
```

Decode UTF-8 bytes, preserving validation failures as errors.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:384`

<a id="function-function-std-bytes-decodeutf8z-function-decodeutf8z-b-std-bytes-ml-913051038"></a>
### decodeUtf8Z

```ml
function decodeUtf8Z(b)
```

Decode UTF-8 bytes up to the first zero terminator.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:398`

<a id="function-function-std-bytes-endswith-function-endswith-b-suffix-std-bytes-ml-1215280649"></a>
### endsWith

```ml
function endsWith(b, suffix)
```

Report whether b ends with suffix.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `suffix` | `dynamic` | — | Value supplied for `suffix`. |


Source: `std/bytes.ml:245`

<a id="function-function-std-bytes-equals-function-equals-a-b-std-bytes-ml-1472927903"></a>
### equals

```ml
function equals(a, b)
```

Compare two byte sequences with ordinary early-exit semantics.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First input value. |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:146`

<a id="function-function-std-bytes-fill-function-fill-b-value-std-bytes-ml-1020966655"></a>
### fill

```ml
function fill(b, value)
```

Replace every byte in b with the low eight bits of value.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:213`

<a id="function-function-std-bytes-fromhex-function-fromhex-s-std-bytes-ml-510091409"></a>
### fromHex

```ml
function fromHex(s)
```

Decode hexadecimal text, returning void on invalid input.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `s` | `dynamic` | — | Value supplied for `s`. |


Source: `std/bytes.ml:358`

<a id="function-function-std-bytes-fromhexorerror-function-fromhexorerror-s-std-bytes-ml-2035014311"></a>
### fromHexOrError

```ml
function fromHexOrError(s)
```

Decode hexadecimal text, preserving validation failures as errors.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `s` | `dynamic` | — | Value supplied for `s`. |


Source: `std/bytes.ml:364`

<a id="function-function-std-bytes-indexof-function-indexof-hay-needle-start-std-bytes-ml-154105993"></a>
### indexOf

```ml
function indexOf(hay, needle, start)
```

Find the first needle occurrence at or after start, or return -1.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `hay` | `dynamic` | — | Value supplied for `hay`. |
| `needle` | `dynamic` | — | Value supplied for `needle`. |
| `start` | `dynamic` | — | Value supplied for `start`. |


Source: `std/bytes.ml:311`

<a id="function-function-std-bytes-lastindexof-function-lastindexof-hay-needle-std-bytes-ml-26887577"></a>
### lastIndexOf

```ml
function lastIndexOf(hay, needle)
```

Find the final needle occurrence, or return -1.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `hay` | `dynamic` | — | Value supplied for `hay`. |
| `needle` | `dynamic` | — | Value supplied for `needle`. |


Source: `std/bytes.ml:327`

<a id="function-function-std-bytes-readf32be-function-readf32be-b-off-std-bytes-ml-152115359"></a>
### readF32BE

```ml
function readF32BE(b, off)
```

Read an IEEE-754 single-precision value in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:971`

<a id="function-function-std-bytes-readf32le-function-readf32le-b-off-std-bytes-ml-330561459"></a>
### readF32LE

```ml
function readF32LE(b, off)
```

Read an IEEE-754 single-precision value in little-endian order. Bit-exact for every pattern, including subnormals, signed zero and NaN payloads.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:953`

<a id="function-function-std-bytes-readf64be-function-readf64be-b-off-std-bytes-ml-4550293"></a>
### readF64BE

```ml
function readF64BE(b, off)
```

Read an IEEE-754 double-precision value in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:1009`

<a id="function-function-std-bytes-readf64le-function-readf64le-b-off-std-bytes-ml-413677381"></a>
### readF64LE

```ml
function readF64LE(b, off)
```

Read an IEEE-754 double-precision value in little-endian order. Bit-exact for every pattern, including subnormals, signed zero and NaN payloads.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:991`

<a id="function-function-std-bytes-readi64be-function-readi64be-b-off-std-bytes-ml-1392030531"></a>
### readI64BE

```ml
function readI64BE(b, off)
```

Read a signed big-endian 64-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:825`

<a id="function-function-std-bytes-readi64le-function-readi64le-b-off-std-bytes-ml-648651995"></a>
### readI64LE

```ml
function readI64LE(b, off)
```

Read a signed little-endian 64-bit integer. Magnitudes above 2^60 exceed the 61-bit int range and return void.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:818`

<a id="function-function-std-bytes-readu16be-function-readu16be-b-off-std-bytes-ml-388570013"></a>
### readU16BE

```ml
function readU16BE(b, off)
```

Read an unsigned big-endian 16-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:560`

<a id="function-function-std-bytes-readu16le-function-readu16le-b-off-std-bytes-ml-827175377"></a>
### readU16LE

```ml
function readU16LE(b, off)
```

Read an unsigned little-endian 16-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:541`

<a id="function-function-std-bytes-readu32be-function-readu32be-b-off-std-bytes-ml-157086745"></a>
### readU32BE

```ml
function readU32BE(b, off)
```

Read an unsigned big-endian 32-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:656`

<a id="function-function-std-bytes-readu32le-function-readu32le-b-off-std-bytes-ml-1814407613"></a>
### readU32LE

```ml
function readU32LE(b, off)
```

Read an unsigned little-endian 32-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:635`

<a id="function-function-std-bytes-readu64be-function-readu64be-b-off-std-bytes-ml-2076270939"></a>
### readU64BE

```ml
function readU64BE(b, off)
```

Read an unsigned big-endian 64-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:734`

<a id="function-function-std-bytes-readu64le-function-readu64le-b-off-std-bytes-ml-1593793643"></a>
### readU64LE

```ml
function readU64LE(b, off)
```

Read an unsigned little-endian 64-bit integer. Values of 2^60 and above exceed the 61-bit int range and return void; use `readU64Parts` when the full unsigned range matters.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:727`

<a id="function-function-std-bytes-readu64parts-function-readu64parts-b-off-std-bytes-ml-677021859"></a>
### readU64Parts

```ml
function readU64Parts(b, off)
```

Read the low and high words of a little-endian 64-bit value. Returns `[low, high]` with two unsigned 32-bit words, or void on invalid input.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Source byte buffer. |
| `off` | `dynamic` | — | Byte offset of the value. |


Source: `std/bytes.ml:678`

<a id="function-function-std-bytes-readu64partsbe-function-readu64partsbe-b-off-std-bytes-ml-1112980435"></a>
### readU64PartsBE

```ml
function readU64PartsBE(b, off)
```

Read the low and high words of a big-endian 64-bit value. Returns `[low, high]` with two unsigned 32-bit words, or void on invalid input.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Source byte buffer. |
| `off` | `dynamic` | — | Byte offset of the value. |


Source: `std/bytes.ml:694`

<a id="function-function-std-bytes-readu8-function-readu8-b-off-std-bytes-ml-1101136119"></a>
### readU8

```ml
function readU8(b, off)
```

Read one unsigned byte or return a range/type error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |


Source: `std/bytes.ml:472`

<a id="function-function-std-bytes-startswith-function-startswith-b-prefix-std-bytes-ml-913248740"></a>
### startsWith

```ml
function startsWith(b, prefix)
```

Report whether b begins with prefix.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `prefix` | `dynamic` | — | Value supplied for `prefix`. |


Source: `std/bytes.ml:232`

<a id="function-function-std-bytes-sub-function-sub-b-offset-length-std-bytes-ml-46179299"></a>
### sub

```ml
function sub(b, offset, length)
```

Return a clamped slice, or void when the input is not bytes.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `offset` | `dynamic` | — | Zero-based starting offset. |
| `length` | `dynamic` | — | Number of elements or bytes to process. |


Source: `std/bytes.ml:77`

<a id="function-function-std-bytes-suborerror-function-suborerror-b-offset-length-std-bytes-ml-710702291"></a>
### subOrError

```ml
function subOrError(b, offset, length)
```

Return an exact validated slice or a descriptive error value.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `offset` | `dynamic` | — | Zero-based starting offset. |
| `length` | `dynamic` | — | Number of elements or bytes to process. |


Source: `std/bytes.ml:95`

<a id="function-function-std-bytes-tohex-function-tohex-b-std-bytes-ml-835666772"></a>
### toHex

```ml
function toHex(b)
```

Encode bytes as lowercase hexadecimal text.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:352`

<a id="function-function-std-bytes-writef32be-function-writef32be-b-off-value-std-bytes-ml-1357732686"></a>
### writeF32BE

```ml
function writeF32BE(b, off, value)
```

Write an IEEE-754 single-precision value in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:1053`

<a id="function-function-std-bytes-writef32le-function-writef32le-b-off-value-std-bytes-ml-648840358"></a>
### writeF32LE

```ml
function writeF32LE(b, off, value)
```

Write an IEEE-754 single-precision value in little-endian order. Integers and floats are accepted; the field keeps the exact single-precision bits.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:1030`

<a id="function-function-std-bytes-writef64be-function-writef64be-b-off-value-std-bytes-ml-1374522374"></a>
### writeF64BE

```ml
function writeF64BE(b, off, value)
```

Write an IEEE-754 double-precision value in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:1101`

<a id="function-function-std-bytes-writef64le-function-writef64le-b-off-value-std-bytes-ml-435777982"></a>
### writeF64LE

```ml
function writeF64LE(b, off, value)
```

Write an IEEE-754 double-precision value in little-endian order. Integers and floats are accepted; the field keeps the exact double bits.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:1078`

<a id="function-function-std-bytes-writei64be-function-writei64be-b-off-value-std-bytes-ml-1655328366"></a>
### writeI64BE

```ml
function writeI64BE(b, off, value)
```

Write a signed big-endian 64-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:873`

<a id="function-function-std-bytes-writei64le-function-writei64le-b-off-value-std-bytes-ml-978544050"></a>
### writeI64LE

```ml
function writeI64LE(b, off, value)
```

Write a signed little-endian 64-bit integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:865`

<a id="function-function-std-bytes-writeu16be-function-writeu16be-b-off-value-std-bytes-ml-1415343010"></a>
### writeU16BE

```ml
function writeU16BE(b, off, value)
```

Write an unsigned 16-bit integer in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:516`

<a id="function-function-std-bytes-writeu16le-function-writeu16le-b-off-value-std-bytes-ml-623641502"></a>
### writeU16LE

```ml
function writeU16LE(b, off, value)
```

Write an unsigned 16-bit integer in little-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:490`

<a id="function-function-std-bytes-writeu32be-function-writeu32be-b-off-value-std-bytes-ml-560161774"></a>
### writeU32BE

```ml
function writeU32BE(b, off, value)
```

Write an unsigned 32-bit integer in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:608`

<a id="function-function-std-bytes-writeu32le-function-writeu32le-b-off-value-std-bytes-ml-720189578"></a>
### writeU32LE

```ml
function writeU32LE(b, off, value)
```

Write an unsigned 32-bit integer in little-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:580`

<a id="function-function-std-bytes-writeu64be-function-writeu64be-b-off-value-std-bytes-ml-268467430"></a>
### writeU64BE

```ml
function writeU64BE(b, off, value)
```

Write a big-endian 64-bit two's complement integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:806`

<a id="function-function-std-bytes-writeu64le-function-writeu64le-b-off-value-std-bytes-ml-63629626"></a>
### writeU64LE

```ml
function writeU64LE(b, off, value)
```

Write a little-endian 64-bit two's complement integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:794`

<a id="function-function-std-bytes-writeu64parts-function-writeu64parts-b-off-low-high-std-bytes-ml-160663561"></a>
### writeU64Parts

```ml
function writeU64Parts(b, off, low, high)
```

Write a 64-bit value from two 32-bit words in little-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `low` | `dynamic` | — | Low 32-bit word. |
| `high` | `dynamic` | — | High 32-bit word. |


Source: `std/bytes.ml:765`

<a id="function-function-std-bytes-writeu64partsbe-function-writeu64partsbe-b-off-low-high-std-bytes-ml-1459551155"></a>
### writeU64PartsBE

```ml
function writeU64PartsBE(b, off, low, high)
```

Write a 64-bit value from two 32-bit words in big-endian order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `low` | `dynamic` | — | Low 32-bit word. |
| `high` | `dynamic` | — | High 32-bit word. |


Source: `std/bytes.ml:780`

<a id="function-function-std-bytes-writeu8-function-writeu8-b-off-value-std-bytes-ml-1748622230"></a>
### writeU8

```ml
function writeU8(b, off, value)
```

Write one unsigned byte and return the next offset.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `b` | `dynamic` | — | Second input value. |
| `off` | `dynamic` | — | Value supplied for `off`. |
| `value` | `dynamic` | — | Value to process. |


Source: `std/bytes.ml:448`

<a id="function-function-std-bytes-xor-function-xor-a-b-std-bytes-ml-2027129921"></a>
### xor

```ml
function xor(a, b)
```

Return the bytewise XOR of two equal-length sequences.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First input value. |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:1124`

<a id="function-function-std-bytes-xorinplace-function-xorinplace-a-b-std-bytes-ml-1831427983"></a>
### xorInPlace

```ml
function xorInPlace(a, b)
```

XOR b into a in place; both sequences must have equal length.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First input value. |
| `b` | `dynamic` | — | Second input value. |


Source: `std/bytes.ml:1163`
