# `std/encoding/utf8.ml`

[Home](README.md) · [Files](Files.md)

Strict UTF-8 conversion and Unicode scalar operations.

Package: [`std.encoding.utf8`](Package-std-encoding-utf8-1717534906.md)

Reachable from entry: **no**

## Declarations

<a id="function-function-std-encoding-utf8-cursor-function-cursor-text-std-encoding-utf8-ml-2000910848"></a>
### cursor

```ml
function cursor(text)
```

Open a cursor that iterates over Unicode scalars.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | UTF-8 string. |


Source: `std/encoding/utf8.ml:100`

- [std.encoding.utf8.Cursor](Type-std-encoding-utf8-cursor-570919870.md) — struct
<a id="function-function-std-encoding-utf8-decodebytes-function-decodebytes-data-std-encoding-utf8-ml-360877101"></a>
### decodeBytes

```ml
function decodeBytes(data)
```

Turn a validated byte buffer into a string, preserving embedded NULs.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `data` | `dynamic` | — | UTF-8 bytes. |


Source: `std/encoding/utf8.ml:58`

<a id="function-function-std-encoding-utf8-encode-function-encode-value-std-encoding-utf8-ml-1069816046"></a>
### encode

```ml
function encode(value)
```

Encode one Unicode scalar as a string.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Unicode code point excluding surrogate values. |


Source: `std/encoding/utf8.ml:71`

<a id="function-function-std-encoding-utf8-isvalid-function-isvalid-value-std-encoding-utf8-ml-463815630"></a>
### isValid

```ml
function isValid(value)
```

Check a string or byte buffer for well-formed UTF-8.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | String or bytes to validate. |


Source: `std/encoding/utf8.ml:44`

<a id="function-function-std-encoding-utf8-length-function-length-text-std-encoding-utf8-ml-1558054756"></a>
### length

```ml
function length(text)
```

Count Unicode scalars, returning an error for malformed UTF-8.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | UTF-8 string. |


Source: `std/encoding/utf8.ml:107`

<a id="function-function-std-encoding-utf8-reverse-function-reverse-text-std-encoding-utf8-ml-351084032"></a>
### reverse

```ml
function reverse(text)
```

Reverse Unicode scalars while preserving the original UTF-8 of each scalar.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | UTF-8 string. |


Source: `std/encoding/utf8.ml:148`

<a id="function-function-std-encoding-utf8-sub-function-sub-text-start-count-std-encoding-utf8-ml-185789791"></a>
### sub

```ml
function sub(text, start, count)
```

Slice by Unicode scalar index, clamping the range at the end of the string.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | UTF-8 string. |
| `start` | `dynamic` | — | Nonnegative index of the first scalar. |
| `count` | `dynamic` | — | Maximum number of scalars. |


Source: `std/encoding/utf8.ml:125`

<a id="constant-constant-std-encoding-utf8-utf8-err-const-utf8-err-2720-std-encoding-utf8-ml-1135199509"></a>
### UTF8_ERR

```ml
const UTF8_ERR = 2720
```

Error for invalid UTF-8, scalars and ranges.


Source: `std/encoding/utf8.ml:6`
