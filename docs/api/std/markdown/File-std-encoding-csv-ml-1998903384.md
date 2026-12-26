# `std/encoding/csv.ml`

[Home](README.md) · [Files](Files.md)

CSV rows with quoting, doubled quotes and embedded line endings.

Package: [`std.encoding.csv`](Package-std-encoding-csv-1291825159.md)

Reachable from entry: **no**

## Imports

- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/string_builder.ml` as `builders` → [std/string_builder.ml](File-std-string-builder-ml-412876577.md)

## Declarations

<a id="constant-constant-std-encoding-csv-csv-err-const-csv-err-2751-std-encoding-csv-ml-889700333"></a>
### CSV_ERR

```ml
const CSV_ERR = 2751
```

Invalid CSV structure or field value.


Source: `std/encoding/csv.ml:9`

<a id="function-function-std-encoding-csv-parse-function-parse-text-delimiter-std-encoding-csv-ml-241588026"></a>
### parse

```ml
function parse(text, delimiter = ",")
```

Parse a CSV string into arrays of string fields. Accepts LF, CRLF or CR as record terminators. Empty input yields no rows.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | CSV text. |
| `delimiter` | `dynamic` | <code>&#34;&#44;&#34;</code> | One-byte delimiter, normally comma. |


Source: `std/encoding/csv.ml:23`

<a id="function-function-std-encoding-csv-stringify-function-stringify-rows-delimiter-std-encoding-csv-ml-2121909944"></a>
### stringify

```ml
function stringify(rows, delimiter = ",")
```

Write rows of string fields with CRLF record terminators.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `rows` | `dynamic` | — | Array of nonempty arrays of strings. |
| `delimiter` | `dynamic` | <code>&#34;&#44;&#34;</code> | One-byte field delimiter, normally comma. |


Source: `std/encoding/csv.ml:80`
