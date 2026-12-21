# `std/json.ml`

[Home](README.md) · [Files](Files.md)

Provides the std json package.

Package: [`std.json`](Package-std-json-1200707398.md)

Reachable from entry: **no**

## Imports

- `std/bytes.ml` as `bin` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/ds/hashmap.ml` as `hm` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/math/bigint.ml` as `bigint` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)
- `std/sort.ml` as `sort` → [std/sort.ml](File-std-sort-ml-1000391650.md)
- `std/string_builder.ml` as `sb` → [std/string_builder.ml](File-std-string-builder-ml-412876577.md)

## Declarations

<a id="function-function-std-json-escape-function-escape-text-std-json-ml-800878101"></a>
### escape

```ml
function escape(text)
```

JSON-escape a string's contents without adding surrounding quotes.

Escapes `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t` and all control bytes
below 0x20 as `\u00XX`; other bytes (including UTF-8 sequences) pass
through unchanged. Non-string arguments return void.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | String to escape. |


Source: `std/json.ml:1266`

<a id="function-function-std-json-get-function-get-value-path-std-json-ml-381339258"></a>
### get

```ml
function get(value, path)
```

Walk a dotted path into a DOM value.

Path syntax: `name`, `name[0]`, chained segments such as `a.b[0].c`.
Returns void when any segment is missing, when an index is out of range,
when the path is malformed, or when a segment is not an int (a JSON null
is indistinguishable from absence).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | DOM value to walk into. |
| `path` | `dynamic` | — | Dotted path string. |


Source: `std/json.ml:1154`

<a id="constant-constant-std-json-json-err-const-json-err-2701-std-json-ml-268888509"></a>
### JSON_ERR

```ml
const JSON_ERR = 2701
```

Error code used by every std.json failure.


Source: `std/json.ml:64`

<a id="constant-constant-std-json-max-depth-const-max-depth-512-std-json-ml-1262006075"></a>
### MAX_DEPTH

```ml
const MAX_DEPTH = 512
```

Maximum accepted nesting depth (array/object levels) for parse.


Source: `std/json.ml:67`

<a id="function-function-std-json-parse-function-parse-text-std-json-ml-932169975"></a>
### parse

```ml
function parse(text)
```

Parse a JSON text (RFC 8259) into a MiniLang DOM.

Mapping: null -> void, true/false -> bool, integral numbers within the
MiniLang int range -> int, every other number -> float (correctly rounded,
see the module header), strings -> string, arrays -> array, objects ->
std.ds.hashmap.HashMap (string keys). Numbers outside the double range are
rejected with error 2701.
Duplicate keys: the last occurrence wins. Nesting deeper than MAX_DEPTH
(512) is rejected. On invalid input the function returns
error(2701, "invalid JSON at byte N: ...") with a 0-based byte offset;
the error propagates automatically unless the call is wrapped in try().

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | JSON text as a string. |


Source: `std/json.ml:1087`

<a id="function-function-std-json-stringify-function-stringify-value-std-json-ml-1933583421"></a>
### stringify

```ml
function stringify(value)
```

Serialize a DOM value to compact JSON.

Object keys are sorted by UTF-8 byte order, making the output
deterministic. Floats use the shortest round-trip representation. Non-finite
floats and unsupported values (other structs, bytes, ...) return
error(2701, ...).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | DOM value to serialize. |


Source: `std/json.ml:1120`

<a id="function-function-std-json-stringifypretty-function-stringifypretty-value-indent-as-int-void-std-json-ml-174975030"></a>
### stringifyPretty

```ml
function stringifyPretty(value, indent as int? = void)
```

Serialize a DOM value to indented JSON.

Same rules as stringify; each nesting level adds `indent` spaces.
`indent` may be void (or omitted) for the default of 2; other invalid
arguments (non-int or negative) return void.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | DOM value to serialize. |
| `indent` | `int?` | <code>void</code> | Spaces per level (int >= 0); optional, defaults to 2. |


Source: `std/json.ml:1133`

<a id="function-function-std-json-tryparse-function-tryparse-text-std-json-ml-1655809381"></a>
### tryParse

```ml
function tryParse(text)
```

Parse a JSON text, returning void instead of raising an error.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | JSON text as a string. |


Source: `std/json.ml:1102`

<a id="function-function-std-json-typename-function-typename-value-std-json-ml-1873812483"></a>
### typeName

```ml
function typeName(value)
```

Concrete JSON type name of a DOM value.

Returns "null", "boolean", "int", "float", "string", "array" or "object";
anything else yields "unknown". Note: bare calls resolve to the built-in
typeName; use the qualified name json.typeName.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | DOM value to inspect. |


Source: `std/json.ml:1338`
