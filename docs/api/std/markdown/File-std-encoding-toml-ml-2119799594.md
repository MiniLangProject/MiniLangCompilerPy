# `std/encoding/toml.ml`

[Home](README.md) · [Files](Files.md)

TOML configuration reader for MiniLang values.

Package: [`std.encoding.toml`](Package-std-encoding-toml-1006510445.md)

Reachable from entry: **no**

## Imports

- `std/ds/hashmap.ml` as `maps` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/encoding/utf8.ml` as `utf8` → [std/encoding/utf8.ml](File-std-encoding-utf8-ml-79988031.md)
- `std/json.ml` as `json` → [std/json.ml](File-std-json-ml-1048898616.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)
- `std/string_builder.ml` as `builders` → [std/string_builder.ml](File-std-string-builder-ml-412876577.md)
- `std/time.ml` as `time` → [std/time.ml](File-std-time-ml-975894601.md)
- `std/time/rfc3339.ml` as `timestamps` → [std/time/rfc3339.ml](File-std-time-rfc3339-ml-63079257.md)

## Declarations

<a id="function-function-std-encoding-toml-parse-function-parse-text-std-encoding-toml-ml-1316698112"></a>
### parse

```ml
function parse(text)
```

Parse TOML into a Table. Numbers and timestamps use MiniLang's native ranges.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `dynamic` | — | UTF-8 TOML document. |


Source: `std/encoding/toml.ml:455`

- [std.encoding.toml.Table](Type-std-encoding-toml-table-2051710291.md) — struct
<a id="constant-constant-std-encoding-toml-toml-err-const-toml-err-2754-std-encoding-toml-ml-1244413708"></a>
### TOML_ERR

```ml
const TOML_ERR = 2754
```

Malformed or unrepresentable TOML data.


Source: `std/encoding/toml.ml:15`
