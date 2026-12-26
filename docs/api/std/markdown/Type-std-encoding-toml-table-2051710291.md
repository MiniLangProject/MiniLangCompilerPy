# `std.encoding.toml.Table`

[Home](README.md) · [Source file](File-std-encoding-toml-ml-2119799594.md)

<a id="struct-struct-std-encoding-toml-table-struct-table-std-encoding-toml-ml-1758755354"></a>
## Table

```ml
struct Table
```

A parsed TOML table.


Source: `std/encoding/toml.ml:18`

## Members

<a id="method-method-std-encoding-toml-table-get-function-get-key-std-encoding-toml-ml-1526351185"></a>
### get

```ml
function get(key)
```

Return the value for a literal key, or void if absent.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `key` | `dynamic` | — | Field name, with dots treated as ordinary characters. |


Source: `std/encoding/toml.ml:26`

<a id="method-method-std-encoding-toml-table-has-function-has-key-std-encoding-toml-ml-1237105361"></a>
### has

```ml
function has(key)
```

Check whether a literal key exists.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `key` | `dynamic` | — | Field name. |


Source: `std/encoding/toml.ml:34`

<a id="method-method-std-encoding-toml-table-keys-function-keys-std-encoding-toml-ml-159149538"></a>
### keys

```ml
function keys()
```

Return the table's literal keys in unspecified order.


Source: `std/encoding/toml.ml:37`

<a id="field-field-std-encoding-toml-table-kind-kind-std-encoding-toml-ml-1380670242"></a>
### kind

```ml
kind
```

Tracks how the parser created the table.


Source: `std/encoding/toml.ml:22`

<a id="field-field-std-encoding-toml-table-values-values-std-encoding-toml-ml-62212234"></a>
### values

```ml
values
```

Stored fields, keyed by their literal names.


Source: `std/encoding/toml.ml:20`
