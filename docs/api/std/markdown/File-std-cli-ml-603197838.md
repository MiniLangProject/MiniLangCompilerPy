# `std/cli.ml`

[Home](README.md) · [Files](Files.md)

Portable command-line option parsing.

Package: [`std.cli`](Package-std-cli-1086007990.md)

Reachable from entry: **no**

## Imports

- `std/ds/hashmap.ml` as `maps` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

- [std.cli.Arguments](Type-std-cli-arguments-1319334028.md) — struct
<a id="constant-constant-std-cli-cli-err-const-cli-err-2750-std-cli-ml-1272411185"></a>
### CLI_ERR

```ml
const CLI_ERR = 2750
```

Invalid command-line schema or arguments.


Source: `std/cli.ml:10`

- [std.cli.Option](Type-std-cli-option-2026373313.md) — struct
<a id="function-function-std-cli-parse-function-parse-argv-options-std-cli-ml-71244048"></a>
### parse

```ml
function parse(argv, options)
```

Parse named options. Handles --name=value, short flag groups, and --.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `argv` | `dynamic` | — | Arguments excluding the executable. |
| `options` | `dynamic` | — | Array of Option specifications. |


Source: `std/cli.ml:61`
