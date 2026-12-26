# `std.cli.Arguments`

[Home](README.md) · [Source file](File-std-cli-ml-603197838.md)

<a id="struct-struct-std-cli-arguments-struct-arguments-std-cli-ml-974349277"></a>
## Arguments

```ml
struct Arguments
```

Parsed options and positional arguments.


Source: `std/cli.ml:23`

## Members

<a id="method-method-std-cli-arguments-all-function-all-name-std-cli-ml-388971580"></a>
### all

```ml
function all(name)
```

Return all values supplied for an option, in input order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Long option name. |


Source: `std/cli.ml:43`

<a id="method-method-std-cli-arguments-get-function-get-name-std-cli-ml-584844502"></a>
### get

```ml
function get(name)
```

Return the last value, true for a flag, or void if absent.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Long option name. |


Source: `std/cli.ml:35`

<a id="method-method-std-cli-arguments-has-function-has-name-std-cli-ml-1283001670"></a>
### has

```ml
function has(name)
```

Report whether an option occurred.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `dynamic` | — | Long option name. |


Source: `std/cli.ml:31`

<a id="field-field-std-cli-arguments-options-options-std-cli-ml-1460026195"></a>
### options

```ml
options
```

Map from long names to ordered lists of supplied values.


Source: `std/cli.ml:25`

<a id="field-field-std-cli-arguments-positional-positional-std-cli-ml-2045879075"></a>
### positional

```ml
positional
```

Positional arguments in input order.


Source: `std/cli.ml:27`
