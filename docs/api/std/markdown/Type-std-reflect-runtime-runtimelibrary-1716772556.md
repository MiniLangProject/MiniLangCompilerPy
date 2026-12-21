# `std.reflect.runtime.RuntimeLibrary`

[Home](README.md) · [Source file](File-std-reflect-runtime-ml-2059947850.md)

<a id="class-class-std-reflect-runtime-runtimelibrary-class-runtimelibrary-std-reflect-runtime-ml-811936636"></a>
## RuntimeLibrary

```ml
class RuntimeLibrary
```

A trusted native module with its own MiniLang runtime.


Source: `std/reflect/runtime.ml:67`

## Members

<a id="method-method-std-reflect-runtime-runtimelibrary-callint0-function-callint0-name-as-string-std-reflect-runtime-ml-265925113"></a>
### callInt0

```ml
function callInt0(name as string)
```

Invoke a declared top-level function with no parameters and an int return.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` | — | Qualified name of the parameterless integer function. |


Source: `std/reflect/runtime.ml:112`

<a id="method-method-std-reflect-runtime-runtimelibrary-close-function-close-std-reflect-runtime-ml-821799227"></a>
### close

```ml
function close()
```

Release the runtime and the native image after active calls have returned.


Source: `std/reflect/runtime.ml:126`

<a id="field-field-std-reflect-runtime-runtimelibrary-image-private-image-void-std-reflect-runtime-ml-2012825185"></a>
### image

```ml
private image = void
```


Source: `std/reflect/runtime.ml:69`

<a id="method-method-std-reflect-runtime-runtimelibrary-init-function-init-path-as-string-std-reflect-runtime-ml-1453545773"></a>
### init

```ml
function init(path as string)
```

Discover the standalone module and map its verified image.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | Absolute path to the trusted DLL or SO. |


Source: `std/reflect/runtime.ml:73`

<a id="field-field-std-reflect-runtime-runtimelibrary-module-private-module-void-std-reflect-runtime-ml-431006075"></a>
### module

```ml
private module = void
```


Source: `std/reflect/runtime.ml:68`

<a id="method-method-std-reflect-runtime-runtimelibrary-types-function-types-std-reflect-runtime-ml-889196137"></a>
### types

```ml
function types()
```

Return the type declarations recorded in the module manifest.


Source: `std/reflect/runtime.ml:106`
