# `std.reflect.shared.TypeInfo`

[Home](README.md) · [Source file](File-std-reflect-shared-ml-169824507.md)

<a id="class-class-std-reflect-shared-typeinfo-class-typeinfo-std-reflect-shared-ml-123382340"></a>
## TypeInfo

```ml
class TypeInfo
```

A class declared by a dynamically attached plugin.


Source: `std/reflect/shared.ml:54`

## Members

<a id="method-method-std-reflect-shared-typeinfo-address-function-address-std-reflect-shared-ml-911727304"></a>
### _address

```ml
private function _address()
```


Source: `std/reflect/shared.ml:68`

<a id="field-field-std-reflect-shared-typeinfo-attach-private-attach-void-std-reflect-shared-ml-685332520"></a>
### attach

```ml
private attach = void
```


Source: `std/reflect/shared.ml:55`

<a id="method-method-std-reflect-shared-typeinfo-create-function-create-std-reflect-shared-ml-1238149148"></a>
### create

```ml
function create()
```

Construct a concrete class whose declared constructor accepts no arguments.


Source: `std/reflect/shared.ml:113`

<a id="field-field-std-reflect-shared-typeinfo-declaration-private-declaration-void-std-reflect-shared-ml-1522379244"></a>
### declaration

```ml
private declaration = void
```


Source: `std/reflect/shared.ml:56`

<a id="method-method-std-reflect-shared-typeinfo-init-function-init-attach-typedeclaration-std-reflect-shared-ml-531403283"></a>
### init

```ml
function init(attach, typeDeclaration)
```

Store the attach callback and the manifest declaration for later use.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `attach` | `dynamic` | — | Callback returning the attached descriptor address. |
| `typeDeclaration` | `dynamic` | — | LibraryType entry describing the class. |


Source: `std/reflect/shared.ml:61`

<a id="method-method-std-reflect-shared-typeinfo-invoke0-function-invoke0-receiver-methodname-as-string-std-reflect-shared-ml-1454632182"></a>
### invoke0

```ml
function invoke0(receiver, methodName as string)
```

Use the plugin's method table to invoke a public parameterless method.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `receiver` | `dynamic` | — | Instance previously reported by isInstance. |
| `methodName` | `string` | — | Public method name without arguments. |


Source: `std/reflect/shared.ml:97`

<a id="method-method-std-reflect-shared-typeinfo-isinstance-function-isinstance-value-std-reflect-shared-ml-1094585345"></a>
### isInstance

```ml
function isInstance(value)
```

Test whether a value carries this plugin class's type identifier.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Candidate struct value to test. |


Source: `std/reflect/shared.ml:80`

<a id="method-method-std-reflect-shared-typeinfo-name-function-name-std-reflect-shared-ml-430776424"></a>
### name

```ml
function name()
```

Return the qualified class name recorded in the manifest.


Source: `std/reflect/shared.ml:74`
