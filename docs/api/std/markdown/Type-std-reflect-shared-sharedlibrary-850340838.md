# `std.reflect.shared.SharedLibrary`

[Home](README.md) · [Source file](File-std-reflect-shared-ml-169824507.md)

<a id="class-class-std-reflect-shared-sharedlibrary-class-sharedlibrary-std-reflect-shared-ml-566542304"></a>
## SharedLibrary

```ml
class SharedLibrary
```

Loaded plugin using the executable's managed heap.


Source: `std/reflect/shared.ml:127`

## Members

<a id="method-method-std-reflect-shared-sharedlibrary-attachedaddress-function-attachedaddress-std-reflect-shared-ml-1481611606"></a>
### _attachedAddress

```ml
private function _attachedAddress()
```


Source: `std/reflect/shared.ml:228`

<a id="field-field-std-reflect-shared-sharedlibrary-attachfailure-private-attachfailure-void-std-reflect-shared-ml-1895761348"></a>
### attachFailure

```ml
private attachFailure = void
```


Source: `std/reflect/shared.ml:134`

<a id="method-method-std-reflect-shared-sharedlibrary-beginattach-synchronized-function-beginattach-std-reflect-shared-ml-31335706"></a>
### beginAttach

```ml
private synchronized function beginAttach()
```


Source: `std/reflect/shared.ml:201`

<a id="method-method-std-reflect-shared-sharedlibrary-beginclose-synchronized-function-beginclose-std-reflect-shared-ml-985048180"></a>
### beginClose

```ml
private synchronized function beginClose()
```


Source: `std/reflect/shared.ml:244`

<a id="method-method-std-reflect-shared-sharedlibrary-close-function-close-std-reflect-shared-ml-246433070"></a>
### close

```ml
function close()
```

Close the loader handle. Return true when the OS reference is released. Objects and callbacks already issued by an attached plugin remain valid.


Source: `std/reflect/shared.ml:272`

<a id="method-method-std-reflect-shared-sharedlibrary-create-function-create-std-reflect-shared-ml-1719313642"></a>
### create

```ml
function create()
```

Invoke the parameterless managed entry factory and return its host value.


Source: `std/reflect/shared.ml:293`

<a id="field-field-std-reflect-shared-sharedlibrary-declarations-private-declarations-void-std-reflect-shared-ml-1223936996"></a>
### declarations

```ml
private declarations = void
```


Source: `std/reflect/shared.ml:129`

<a id="field-field-std-reflect-shared-sharedlibrary-descriptor-private-descriptor-0-std-reflect-shared-ml-303274226"></a>
### descriptor

```ml
private descriptor = 0
```


Source: `std/reflect/shared.ml:130`

<a id="field-field-std-reflect-shared-sharedlibrary-factorykey-private-factorykey-std-reflect-shared-ml-1416732094"></a>
### factoryKey

```ml
private factoryKey = ""
```


Source: `std/reflect/shared.ml:128`

<a id="method-method-std-reflect-shared-sharedlibrary-findtype-synchronized-function-findtype-qualifiedname-as-string-std-reflect-shared-ml-1243237034"></a>
### findType

```ml
synchronized function findType(qualifiedName as string)
```

Resolve a declared class by qualified name into a type handle.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `qualifiedName` | `string` | — | Name recorded for the class in the manifest. |


Source: `std/reflect/shared.ml:279`

<a id="method-method-std-reflect-shared-sharedlibrary-finishattach-synchronized-function-finishattach-result-pinned-std-reflect-shared-ml-426241095"></a>
### finishAttach

```ml
private synchronized function finishAttach(result, pinned)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `result` | `dynamic` | — |  |
| `pinned` | `dynamic` | — |  |


Source: `std/reflect/shared.ml:211`

<a id="method-method-std-reflect-shared-sharedlibrary-finishclose-synchronized-function-finishclose-result-std-reflect-shared-ml-195778185"></a>
### finishClose

```ml
private synchronized function finishClose(result)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `result` | `dynamic` | — |  |


Source: `std/reflect/shared.ml:260`

<a id="field-field-std-reflect-shared-sharedlibrary-image-private-image-void-std-reflect-shared-ml-1409249052"></a>
### image

```ml
private image = void
```


Source: `std/reflect/shared.ml:132`

<a id="method-method-std-reflect-shared-sharedlibrary-init-function-init-path-as-string-deferred-as-bool-false-std-reflect-shared-ml-2076927645"></a>
### init

```ml
function init(path as string, deferred as bool = false)
```

Discover, map and validate the plugin image before first use.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | Absolute path to the plugin DLL or SO. |
| `deferred` | `bool` | <code>false</code> | Skip runtime attachment until the first operation. |


Source: `std/reflect/shared.ml:139`

<a id="field-field-std-reflect-shared-sharedlibrary-module-private-module-void-std-reflect-shared-ml-1885433490"></a>
### module

```ml
private module = void
```


Source: `std/reflect/shared.ml:131`

<a id="field-field-std-reflect-shared-sharedlibrary-phase-private-phase-opening-std-reflect-shared-ml-1992775870"></a>
### phase

```ml
private phase = "opening"
```


Source: `std/reflect/shared.ml:133`
