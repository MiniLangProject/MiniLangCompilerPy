# `std.reflect.discovery.LibraryType`

[Home](README.md) · [Source file](File-std-reflect-discovery-ml-1404010636.md)

<a id="struct-struct-std-reflect-discovery-librarytype-struct-librarytype-std-reflect-discovery-ml-1071709110"></a>
## LibraryType

```ml
struct LibraryType
```

Metadata for one type declared inside a native library image.


Source: `std/reflect/discovery.ml:16`

## Members

<a id="field-field-std-reflect-discovery-librarytype-attributenames-attributenames-as-array-std-reflect-discovery-ml-336182594"></a>
### attributeNames

```ml
attributeNames as array
```

Attribute names attached to the type declaration.


Source: `std/reflect/discovery.ml:32`

<a id="field-field-std-reflect-discovery-librarytype-basename-basename-as-string-std-reflect-discovery-ml-770722651"></a>
### baseName

```ml
baseName as string?
```

Base type name for structs and classes, when declared.


Source: `std/reflect/discovery.ml:24`

<a id="field-field-std-reflect-discovery-librarytype-declaredinterfaces-declaredinterfaces-as-array-std-reflect-discovery-ml-464542454"></a>
### declaredInterfaces

```ml
declaredInterfaces as array
```

Interfaces or base interfaces listed by the declaration.


Source: `std/reflect/discovery.ml:26`

<a id="field-field-std-reflect-discovery-librarytype-eventnames-eventnames-as-array-std-reflect-discovery-ml-1444602554"></a>
### eventNames

```ml
eventNames as array
```

Event names declared by the type.


Source: `std/reflect/discovery.ml:36`

<a id="field-field-std-reflect-discovery-librarytype-isabstract-isabstract-as-bool-std-reflect-discovery-ml-742167557"></a>
### isAbstract

```ml
isAbstract as bool
```

True when the declaration is marked abstract.


Source: `std/reflect/discovery.ml:28`

<a id="field-field-std-reflect-discovery-librarytype-isbinary-isbinary-as-bool-std-reflect-discovery-ml-1893842551"></a>
### isBinary

```ml
isBinary as bool
```

True when the declaration is a binary struct.


Source: `std/reflect/discovery.ml:30`

<a id="field-field-std-reflect-discovery-librarytype-kind-kind-as-string-std-reflect-discovery-ml-1553335694"></a>
### kind

```ml
kind as string
```

Declaration form: struct, class, interface or enum.


Source: `std/reflect/discovery.ml:20`

<a id="field-field-std-reflect-discovery-librarytype-moduleid-moduleid-as-string-std-reflect-discovery-ml-1084014224"></a>
### moduleId

```ml
moduleId as string
```

Module identity that contributed the declaration.


Source: `std/reflect/discovery.ml:22`

<a id="field-field-std-reflect-discovery-librarytype-name-name-as-string-std-reflect-discovery-ml-1941647568"></a>
### name

```ml
name as string
```

Qualified name recorded for the declared type.


Source: `std/reflect/discovery.ml:18`

<a id="field-field-std-reflect-discovery-librarytype-propertynames-propertynames-as-array-std-reflect-discovery-ml-589984986"></a>
### propertyNames

```ml
propertyNames as array
```

Property names declared by the type.


Source: `std/reflect/discovery.ml:34`
