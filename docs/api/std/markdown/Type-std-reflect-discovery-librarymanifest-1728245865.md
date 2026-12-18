# `std.reflect.discovery.LibraryManifest`

[Home](README.md) · [Source file](File-std-reflect-discovery-ml-1404010636.md)

<a id="struct-struct-std-reflect-discovery-librarymanifest-struct-librarymanifest-std-reflect-discovery-ml-454289416"></a>
## LibraryManifest

```ml
struct LibraryManifest
```

ABI manifest decoded from one inspected native library file.


Source: `std/reflect/discovery.ml:40`

## Members

<a id="field-field-std-reflect-discovery-librarymanifest-abifingerprint-abifingerprint-as-array-std-reflect-discovery-ml-1917135443"></a>
### abiFingerprint

```ml
abiFingerprint as array
```

CRC-32 and CRC-32C pair covering the module ABI.


Source: `std/reflect/discovery.ml:50`

<a id="field-field-std-reflect-discovery-librarymanifest-attributedfunctions-attributedfunctions-as-array-std-reflect-discovery-ml-2030617780"></a>
### attributedFunctions

```ml
attributedFunctions as array = []
```

Attributed functions collected for plugin metadata.


Source: `std/reflect/discovery.ml:68`

<a id="field-field-std-reflect-discovery-librarymanifest-dependencies-dependencies-as-array-std-reflect-discovery-ml-943597225"></a>
### dependencies

```ml
dependencies as array
```

File names of direct binary dependencies.


Source: `std/reflect/discovery.ml:62`

<a id="field-field-std-reflect-discovery-librarymanifest-dependencyrequirements-dependencyrequirements-as-array-std-reflect-discovery-ml-813885777"></a>
### dependencyRequirements

```ml
dependencyRequirements as array
```

Identities and fingerprints required from dependencies.


Source: `std/reflect/discovery.ml:64`

<a id="field-field-std-reflect-discovery-librarymanifest-descriptorexport-descriptorexport-as-string-std-reflect-discovery-ml-651909851"></a>
### descriptorExport

```ml
descriptorExport as string
```

Export name carrying the module descriptor.


Source: `std/reflect/discovery.ml:52`

<a id="field-field-std-reflect-discovery-librarymanifest-integerfunctions-integerfunctions-as-array-std-reflect-discovery-ml-335035529"></a>
### integerFunctions

```ml
integerFunctions as array
```

Qualified names of parameterless integer entry functions.


Source: `std/reflect/discovery.ml:58`

<a id="field-field-std-reflect-discovery-librarymanifest-moduleid-moduleid-as-string-std-reflect-discovery-ml-1045684383"></a>
### moduleId

```ml
moduleId as string
```

Identity of the entry module inside the image.


Source: `std/reflect/discovery.ml:46`

<a id="field-field-std-reflect-discovery-librarymanifest-packagename-packagename-as-string-std-reflect-discovery-ml-671094090"></a>
### packageName

```ml
packageName as string?
```

Entry package name, when the image declares one.


Source: `std/reflect/discovery.ml:48`

<a id="field-field-std-reflect-discovery-librarymanifest-path-path-as-string-std-reflect-discovery-ml-1578138427"></a>
### path

```ml
path as string
```

File path the manifest was read from.


Source: `std/reflect/discovery.ml:42`

<a id="field-field-std-reflect-discovery-librarymanifest-resources-resources-as-array-std-reflect-discovery-ml-610077956"></a>
### resources

```ml
resources as array = []
```

Embedded resources listed in the image footer.


Source: `std/reflect/discovery.ml:70`

<a id="field-field-std-reflect-discovery-librarymanifest-runtimeflags-runtimeflags-as-int-std-reflect-discovery-ml-1121978461"></a>
### runtimeFlags

```ml
runtimeFlags as int
```

Runtime feature flags recorded for the module.


Source: `std/reflect/discovery.ml:54`

<a id="field-field-std-reflect-discovery-librarymanifest-sharedfactory-sharedfactory-as-string-std-reflect-discovery-ml-539332042"></a>
### sharedFactory

```ml
sharedFactory as string?
```

createPlugin factory qualified with the entry package.


Source: `std/reflect/discovery.ml:60`

<a id="field-field-std-reflect-discovery-librarymanifest-sourcemodulecount-sourcemodulecount-as-int-std-reflect-discovery-ml-2046855415"></a>
### sourceModuleCount

```ml
sourceModuleCount as int
```

Number of package records stored in the image.


Source: `std/reflect/discovery.ml:56`

<a id="field-field-std-reflect-discovery-librarymanifest-target-target-as-string-std-reflect-discovery-ml-1648565471"></a>
### target

```ml
target as string
```

Image target reported by the module header.


Source: `std/reflect/discovery.ml:44`

<a id="field-field-std-reflect-discovery-librarymanifest-types-types-as-array-std-reflect-discovery-ml-1555113687"></a>
### types

```ml
types as array
```

All types declared across the image.


Source: `std/reflect/discovery.ml:66`
