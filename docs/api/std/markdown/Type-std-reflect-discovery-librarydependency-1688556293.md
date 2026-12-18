# `std.reflect.discovery.LibraryDependency`

[Home](README.md) · [Source file](File-std-reflect-discovery-ml-1404010636.md)

<a id="struct-struct-std-reflect-discovery-librarydependency-struct-librarydependency-std-reflect-discovery-ml-910840364"></a>
## LibraryDependency

```ml
struct LibraryDependency
```

One recorded dependency with the identity it must satisfy.


Source: `std/reflect/discovery.ml:90`

## Members

<a id="field-field-std-reflect-discovery-librarydependency-abifingerprint-abifingerprint-as-array-std-reflect-discovery-ml-1146536543"></a>
### abiFingerprint

```ml
abiFingerprint as array
```

ABI fingerprint pair recorded for the dependency.


Source: `std/reflect/discovery.ml:96`

<a id="field-field-std-reflect-discovery-librarydependency-filename-filename-as-string-std-reflect-discovery-ml-859795711"></a>
### fileName

```ml
fileName as string
```

File name expected for the dependency.


Source: `std/reflect/discovery.ml:92`

<a id="field-field-std-reflect-discovery-librarydependency-moduleid-moduleid-as-string-std-reflect-discovery-ml-970582075"></a>
### moduleId

```ml
moduleId as string
```

Module identity the provider must expose.


Source: `std/reflect/discovery.ml:94`
