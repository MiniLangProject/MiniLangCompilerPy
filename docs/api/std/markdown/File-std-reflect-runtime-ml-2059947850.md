# `std/reflect/runtime.ml`

[Home](README.md) · [Files](Files.md)

Scoped calls and shutdown for standalone native MiniLang modules.

Package: [`std.reflect.runtime`](Package-std-reflect-runtime-255839483.md)

Reachable from entry: **no**

## Imports

- `std/ds/hashmap.ml` as `maps` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/reflect/_native_image.ml` as `native` → [std/reflect/_native_image.ml](File-std-reflect-native-image-ml-864162326.md)
- `std/reflect/discovery.ml` as `discovery` → [std/reflect/discovery.ml](File-std-reflect-discovery-ml-1404010636.md)
- `std/string.ml` as `str` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

<a id="function-function-std-reflect-runtime-loadlibrary-function-loadlibrary-path-as-string-std-reflect-runtime-ml-2144618967"></a>
### loadLibrary

```ml
function loadLibrary(path as string)
```

Load a trusted MiniLang DLL or SO from its absolute path.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | Absolute path to the native library file. |


Source: `std/reflect/runtime.ml:135`

<a id="global-global-std-reflect-runtime-opened-opened-std-reflect-runtime-ml-465325391"></a>
### opened

```ml
opened
```


Source: `std/reflect/runtime.ml:18`

- [std.reflect.runtime.RuntimeLibrary](Type-std-reflect-runtime-runtimelibrary-1716772556.md) — class
