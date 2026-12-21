# `std/reflect/shared.ml`

[Home](README.md) · [Files](Files.md)

Load compatible managed plugins into an executable's MiniLang runtime.

Package: [`std.reflect.shared`](Package-std-reflect-shared-229980580.md)

Reachable from entry: **no**

## Imports

- `std/reflect/_native_image.ml` as `native` → [std/reflect/_native_image.ml](File-std-reflect-native-image-ml-864162326.md)
- `std/reflect/discovery.ml` as `discovery` → [std/reflect/discovery.ml](File-std-reflect-discovery-ml-1404010636.md)
- `std/reflect/runtime.ml` as `runtimes` → [std/reflect/runtime.ml](File-std-reflect-runtime-ml-2059947850.md)
- `std/string.ml` as `str` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

<a id="function-function-std-reflect-shared-loadlibrary-function-loadlibrary-path-as-string-deferred-as-bool-false-std-reflect-shared-ml-846111696"></a>
### loadLibrary

```ml
function loadLibrary(path as string, deferred as bool = false)
```

With deferred=true, inspect the library and keep it eligible for physical unloading until the first operation that enters the shared runtime.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | Absolute path to the plugin DLL or SO. |
| `deferred` | `bool` | <code>false</code> | Attach the runtime lazily on first use. |


Source: `std/reflect/shared.ml:309`

- [std.reflect.shared.SharedLibrary](Type-std-reflect-shared-sharedlibrary-850340838.md) — class
- [std.reflect.shared.TypeInfo](Type-std-reflect-shared-typeinfo-1521722302.md) — class
