# `std/reflect/deployment.ml`

[Home](README.md) · [Files](Files.md)

Preflight native MiniLang module dependencies without mapping executable images.

Package: [`std.reflect.deployment`](Package-std-reflect-deployment-357865518.md)

Reachable from entry: **no**

## Imports

- `std/ds/hashmap.ml` as `maps` → [std/ds/hashmap.ml](File-std-ds-hashmap-ml-1269372918.md)
- `std/ds/list.ml` as `lists` → [std/ds/list.ml](File-std-ds-list-ml-2070188142.md)
- `std/fs.ml` as `fs` → [std/fs.ml](File-std-fs-ml-1285967051.md)
- `std/path.ml` as `paths` → [std/path.ml](File-std-path-ml-701536411.md)
- `std/reflect/discovery.ml` as `discovery` → [std/reflect/discovery.ml](File-std-reflect-discovery-ml-1404010636.md)

## Declarations

- [std.reflect.deployment.DependencyWalk](Type-std-reflect-deployment-dependencywalk-653443852.md) — struct
<a id="function-function-std-reflect-deployment-planlibrary-function-planlibrary-path-as-string-searchdirectories-as-array-std-reflect-deployment-ml-619565012"></a>
### planLibrary

```ml
function planLibrary(path as string, searchDirectories as array = [])
```

Read an entry and resolve its transitive dependencies in initialization order. The requester's directory takes precedence over the supplied search roots. The returned manifests are data for deployment diagnostics.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | Entry library file to plan from. |
| `searchDirectories` | `array` | <code>&#91;&#93;</code> | Additional directories searched for dependencies. |


Source: `std/reflect/deployment.ml:96`
