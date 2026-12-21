# `std.reflect.deployment.DependencyWalk`

[Home](README.md) · [Source file](File-std-reflect-deployment-ml-1341101037.md)

<a id="struct-struct-std-reflect-deployment-dependencywalk-struct-dependencywalk-std-reflect-deployment-ml-468692516"></a>
## DependencyWalk

```ml
struct DependencyWalk
```

Shared state for one dependency-graph traversal.


Source: `std/reflect/deployment.ml:12`

## Members

<a id="field-field-std-reflect-deployment-dependencywalk-byidentity-byidentity-std-reflect-deployment-ml-2059478360"></a>
### byIdentity

```ml
byIdentity
```

Manifests cached by module identity.


Source: `std/reflect/deployment.ml:22`

<a id="field-field-std-reflect-deployment-dependencywalk-bypath-bypath-std-reflect-deployment-ml-817335774"></a>
### byPath

```ml
byPath
```

Manifests cached by absolute file path.


Source: `std/reflect/deployment.ml:20`

<a id="field-field-std-reflect-deployment-dependencywalk-ordered-ordered-std-reflect-deployment-ml-1042531270"></a>
### ordered

```ml
ordered
```

Resolved manifests in initialization order.


Source: `std/reflect/deployment.ml:26`

<a id="field-field-std-reflect-deployment-dependencywalk-roots-roots-as-array-std-reflect-deployment-ml-2035094375"></a>
### roots

```ml
roots as array
```

Search roots consulted for each dependency file.


Source: `std/reflect/deployment.ml:18`

<a id="field-field-std-reflect-deployment-dependencywalk-runtimeflags-runtimeflags-as-int-std-reflect-deployment-ml-1131945373"></a>
### runtimeFlags

```ml
runtimeFlags as int
```

Runtime flags every candidate must match.


Source: `std/reflect/deployment.ml:16`

<a id="field-field-std-reflect-deployment-dependencywalk-target-target-as-string-std-reflect-deployment-ml-1622226441"></a>
### target

```ml
target as string
```

Image target every candidate must match.


Source: `std/reflect/deployment.ml:14`

<a id="field-field-std-reflect-deployment-dependencywalk-visiting-visiting-std-reflect-deployment-ml-1180929744"></a>
### visiting

```ml
visiting
```

Identities on the current recursion branch.


Source: `std/reflect/deployment.ml:24`
