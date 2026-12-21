# `std.reflect._native_image.NativeImage`

[Home](README.md) · [Source file](File-std-reflect-native-image-ml-864162326.md)

<a id="class-class-std-reflect-native-image-nativeimage-class-nativeimage-std-reflect-native-image-ml-188174214"></a>
## NativeImage

```ml
class NativeImage
```

Owns one OS reference to a trusted native module.


Source: `std/reflect/_native_image.ml:65`

## Members

<a id="method-method-std-reflect-native-image-nativeimage-beginclose-synchronized-function-beginclose-std-reflect-native-image-ml-786222744"></a>
### beginClose

```ml
private synchronized function beginClose()
```


Source: `std/reflect/_native_image.ml:131`

<a id="method-method-std-reflect-native-image-nativeimage-beginuse-synchronized-function-beginuse-std-reflect-native-image-ml-354031598"></a>
### beginUse

```ml
private synchronized function beginUse()
```


Source: `std/reflect/_native_image.ml:88`

<a id="method-method-std-reflect-native-image-nativeimage-close-function-close-std-reflect-native-image-ml-761863988"></a>
### close

```ml
function close()
```

Release the OS reference after all uses end. Return false on repeat close.


Source: `std/reflect/_native_image.ml:149`

<a id="method-method-std-reflect-native-image-nativeimage-closeexclusive-function-closeexclusive-shutdown-as-bool-std-reflect-native-image-ml-150057226"></a>
### closeExclusive

```ml
private function closeExclusive(shutdown as bool)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `shutdown` | `bool` | — |  |


Source: `std/reflect/_native_image.ml:160`

<a id="method-method-std-reflect-native-image-nativeimage-closemodule-function-closemodule-std-reflect-native-image-ml-936432856"></a>
### closeModule

```ml
function closeModule()
```

Require managed shutdown before releasing a standalone MiniLang module.


Source: `std/reflect/_native_image.ml:154`

<a id="field-field-std-reflect-native-image-nativeimage-closing-private-closing-as-bool-false-std-reflect-native-image-ml-830767621"></a>
### closing

```ml
private closing as bool = false
```


Source: `std/reflect/_native_image.ml:67`

<a id="method-method-std-reflect-native-image-nativeimage-finishclose-synchronized-function-finishclose-success-stopped-std-reflect-native-image-ml-1733843698"></a>
### finishClose

```ml
private synchronized function finishClose(success, stopped)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `success` | `dynamic` | — |  |
| `stopped` | `dynamic` | — |  |


Source: `std/reflect/_native_image.ml:142`

<a id="field-field-std-reflect-native-image-nativeimage-handle-private-handle-0-std-reflect-native-image-ml-1985207626"></a>
### handle

```ml
private handle = 0
```


Source: `std/reflect/_native_image.ml:66`

<a id="method-method-std-reflect-native-image-nativeimage-init-function-init-path-as-string-std-reflect-native-image-ml-214118374"></a>
### init

```ml
function init(path as string)
```

Map the trusted image and keep its OS handle open for later use.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | `string` | — | Absolute path to the native library file. |


Source: `std/reflect/_native_image.ml:73`

<a id="field-field-std-reflect-native-image-nativeimage-pins-private-pins-as-int-0-std-reflect-native-image-ml-837285921"></a>
### pins

```ml
private pins as int = 0
```


Source: `std/reflect/_native_image.ml:69`

<a id="method-method-std-reflect-native-image-nativeimage-releasepin-synchronized-function-releasepin-pin-std-reflect-native-image-ml-289422033"></a>
### releasePin

```ml
private synchronized function releasePin(pin)
```

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `pin` | `dynamic` | — |  |


Source: `std/reflect/_native_image.ml:98`

<a id="method-method-std-reflect-native-image-nativeimage-retain-function-retain-std-reflect-native-image-ml-1351296568"></a>
### retain

```ml
function retain()
```

Retain the image for an object, callback or registered symbol. The returned function releases this reference at most once.


Source: `std/reflect/_native_image.ml:107`

<a id="field-field-std-reflect-native-image-nativeimage-stopped-private-stopped-as-bool-false-std-reflect-native-image-ml-707461137"></a>
### stopped

```ml
private stopped as bool = false
```


Source: `std/reflect/_native_image.ml:68`

<a id="method-method-std-reflect-native-image-nativeimage-withsymbol-function-withsymbol-name-as-string-handler-std-reflect-native-image-ml-133118138"></a>
### withSymbol

```ml
function withSymbol(name as string, handler)
```

Run handler while the export stays mapped. Internal handlers that keep a symbol beyond this call must explicitly retain the image first.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | `string` | — | Exported symbol name to resolve in the image. |
| `handler` | `dynamic` | — | Callback invoked with the export's address. |


Source: `std/reflect/_native_image.ml:118`
