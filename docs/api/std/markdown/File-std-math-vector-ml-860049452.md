# `std/math/vector.ml`

[Home](README.md) · [Files](Files.md)

Dense real vectors of any dimension, represented as numeric arrays.

Package: [`std.math.vector`](Package-std-math-vector-2127246131.md)

Reachable from entry: **no**

## Imports

- `std/math.ml` as `math` → [std/math.ml](File-std-math-ml-790065500.md)
- `std/math/_linear.ml` as `numbers` → [std/math/_linear.ml](File-std-math-linear-ml-2042170813.md)

## Declarations

<a id="function-function-std-math-vector-matching-function-matching-left-right-std-math-vector-ml-724734186"></a>
### _matching

```ml
function _matching(left, right)
```

Validate matching dimensions and report whether a float path is needed.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First vector. |
| `right` | `dynamic` | — | Second vector. |


Source: `std/math/vector.ml:12`

<a id="function-function-std-math-vector-add-function-add-left-right-std-math-vector-ml-1310297884"></a>
### add

```ml
function add(left, right)
```

Add two vectors component by component.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left addend. |
| `right` | `dynamic` | — | Right addend of the same dimension. |


Source: `std/math/vector.ml:52`

<a id="function-function-std-math-vector-angle-function-angle-left-right-std-math-vector-ml-36128624"></a>
### angle

```ml
function angle(left, right)
```

Angle between nonzero vectors in radians.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First nonzero vector. |
| `right` | `dynamic` | — | Second nonzero vector. |


Source: `std/math/vector.ml:203`

<a id="function-function-std-math-vector-cross-function-cross-left-right-std-math-vector-ml-106958330"></a>
### cross

```ml
function cross(left, right)
```

Right-handed 3D cross product.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First 3D vector. |
| `right` | `dynamic` | — | Second 3D vector. |


Source: `std/math/vector.ml:99`

<a id="function-function-std-math-vector-cross2-function-cross2-left-right-std-math-vector-ml-1216494770"></a>
### cross2

```ml
function cross2(left, right)
```

Signed 2D cross product, equal to the determinant of the two vectors.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First 2D vector. |
| `right` | `dynamic` | — | Second 2D vector. |


Source: `std/math/vector.ml:90`

<a id="function-function-std-math-vector-distance-function-distance-left-right-std-math-vector-ml-2071081910"></a>
### distance

```ml
function distance(left, right)
```

Euclidean distance between two vectors of equal dimension.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First point. |
| `right` | `dynamic` | — | Second point. |


Source: `std/math/vector.ml:170`

<a id="function-function-std-math-vector-dot-function-dot-left-right-std-math-vector-ml-990364624"></a>
### dot

```ml
function dot(left, right)
```

Inner product of two vectors; integral input keeps an exact int result.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left vector. |
| `right` | `dynamic` | — | Right vector of the same dimension. |


Source: `std/math/vector.ml:82`

<a id="function-function-std-math-vector-fromarray-function-fromarray-values-std-math-vector-ml-1282483537"></a>
### fromArray

```ml
function fromArray(values)
```

Copy a numeric array, promoting every component to float if any is a float.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Numeric components to copy. |


Source: `std/math/vector.ml:21`

<a id="function-function-std-math-vector-hadamard-function-hadamard-left-right-std-math-vector-ml-1456800202"></a>
### hadamard

```ml
function hadamard(left, right)
```

Multiply two vectors component by component.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left factor. |
| `right` | `dynamic` | — | Right factor of the same dimension. |


Source: `std/math/vector.ml:66`

<a id="function-function-std-math-vector-norm-function-norm-values-std-math-vector-ml-41565151"></a>
### norm

```ml
function norm(values)
```

Euclidean length that stays finite for very large and very small vectors.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Vector to measure. |


Source: `std/math/vector.ml:142`

<a id="function-function-std-math-vector-normalize-function-normalize-values-std-math-vector-ml-699196393"></a>
### normalize

```ml
function normalize(values)
```

Unit vector with the same direction, or an error for a zero or non-finite vector.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Vector to normalize. |


Source: `std/math/vector.ml:151`

<a id="function-function-std-math-vector-normsquared-function-normsquared-values-std-math-vector-ml-699651589"></a>
### normSquared

```ml
function normSquared(values)
```

Squared length of a vector, computed without a square root.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Vector to measure. |


Source: `std/math/vector.ml:111`

<a id="function-function-std-math-vector-project-function-project-values-axis-std-math-vector-ml-1386194720"></a>
### project

```ml
function project(values, axis)
```

Orthogonal projection of values onto a nonzero axis.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Vector to project. |
| `axis` | `dynamic` | — | Nonzero direction to project onto. |


Source: `std/math/vector.ml:214`

<a id="function-function-std-math-vector-scale-function-scale-values-factor-std-math-vector-ml-169840504"></a>
### scale

```ml
function scale(values, factor)
```

Multiply every component by a scalar.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Vector to scale. |
| `factor` | `dynamic` | — | Int or float multiplier. |


Source: `std/math/vector.ml:73`

<a id="function-function-std-math-vector-subtract-function-subtract-left-right-std-math-vector-ml-2039680190"></a>
### subtract

```ml
function subtract(left, right)
```

Subtract the right vector from the left one component by component.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Minuend. |
| `right` | `dynamic` | — | Subtrahend of the same dimension. |


Source: `std/math/vector.ml:59`

<a id="function-function-std-math-vector-vec2-function-vec2-x-y-std-math-vector-ml-1669034842"></a>
### vec2

```ml
function vec2(x, y)
```

Build a 2D vector, promoting both components to float when either is one.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `x` | `dynamic` | — | First component. |
| `y` | `dynamic` | — | Second component. |


Source: `std/math/vector.ml:28`

<a id="function-function-std-math-vector-vec3-function-vec3-x-y-z-std-math-vector-ml-849823140"></a>
### vec3

```ml
function vec3(x, y, z)
```

Build a 3D vector, promoting all components to float when any is one.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `x` | `dynamic` | — | First component. |
| `y` | `dynamic` | — | Second component. |
| `z` | `dynamic` | — | Third component. |


Source: `std/math/vector.ml:36`

<a id="function-function-std-math-vector-zeros-function-zeros-dimension-floating-false-std-math-vector-ml-189282119"></a>
### zeros

```ml
function zeros(dimension, floating = false)
```

Create a zero vector of the requested dimension.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `dimension` | `dynamic` | — | Number of components, zero or more. |
| `floating` | `dynamic` | <code>false</code> | Select float components instead of integers. |


Source: `std/math/vector.ml:43`
