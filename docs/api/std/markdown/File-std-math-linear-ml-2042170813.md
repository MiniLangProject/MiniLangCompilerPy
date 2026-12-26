# `std/math/_linear.ml`

[Home](README.md) · [Files](Files.md)

Shared numeric operations for vectors and matrices.

Package: [`std.math._linear`](Package-std-math-linear-639853924.md)

Reachable from entry: **no**

## Imports

- `std/math/bigint.ml` as `big` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)

## Declarations

<a id="function-function-std-math-linear-absfloat-function-absfloat-value-std-math-linear-ml-1140946506"></a>
### _absFloat

```ml
function _absFloat(value)
```

Absolute value of a double that keeps NaN as NaN.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Value to measure. |


Source: `std/math/_linear.ml:104`

<a id="function-function-std-math-linear-addfloat-function-addfloat-left-right-std-math-linear-ml-1331141440"></a>
### _addFloat

```ml
function _addFloat(left, right)
```

Ordinary MiniLang operators can narrow integral float results to int and wrap them into the signed 61-bit range. These operations preserve doubles. Add two scalars as doubles so integral results stay floats.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left addend. |
| `right` | `dynamic` | — | Right addend. |


Source: `std/math/_linear.ml:46`

<a id="function-function-std-math-linear-addint-function-addint-left-right-std-math-linear-ml-1153787270"></a>
### _addInt

```ml
function _addInt(left, right)
```

Add two ints and reject a result outside the int range.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left addend. |
| `right` | `dynamic` | — | Right addend. |


Source: `std/math/_linear.ml:160`

<a id="function-function-std-math-linear-asfloat-function-asfloat-value-std-math-linear-ml-881218904"></a>
### _asFloat

```ml
function _asFloat(value)
```

Promote an int component to float; floats pass through unchanged.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Int or float component. |


Source: `std/math/_linear.ml:36`

<a id="function-function-std-math-linear-combine-function-combine-left-right-floating-operation-std-math-linear-ml-1803521935"></a>
### _combine

```ml
function _combine(left, right, floating, operation)
```

Apply a component-wise operation selected by a one-character operator.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left operands. |
| `right` | `dynamic` | — | Right operands. |
| `floating` | `dynamic` | — | Use doubles instead of exact ints. |
| `operation` | `dynamic` | — | One-character operator: "+", "-" or "*". |


Source: `std/math/_linear.ml:275`

<a id="function-function-std-math-linear-copy-function-copy-values-floating-std-math-linear-ml-927378067"></a>
### _copy

```ml
function _copy(values, floating)
```

Copy a numeric array, promoting it to float when requested.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Source array. |
| `floating` | `dynamic` | — | Promote every component to float. |


Source: `std/math/_linear.ml:112`

<a id="function-function-std-math-linear-differenceofproducts-function-differenceofproducts-a-b-c-d-floating-std-math-linear-ml-240450979"></a>
### _differenceOfProducts

```ml
function _differenceOfProducts(a, b, c, d, floating)
```

Compute a * b - c * d exactly for ints and in doubles for floats.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | First left factor. |
| `b` | `dynamic` | — | Second left factor. |
| `c` | `dynamic` | — | First right factor. |
| `d` | `dynamic` | — | Second right factor. |
| `floating` | `dynamic` | — | Use doubles, so the operands may be floats. |


Source: `std/math/_linear.ml:206`

<a id="function-function-std-math-linear-dividefloat-function-dividefloat-a-b-std-math-linear-ml-1737032422"></a>
### _divideFloat

```ml
function _divideFloat(a, b)
```

Divide two scalars as doubles.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `a` | `dynamic` | — | Dividend. |
| `b` | `dynamic` | — | Divisor. |


Source: `std/math/_linear.ml:82`

<a id="function-function-std-math-linear-dot-function-dot-left-leftstart-right-rightstart-count-floating-rightstride-1-std-math-linear-ml-531494979"></a>
### _dot

```ml
function _dot(left, leftStart, right, rightStart, count, floating, rightStride = 1)
```

Dot product over a strided range with exact integer accumulation.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left array. |
| `leftStart` | `dynamic` | — | First index of the left array. |
| `right` | `dynamic` | — | Right array. |
| `rightStart` | `dynamic` | — | First index of the right array. |
| `count` | `dynamic` | — | Number of terms. |
| `floating` | `dynamic` | — | Use doubles instead of exact ints. |
| `rightStride` | `dynamic` | <code>1</code> | Step between consecutive right entries. |


Source: `std/math/_linear.ml:226`

<a id="function-function-std-math-linear-hasfloat-function-hasfloat-values-std-math-linear-ml-1116369139"></a>
### _hasFloat

```ml
function _hasFloat(values)
```

Validate a numeric array and report whether any component is a float.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Numeric array to inspect. |


Source: `std/math/_linear.ml:23`

<a id="function-function-std-math-linear-isfloat-function-isfloat-value-std-math-linear-ml-1878993096"></a>
### _isFloat

```ml
function _isFloat(value)
```

Type-check one scalar and report whether it is a float.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Scalar to inspect. |


Source: `std/math/_linear.ml:15`

<a id="function-function-std-math-linear-multiplyfloat-function-multiplyfloat-left-right-std-math-linear-ml-274385372"></a>
### _multiplyFloat

```ml
function _multiplyFloat(left, right)
```

Multiply two scalars as doubles without narrowing the result.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left factor. |
| `right` | `dynamic` | — | Right factor. |


Source: `std/math/_linear.ml:70`

<a id="function-function-std-math-linear-multiplyint-function-multiplyint-left-right-std-math-linear-ml-659189872"></a>
### _multiplyInt

```ml
function _multiplyInt(left, right)
```

Multiply two ints natively when they are small, otherwise exactly.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left factor. |
| `right` | `dynamic` | — | Right factor. |


Source: `std/math/_linear.ml:195`

<a id="function-function-std-math-linear-narrow-function-narrow-value-std-math-linear-ml-1928549564"></a>
### _narrow

```ml
function _narrow(value)
```

Convert a bigint back to an int, rejecting values outside the int range.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Bigint to convert. |


Source: `std/math/_linear.ml:129`

<a id="function-function-std-math-linear-scale-function-scale-values-factor-floating-std-math-linear-ml-13405414"></a>
### _scale

```ml
function _scale(values, factor, floating)
```

Multiply every component by a scalar in the requested numeric kind.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Vector to scale. |
| `factor` | `dynamic` | — | Multiplier. |
| `floating` | `dynamic` | — | Use doubles instead of exact ints. |


Source: `std/math/_linear.ml:300`

<a id="function-function-std-math-linear-smallproduct-function-smallproduct-left-right-std-math-linear-ml-801952118"></a>
### _smallProduct

```ml
function _smallProduct(left, right)
```

Report whether both factors are small enough for a native product.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left factor. |
| `right` | `dynamic` | — | Right factor. |


Source: `std/math/_linear.ml:181`

<a id="function-function-std-math-linear-subtractfloat-function-subtractfloat-left-right-std-math-linear-ml-964336972"></a>
### _subtractFloat

```ml
function _subtractFloat(left, right)
```

Subtract two scalars as doubles without narrowing the result.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Minuend. |
| `right` | `dynamic` | — | Subtrahend. |


Source: `std/math/_linear.ml:58`

<a id="function-function-std-math-linear-subtractint-function-subtractint-left-right-std-math-linear-ml-438866632"></a>
### _subtractInt

```ml
function _subtractInt(left, right)
```

Subtract two ints and reject a result outside the int range.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Minuend. |
| `right` | `dynamic` | — | Subtrahend. |


Source: `std/math/_linear.ml:168`

<a id="function-function-std-math-linear-subtractproductfloat-function-subtractproductfloat-value-factor-coefficient-std-math-linear-ml-613338294"></a>
### _subtractProductFloat

```ml
function _subtractProductFloat(value, factor, coefficient)
```

Compute value minus the product of factor and coefficient.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `dynamic` | — | Minuend. |
| `factor` | `dynamic` | — | First product operand. |
| `coefficient` | `dynamic` | — | Second product operand. |


Source: `std/math/_linear.ml:93`

<a id="function-function-std-math-linear-sumfits-function-sumfits-left-right-std-math-linear-ml-246940708"></a>
### _sumFits

```ml
function _sumFits(left, right)
```

Report whether a sum stays inside the MiniLang int range.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First addend. |
| `right` | `dynamic` | — | Second addend. |


Source: `std/math/_linear.ml:151`

<a id="function-function-std-math-linear-wideproduct-function-wideproduct-left-right-std-math-linear-ml-2119013500"></a>
### _wideProduct

```ml
function _wideProduct(left, right)
```

Exact product of two ints as a bigint.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Left factor. |
| `right` | `dynamic` | — | Right factor. |


Source: `std/math/_linear.ml:188`

<a id="constant-constant-std-math-linear-linear-error-const-linear-error-1754-std-math-linear-ml-427237927"></a>
### LINEAR_ERROR

```ml
const LINEAR_ERROR = 1754
```


Source: `std/math/_linear.ml:8`

<a id="constant-constant-std-math-linear-max-int-const-max-int-1152921504606846975-std-math-linear-ml-1973343561"></a>
### MAX_INT

```ml
const MAX_INT = 1152921504606846975
```


Source: `std/math/_linear.ml:9`

<a id="constant-constant-std-math-linear-min-int-const-min-int-max-int-1-std-math-linear-ml-183982905"></a>
### MIN_INT

```ml
const MIN_INT = -MAX_INT - 1
```


Source: `std/math/_linear.ml:10`

<a id="constant-constant-std-math-linear-small-factor-const-small-factor-1073741823-std-math-linear-ml-1170188586"></a>
### SMALL_FACTOR

```ml
const SMALL_FACTOR = 1073741823
```


Source: `std/math/_linear.ml:11`
