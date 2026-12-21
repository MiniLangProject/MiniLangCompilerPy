# `std/math/ec/field.ml`

[Home](README.md) · [Files](Files.md)

Finite fields for elliptic-curve arithmetic.

Package: [`std.math.ec.field`](Package-std-math-ec-field-574251774.md)

Reachable from entry: **no**

## Imports

- `std/array.ml` as `arrays` → [std/array.ml](File-std-array-ml-1258125823.md)
- `std/math/_bigint_montgomery.ml` as `mont` → [std/math/_bigint_montgomery.ml](File-std-math-bigint-montgomery-ml-641303389.md)
- `std/math/bigint.ml` as `big` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)
- `std/math/ec/_binary.ml` as `gf2` → [std/math/ec/_binary.ml](File-std-math-ec-binary-ml-459129392.md)
- `std/math/ec/_prime.ml` as `packed` → [std/math/ec/_prime.ml](File-std-math-ec-prime-ml-405918986.md)

## Declarations

<a id="function-function-std-math-ec-field-add-function-add-field-left-right-std-math-ec-field-ml-605945403"></a>
### add

```ml
function add(field, left, right)
```

Add elements of the same field.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field containing both operands. |
| `left` | `dynamic` | — | First summand. |
| `right` | `dynamic` | — | Second summand. |


Source: `std/math/ec/field.ml:168`

<a id="constant-constant-std-math-ec-field-binary-const-binary-2-std-math-ec-field-ml-500314903"></a>
### BINARY

```ml
const BINARY = 2
```


Source: `std/math/ec/field.ml:15`

<a id="function-function-std-math-ec-field-binaryfield-function-binaryfield-polynomial-std-math-ec-field-ml-372942944"></a>
### binaryField

```ml
function binaryField(polynomial)
```

Create GF(2^m) with an irreducible polynomial encoded as a nonnegative bit mask.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `polynomial` | `dynamic` | — | Irreducible GF(2^m) polynomial as a nonnegative bit mask. |


Source: `std/math/ec/field.ml:72`

<a id="function-function-std-math-ec-field-constant-function-constant-field-value-std-math-ec-field-ml-1926870997"></a>
### constant

```ml
function constant(field, value)
```

Embed a signed MiniLang integer as a constant in the prime subfield.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Target field of any kind. |
| `value` | `dynamic` | — | Signed integer constant. |


Source: `std/math/ec/field.ml:86`

<a id="function-function-std-math-ec-field-coordinates-function-coordinates-field-value-std-math-ec-field-ml-1689547775"></a>
### coordinates

```ml
function coordinates(field, value)
```

Convert a field element back to its external integer or coefficient representation.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field the element belongs to. |
| `value` | `dynamic` | — | Element in its internal representation. |


Source: `std/math/ec/field.ml:127`

<a id="function-function-std-math-ec-field-element-function-element-field-value-std-math-ec-field-ml-1318767401"></a>
### element

```ml
function element(field, value)
```

Convert an external integer or coefficient array to a field element. Binary integers encode polynomial bits. Extension coefficients are in ascending degree.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Target field. |
| `value` | `dynamic` | — | Integer, bigint, or ascending coefficient array. |


Source: `std/math/ec/field.ml:103`

<a id="constant-constant-std-math-ec-field-extension-const-extension-3-std-math-ec-field-ml-391456674"></a>
### EXTENSION

```ml
const EXTENSION = 3
```


Source: `std/math/ec/field.ml:16`

<a id="function-function-std-math-ec-field-extension-function-extension-base-coefficients-std-math-ec-field-ml-1285436505"></a>
### extension

```ml
function extension(base, coefficients)
```

Create a finite extension using a monic irreducible polynomial over `base`. Coefficients are ordered from the constant term through the leading one.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `base` | `dynamic` | — | Subfield the extension is built over. |
| `coefficients` | `dynamic` | — | Monic irreducible polynomial, constant term first. |


Source: `std/math/ec/field.ml:323`

- [std.math.ec.field.Field](Type-std-math-ec-field-field-1351998012.md) — struct
<a id="constant-constant-std-math-ec-field-field-error-const-field-error-1752-std-math-ec-field-ml-27447640"></a>
### FIELD_ERROR

```ml
const FIELD_ERROR = 1752
```


Source: `std/math/ec/field.ml:12`

<a id="function-function-std-math-ec-field-inverse-function-inverse-field-value-std-math-ec-field-ml-1562045525"></a>
### inverse

```ml
function inverse(field, value)
```

Invert a nonzero field element.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field containing the element. |
| `value` | `dynamic` | — | Nonzero element to invert. |


Source: `std/math/ec/field.ml:273`

<a id="function-function-std-math-ec-field-multiply-function-multiply-field-left-right-std-math-ec-field-ml-163117381"></a>
### multiply

```ml
function multiply(field, left, right)
```

Multiply elements of the same field.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field containing both factors. |
| `left` | `dynamic` | — | First factor. |
| `right` | `dynamic` | — | Second factor. |


Source: `std/math/ec/field.ml:224`

<a id="function-function-std-math-ec-field-power-function-power-field-value-exponent-std-math-ec-field-ml-2060784488"></a>
### power

```ml
function power(field, value, exponent)
```

Raise a field element to a nonnegative integer power.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field containing the base. |
| `value` | `dynamic` | — | Base element. |
| `exponent` | `dynamic` | — | Nonnegative integer exponent, as int or bigint. |


Source: `std/math/ec/field.ml:255`

<a id="constant-constant-std-math-ec-field-prime-const-prime-1-std-math-ec-field-ml-2070488152"></a>
### PRIME

```ml
const PRIME = 1
```


Source: `std/math/ec/field.ml:14`

<a id="function-function-std-math-ec-field-prime-function-prime-modulus-std-math-ec-field-ml-1763739543"></a>
### prime

```ml
function prime(modulus)
```

Create GF(p) for a prime p. The caller supplies a known prime for large p. The constructor checks primality exactly when p fits one bigint limb.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `dynamic` | — | Prime characteristic, given as int or bigint. |


Source: `std/math/ec/field.ml:51`

<a id="function-function-std-math-ec-field-square-function-square-field-value-std-math-ec-field-ml-1591803841"></a>
### square

```ml
function square(field, value)
```

Square a field element.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field containing the element. |
| `value` | `dynamic` | — | Element to square. |


Source: `std/math/ec/field.ml:239`

<a id="function-function-std-math-ec-field-subtract-function-subtract-field-left-right-std-math-ec-field-ml-776054637"></a>
### subtract

```ml
function subtract(field, left, right)
```

Subtract elements of the same field.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field containing both operands. |
| `left` | `dynamic` | — | Minuend. |
| `right` | `dynamic` | — | Subtrahend. |


Source: `std/math/ec/field.ml:183`

<a id="constant-constant-std-math-ec-field-word-const-word-0-std-math-ec-field-ml-1762202015"></a>
### WORD

```ml
const WORD = 0
```


Source: `std/math/ec/field.ml:13`
