# `std/math/ec.ml`

[Home](README.md) · [Files](Files.md)

Elliptic-curve group arithmetic over finite fields.

Package: [`std.math.ec`](Package-std-math-ec-2032520160.md)

Reachable from entry: **no**

## Imports

- `std/math/bigint.ml` as `big` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)
- `std/math/ec/field.ml` as `ff` → [std/math/ec/field.ml](File-std-math-ec-field-ml-268487580.md)

## Declarations

<a id="function-function-std-math-ec-add-function-add-left-right-std-math-ec-ml-710431092"></a>
### add

```ml
function add(left, right)
```

Add points on the same curve.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | First summand. |
| `right` | `dynamic` | — | Second summand on the same curve. |


Source: `std/math/ec.ml:409`

<a id="constant-constant-std-math-ec-cancelled-error-const-cancelled-error-1650-std-math-ec-ml-2060751080"></a>
### CANCELLED_ERROR

```ml
const CANCELLED_ERROR = 1650
```


Source: `std/math/ec.ml:10`

<a id="function-function-std-math-ec-coordinates-function-coordinates-point-std-math-ec-ml-2076175955"></a>
### coordinates

```ml
function coordinates(point)
```

Return [x,y] in the curve's declared model. An Edwards point outside the affine chart can be read with weierstrassCoordinates. Other models return void at infinity.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `point` | `dynamic` | — | Point to convert into its declared model. |


Source: `std/math/ec.ml:241`

- [std.math.ec.Curve](Type-std-math-ec-curve-809359197.md) — struct
<a id="function-function-std-math-ec-double-function-double-point-std-math-ec-ml-1124006369"></a>
### double

```ml
function double(point)
```

Double a point using projective formulas that also cover characteristics 2 and 3.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `point` | `dynamic` | — | Point to double. |


Source: `std/math/ec.ml:322`

<a id="constant-constant-std-math-ec-ec-error-const-ec-error-1753-std-math-ec-ml-1218037594"></a>
### EC_ERROR

```ml
const EC_ERROR = 1753
```


Source: `std/math/ec.ml:9`

<a id="constant-constant-std-math-ec-edwards-const-edwards-2-std-math-ec-ml-946208640"></a>
### EDWARDS

```ml
const EDWARDS = 2
```


Source: `std/math/ec.ml:13`

<a id="function-function-std-math-ec-equal-function-equal-left-right-std-math-ec-ml-443181674"></a>
### equal

```ml
function equal(left, right)
```

Compare two points without converting them to affine coordinates.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Point to compare. |
| `right` | `dynamic` | — | Other point on the same curve. |


Source: `std/math/ec.ml:424`

<a id="function-function-std-math-ec-identity-function-identity-curve-std-math-ec-ml-855323152"></a>
### identity

```ml
function identity(curve)
```

Return the neutral point of a curve.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `curve` | `dynamic` | — | Curve whose group identity is built. |


Source: `std/math/ec.ml:143`

<a id="function-function-std-math-ec-isidentity-function-isidentity-point-std-math-ec-ml-1666891525"></a>
### isIdentity

```ml
function isIdentity(point)
```

Report whether a point is the neutral point.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `point` | `dynamic` | — | Point whose Z coordinate is inspected. |


Source: `std/math/ec.ml:149`

<a id="constant-constant-std-math-ec-montgomery-const-montgomery-1-std-math-ec-ml-1685358795"></a>
### MONTGOMERY

```ml
const MONTGOMERY = 1
```


Source: `std/math/ec.ml:12`

<a id="function-function-std-math-ec-montgomery-function-montgomery-field-a-b-1-std-math-ec-ml-1618330912"></a>
### montgomery

```ml
function montgomery(field, a, b = 1)
```

Create B*y² = x³ + A*x² + x over a field of odd characteristic.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field of odd characteristic hosting the curve. |
| `a` | `dynamic` | — | Montgomery coefficient of the x² term. |
| `b` | `dynamic` | <code>1</code> | Montgomery coefficient B of y²; one by default. |


Source: `std/math/ec.ml:119`

<a id="function-function-std-math-ec-multiply-function-multiply-point-scalar-cancelled-void-state-void-std-math-ec-ml-960659043"></a>
### multiply

```ml
function multiply(point, scalar, cancelled = void, state = void)
```

Multiply a point by a signed scalar, optionally polling cancelled(state). The generic group operations use data-dependent timing.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `point` | `dynamic` | — | Base point to scale. |
| `scalar` | `dynamic` | — | Signed multiplier, given as int or bigint. |
| `cancelled` | `dynamic` | <code>void</code> | Optional predicate polled between window steps. |
| `state` | `dynamic` | <code>void</code> | Opaque value passed to the cancelled predicate. |


Source: `std/math/ec.ml:463`

<a id="function-function-std-math-ec-negate-function-negate-point-std-math-ec-ml-1132469637"></a>
### negate

```ml
function negate(point)
```

Negate a point in its group.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `point` | `dynamic` | — | Point to negate. |


Source: `std/math/ec.ml:272`

<a id="function-function-std-math-ec-point-function-point-curve-x-y-std-math-ec-ml-2102141063"></a>
### point

```ml
function point(curve, x, y)
```

Check and create an affine point in the curve's declared model.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `curve` | `dynamic` | — | Curve whose model defines the coordinate system. |
| `x` | `dynamic` | — | Coordinate in the curve's declared model. |
| `y` | `dynamic` | — | Coordinate in the curve's declared model. |


Source: `std/math/ec.ml:189`

- [std.math.ec.Point](Type-std-math-ec-point-238442812.md) — struct
<a id="function-function-std-math-ec-shortweierstrass-function-shortweierstrass-field-a-b-std-math-ec-ml-1290551956"></a>
### shortWeierstrass

```ml
function shortWeierstrass(field, a, b)
```

Create y² = x³ + a*x + b.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field hosting the short-form curve. |
| `a` | `dynamic` | — | Coefficient of x in x³ + a*x + b. |
| `b` | `dynamic` | — | Constant term of the curve equation. |


Source: `std/math/ec.ml:89`

<a id="function-function-std-math-ec-subtract-function-subtract-left-right-std-math-ec-ml-540949022"></a>
### subtract

```ml
function subtract(left, right)
```

Subtract points on the same curve.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Minuend point. |
| `right` | `dynamic` | — | Point to subtract. |


Source: `std/math/ec.ml:417`

<a id="function-function-std-math-ec-twistededwards-function-twistededwards-field-a-d-std-math-ec-ml-696179278"></a>
### twistedEdwards

```ml
function twistedEdwards(field, a, d)
```

Create a*x² + y² = 1 + d*x²*y² over a field of odd characteristic.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Field of odd characteristic hosting the curve. |
| `a` | `dynamic` | — | Nonzero coefficient of x², different from d. |
| `d` | `dynamic` | — | Nonzero coefficient of the x²*y² term. |


Source: `std/math/ec.ml:127`

<a id="constant-constant-std-math-ec-weierstrass-const-weierstrass-0-std-math-ec-ml-1731393162"></a>
### WEIERSTRASS

```ml
const WEIERSTRASS = 0
```


Source: `std/math/ec.ml:11`

<a id="function-function-std-math-ec-weierstrass-function-weierstrass-field-a1-a2-a3-a4-a6-std-math-ec-ml-2135211108"></a>
### weierstrass

```ml
function weierstrass(field, a1, a2, a3, a4, a6)
```

Create y² + a1*x*y + a3*y = x³ + a2*x² + a4*x + a6.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `field` | `dynamic` | — | Finite field the coefficients live in. |
| `a1` | `dynamic` | — | Coefficient of the x*y term. |
| `a2` | `dynamic` | — | Coefficient of the x² term. |
| `a3` | `dynamic` | — | Coefficient of the y term. |
| `a4` | `dynamic` | — | Coefficient of the x term. |
| `a6` | `dynamic` | — | Constant term of the equation. |


Source: `std/math/ec.ml:80`

<a id="function-function-std-math-ec-weierstrasscoordinates-function-weierstrasscoordinates-point-std-math-ec-ml-682759893"></a>
### weierstrassCoordinates

```ml
function weierstrassCoordinates(point)
```

Return [x,y] in the internal Weierstrass model, or void for its point at infinity.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `point` | `dynamic` | — | Point to normalize and read out. |


Source: `std/math/ec.ml:231`

<a id="function-function-std-math-ec-weierstrasspoint-function-weierstrasspoint-curve-x-y-std-math-ec-ml-944011047"></a>
### weierstrassPoint

```ml
function weierstrassPoint(curve, x, y)
```

Check a point in the internal Weierstrass model, including points outside an Edwards affine chart.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `curve` | `dynamic` | — | Curve in its internal Weierstrass model. |
| `x` | `dynamic` | — | Affine x coordinate to validate. |
| `y` | `dynamic` | — | Affine y coordinate to validate. |


Source: `std/math/ec.ml:172`
