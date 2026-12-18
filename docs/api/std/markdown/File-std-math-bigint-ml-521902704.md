# `std/math/bigint.ml`

[Home](README.md) · [Files](Files.md)

Signed integers of arbitrary precision and modular arithmetic.

Package: [`std.math.bigint`](Package-std-math-bigint-95633019.md)

Reachable from entry: **no**

## Imports

- `std/array.ml` as `arrays` → [std/array.ml](File-std-array-ml-1258125823.md)
- `std/bytes.ml` as `bin` → [std/bytes.ml](File-std-bytes-ml-1351945333.md)
- `std/math/_bigint_montgomery.ml` as `montgomery` → [std/math/_bigint_montgomery.ml](File-std-math-bigint-montgomery-ml-641303389.md)
- `std/string.ml` as `strings` → [std/string.ml](File-std-string-ml-1276545685.md)

## Declarations

<a id="function-function-std-math-bigint-add-function-add-left-as-bigint-right-as-bigint-std-math-bigint-ml-1323246010"></a>
### add

```ml
function add(left as BigInt, right as BigInt)
```

Add two signed values.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | First summand. |
| `right` | `BigInt` | — | Second summand. |


Source: `std/math/bigint.ml:376`

- [std.math.bigint.BigInt](Type-std-math-bigint-bigint-347969192.md) — struct
<a id="constant-constant-std-math-bigint-bigint-error-const-bigint-error-1751-std-math-bigint-ml-725491320"></a>
### BIGINT_ERROR

```ml
const BIGINT_ERROR = 1751
```


Source: `std/math/bigint.ml:11`

<a id="function-function-std-math-bigint-bitlength-function-bitlength-value-as-bigint-std-math-bigint-ml-1658759427"></a>
### bitLength

```ml
function bitLength(value as BigInt)
```

Number of significant bits in the magnitude.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Value whose absolute magnitude is measured. |


Source: `std/math/bigint.ml:356`

<a id="constant-constant-std-math-bigint-cancelled-error-const-cancelled-error-1650-std-math-bigint-ml-667518914"></a>
### CANCELLED_ERROR

```ml
const CANCELLED_ERROR = 1650
```


Source: `std/math/bigint.ml:12`

<a id="function-function-std-math-bigint-compare-function-compare-left-as-bigint-right-as-bigint-std-math-bigint-ml-1429861098"></a>
### compare

```ml
function compare(left as BigInt, right as BigInt)
```

Compare two signed values, returning a negative number, zero, or a positive number.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | First operand of the comparison. |
| `right` | `BigInt` | — | Second operand of the comparison. |


Source: `std/math/bigint.ml:363`

<a id="constant-constant-std-math-bigint-decimal-base-const-decimal-base-1000000000-std-math-bigint-ml-566361135"></a>
### DECIMAL_BASE

```ml
const DECIMAL_BASE = 1000000000
```


Source: `std/math/bigint.ml:16`

<a id="function-function-std-math-bigint-divrem-function-divrem-left-as-bigint-right-as-bigint-std-math-bigint-ml-1996949676"></a>
### divRem

```ml
function divRem(left as BigInt, right as BigInt)
```

Return [quotient, remainder], with quotient truncated toward zero.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | Dividend of the division. |
| `right` | `BigInt` | — | Nonzero divisor. |


Source: `std/math/bigint.ml:400`

<a id="function-function-std-math-bigint-fromdecimal-function-fromdecimal-text-as-string-std-math-bigint-ml-565970637"></a>
### fromDecimal

```ml
function fromDecimal(text as string)
```

Parse decimal text with optional surrounding whitespace and sign.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `text` | `string` | — | Decimal digits, optionally signed and padded with whitespace. |


Source: `std/math/bigint.ml:222`

<a id="function-function-std-math-bigint-fromint-function-fromint-value-as-int-std-math-bigint-ml-937367161"></a>
### fromInt

```ml
function fromInt(value as int)
```

Convert an ordinary MiniLang integer.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `int` | — | Native integer to convert, sign included. |


Source: `std/math/bigint.ml:210`

<a id="function-function-std-math-bigint-fromsignedbytesle-function-fromsignedbytesle-input-as-bytes-std-math-bigint-ml-849010690"></a>
### fromSignedBytesLE

```ml
function fromSignedBytesLE(input as bytes)
```

Decode signed little-endian two's complement. Empty input denotes zero.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `input` | `bytes` | — | Two's complement bytes whose top bit selects the sign. |


Source: `std/math/bigint.ml:302`

<a id="function-function-std-math-bigint-fromunsignedbytesle-function-fromunsignedbytesle-input-as-bytes-std-math-bigint-ml-200422588"></a>
### fromUnsignedBytesLE

```ml
function fromUnsignedBytesLE(input as bytes)
```

Decode an unsigned little-endian magnitude. Empty input denotes zero.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `input` | `bytes` | — | Little-endian magnitude bytes, most significant byte last. |


Source: `std/math/bigint.ml:296`

<a id="function-function-std-math-bigint-gcd-function-gcd-left-as-bigint-right-as-bigint-std-math-bigint-ml-283413028"></a>
### gcd

```ml
function gcd(left as BigInt, right as BigInt)
```

Return the nonnegative greatest common divisor.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | First operand of the gcd. |
| `right` | `BigInt` | — | Second operand of the gcd. |


Source: `std/math/bigint.ml:424`

<a id="constant-constant-std-math-bigint-limb-base-const-limb-base-1073741824-std-math-bigint-ml-1895057941"></a>
### LIMB_BASE

```ml
const LIMB_BASE = 1073741824
```


Source: `std/math/bigint.ml:14`

<a id="constant-constant-std-math-bigint-limb-bits-const-limb-bits-30-std-math-bigint-ml-894720457"></a>
### LIMB_BITS

```ml
const LIMB_BITS = 30
```


Source: `std/math/bigint.ml:13`

<a id="constant-constant-std-math-bigint-limb-mask-const-limb-mask-1073741823-std-math-bigint-ml-536044274"></a>
### LIMB_MASK

```ml
const LIMB_MASK = 1073741823
```


Source: `std/math/bigint.ml:15`

<a id="function-function-std-math-bigint-mod-function-mod-value-as-bigint-modulus-as-bigint-std-math-bigint-ml-1493699165"></a>
### mod

```ml
function mod(value as BigInt, modulus as BigInt)
```

Return the canonical residue in [0, modulus) for a positive modulus.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Value to reduce. |
| `modulus` | `BigInt` | — | Positive modulus defining the residue range. |


Source: `std/math/bigint.ml:416`

<a id="function-function-std-math-bigint-modinverse-function-modinverse-value-as-bigint-modulus-as-bigint-std-math-bigint-ml-140003125"></a>
### modInverse

```ml
function modInverse(value as BigInt, modulus as BigInt)
```

Return the canonical multiplicative inverse modulo a positive modulus.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Value to invert; it must be coprime to the modulus. |
| `modulus` | `BigInt` | — | Positive modulus of the inversion. |


Source: `std/math/bigint.ml:438`

<a id="function-function-std-math-bigint-modpow-function-modpow-value-as-bigint-exponent-as-bigint-modulus-as-bigint-cancelled-void-state-void-std-math-bigint-ml-1451034859"></a>
### modPow

```ml
function modPow(value as BigInt, exponent as BigInt, modulus as BigInt, cancelled = void, state = void)
```

Raise a BigInt to a nonnegative power modulo a positive modulus.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Base to raise. |
| `exponent` | `BigInt` | — | Nonnegative exponent. |
| `modulus` | `BigInt` | — | Positive modulus for the reduction. |
| `cancelled` | `dynamic` | <code>void</code> | Optional predicate polled for cancellation; void disables it. |
| `state` | `dynamic` | <code>void</code> | Value handed to cancelled on each poll; unused without cancelled. |


Source: `std/math/bigint.ml:657`

<a id="function-function-std-math-bigint-modpowwithcontext-function-modpowwithcontext-value-as-bigint-exponent-as-bigint-context-as-modulus-cancelled-void-state-void-std-math-bigint-ml-813750041"></a>
### modPowWithContext

```ml
function modPowWithContext(value as BigInt, exponent as BigInt, context as Modulus, cancelled = void, state = void)
```

Raise a BigInt to a nonnegative power using a prepared modulus. An optional cancelled(state) callback is polled during the computation. Exponentiation has data-dependent timing and is intended for general arithmetic.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Base to raise, reduced into the modulus range first. |
| `exponent` | `BigInt` | — | Nonnegative exponent read bit by bit. |
| `context` | `Modulus` | — | Prepared modulus from prepareModulus. |
| `cancelled` | `dynamic` | <code>void</code> | Optional predicate polled for cancellation; void disables it. |
| `state` | `dynamic` | <code>void</code> | Value handed to cancelled on each poll; unused without cancelled. |


Source: `std/math/bigint.ml:637`

- [std.math.bigint.Modulus](Type-std-math-bigint-modulus-381256776.md) — struct
<a id="function-function-std-math-bigint-multiply-function-multiply-left-as-bigint-right-as-bigint-std-math-bigint-ml-1603270864"></a>
### multiply

```ml
function multiply(left as BigInt, right as BigInt)
```

Multiply two signed values.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | First factor. |
| `right` | `BigInt` | — | Second factor. |


Source: `std/math/bigint.ml:393`

<a id="function-function-std-math-bigint-multiplymod-function-multiplymod-left-as-bigint-right-as-bigint-context-as-modulus-std-math-bigint-ml-1864476244"></a>
### multiplyMod

```ml
function multiplyMod(left as BigInt, right as BigInt, context as Modulus)
```

Multiply modulo a prepared positive modulus. The result is canonical.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | First factor, reduced into the modulus range. |
| `right` | `BigInt` | — | Second factor, reduced into the modulus range. |
| `context` | `Modulus` | — | Prepared modulus from prepareModulus. |


Source: `std/math/bigint.ml:501`

<a id="function-function-std-math-bigint-preparemodulus-function-preparemodulus-modulus-as-bigint-std-math-bigint-ml-1694341737"></a>
### prepareModulus

```ml
function prepareModulus(modulus as BigInt)
```

Prepare a positive modulus for repeated multiplication and exponentiation.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `modulus` | `BigInt` | — | Positive modulus; odd moduli additionally receive Montgomery data. |


Source: `std/math/bigint.ml:479`

<a id="function-function-std-math-bigint-subtract-function-subtract-left-as-bigint-right-as-bigint-std-math-bigint-ml-575780432"></a>
### subtract

```ml
function subtract(left as BigInt, right as BigInt)
```

Subtract two signed values.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `BigInt` | — | Minuend. |
| `right` | `BigInt` | — | Subtrahend. |


Source: `std/math/bigint.ml:386`

<a id="function-function-std-math-bigint-todecimal-function-todecimal-value-as-bigint-std-math-bigint-ml-786286137"></a>
### toDecimal

```ml
function toDecimal(value as BigInt)
```

Format a BigInt as a canonical decimal string.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Value to render, prefixed with '-' when negative. |


Source: `std/math/bigint.ml:250`

<a id="function-function-std-math-bigint-tosignedbytesle-function-tosignedbytesle-value-as-bigint-std-math-bigint-ml-2116606199"></a>
### toSignedBytesLE

```ml
function toSignedBytesLE(value as BigInt)
```

Encode a BigInt as minimal signed little-endian two's complement.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Value to encode in two's complement form. |


Source: `std/math/bigint.ml:337`

<a id="function-function-std-math-bigint-tounsignedbytesle-function-tounsignedbytesle-value-as-bigint-std-math-bigint-ml-1791671573"></a>
### toUnsignedBytesLE

```ml
function toUnsignedBytesLE(value as BigInt)
```

Encode a nonnegative BigInt as minimal unsigned little-endian bytes.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `value` | `BigInt` | — | Nonnegative value to encode; a negative input is an error. |


Source: `std/math/bigint.ml:330`
