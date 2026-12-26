# `std/math/matrix.ml`

[Home](README.md) · [Files](Files.md)

Dense real matrices of arbitrary rectangular shape.

Package: [`std.math.matrix`](Package-std-math-matrix-1890070285.md)

Reachable from entry: **no**

## Imports

- `std/math/_linear.ml` as `numbers` → [std/math/_linear.ml](File-std-math-linear-ml-2042170813.md)
- `std/math/bigint.ml` as `big` → [std/math/bigint.ml](File-std-math-bigint-ml-521902704.md)

## Declarations

<a id="function-function-std-math-matrix-add-function-add-left-as-matrix-right-as-matrix-std-math-matrix-ml-1594413410"></a>
### add

```ml
function add(left as Matrix, right as Matrix)
```

Add two equally shaped matrices entry by entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `Matrix` | — | Left addend. |
| `right` | `Matrix` | — | Right addend with the same shape. |


Source: `std/math/matrix.ml:201`

<a id="function-function-std-math-matrix-at-function-at-m-as-matrix-r-c-std-math-matrix-ml-323777822"></a>
### at

```ml
function at(m as Matrix, r, c)
```

Read the entry in row r and column c.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Source matrix. |
| `r` | `dynamic` | — | Zero-based row index. |
| `c` | `dynamic` | — | Zero-based column index. |


Source: `std/math/matrix.ml:126`

<a id="function-function-std-math-matrix-column-function-column-m-as-matrix-c-std-math-matrix-ml-1450263806"></a>
### column

```ml
function column(m as Matrix, c)
```

Copy one column into a fresh numeric array.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Source matrix. |
| `c` | `dynamic` | — | Zero-based column index. |


Source: `std/math/matrix.ml:145`

<a id="function-function-std-math-matrix-determinant-function-determinant-m-as-matrix-std-math-matrix-ml-2052398659"></a>
### determinant

```ml
function determinant(m as Matrix)
```

Determinant of a square matrix; integer input stays exact.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Square matrix. |


Source: `std/math/matrix.ml:466`

<a id="function-function-std-math-matrix-diagonal-function-diagonal-values-std-math-matrix-ml-1209006203"></a>
### diagonal

```ml
function diagonal(values)
```

Create a square matrix with the given values on its main diagonal.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `values` | `dynamic` | — | Diagonal entries from the top left. |


Source: `std/math/matrix.ml:100`

<a id="function-function-std-math-matrix-fromflat-function-fromflat-rows-columns-values-std-math-matrix-ml-1955638721"></a>
### fromFlat

```ml
function fromFlat(rows, columns, values)
```

Copy a flat array in row-major order.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `rows` | `dynamic` | — | Number of rows. |
| `columns` | `dynamic` | — | Number of columns. |
| `values` | `dynamic` | — | Row-major entries. |


Source: `std/math/matrix.ml:40`

<a id="function-function-std-math-matrix-fromrows-function-fromrows-rows-std-math-matrix-ml-697717700"></a>
### fromRows

```ml
function fromRows(rows)
```

Copy a rectangular array of rows.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `rows` | `dynamic` | — | Rectangular array of numeric rows. |


Source: `std/math/matrix.ml:49`

<a id="function-function-std-math-matrix-hadamard-function-hadamard-left-as-matrix-right-as-matrix-std-math-matrix-ml-1858343500"></a>
### hadamard

```ml
function hadamard(left as Matrix, right as Matrix)
```

Multiply two equally shaped matrices entry by entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `Matrix` | — | Left factor. |
| `right` | `Matrix` | — | Right factor with the same shape. |


Source: `std/math/matrix.ml:215`

<a id="function-function-std-math-matrix-identity-function-identity-dimension-floating-false-std-math-matrix-ml-482019241"></a>
### identity

```ml
function identity(dimension, floating = false)
```

Create the square identity matrix of the requested dimension.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `dimension` | `dynamic` | — | Number of rows and columns. |
| `floating` | `dynamic` | <code>false</code> | Select float entries instead of integers. |


Source: `std/math/matrix.ml:86`

<a id="function-function-std-math-matrix-inverse-function-inverse-m-as-matrix-std-math-matrix-ml-611327505"></a>
### inverse

```ml
function inverse(m as Matrix)
```

Inverse of a nonsingular square matrix, computed through its LU factors.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Square matrix. |


Source: `std/math/matrix.ml:535`

- [std.math.matrix.LU](Type-std-math-matrix-lu-557950318.md) — struct
- [std.math.matrix.Matrix](Type-std-math-matrix-matrix-1174809664.md) — struct
<a id="function-function-std-math-matrix-multiply-function-multiply-left-as-matrix-right-as-matrix-std-math-matrix-ml-480567736"></a>
### multiply

```ml
function multiply(left as Matrix, right as Matrix)
```

Multiply two matrices into a row-major product.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `Matrix` | — | Left factor. |
| `right` | `Matrix` | — | Right factor whose rows match the left columns. |


Source: `std/math/matrix.ml:230`

<a id="function-function-std-math-matrix-multiplyvector-function-multiplyvector-m-as-matrix-v-std-math-matrix-ml-1199916017"></a>
### multiplyVector

```ml
function multiplyVector(m as Matrix, v)
```

Compute m * v with v treated as a column vector.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Matrix factor. |
| `v` | `dynamic` | — | Column vector whose length matches the matrix columns. |


Source: `std/math/matrix.ml:257`

<a id="function-function-std-math-matrix-outer-function-outer-left-right-std-math-matrix-ml-1265379216"></a>
### outer

```ml
function outer(left, right)
```

Outer product left * right^T, including rectangular results.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `dynamic` | — | Entries of the left column. |
| `right` | `dynamic` | — | Entries of the right row. |


Source: `std/math/matrix.ml:287`

<a id="function-function-std-math-matrix-row-function-row-m-as-matrix-r-std-math-matrix-ml-1813821245"></a>
### row

```ml
function row(m as Matrix, r)
```

Copy one row into a fresh numeric array.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Source matrix. |
| `r` | `dynamic` | — | Zero-based row index. |


Source: `std/math/matrix.ml:135`

<a id="function-function-std-math-matrix-scale-function-scale-m-as-matrix-factor-std-math-matrix-ml-447375442"></a>
### scale

```ml
function scale(m as Matrix, factor)
```

Multiply every entry by a scalar.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Matrix to scale. |
| `factor` | `dynamic` | — | Int or float multiplier. |


Source: `std/math/matrix.ml:222`

<a id="function-function-std-math-matrix-solve-function-solve-m-as-matrix-v-std-math-matrix-ml-1486155155"></a>
### solve

```ml
function solve(m as Matrix, v)
```

Solve m * x = v in floating point.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Square matrix of the system. |
| `v` | `dynamic` | — | Right-hand side with the matrix dimension. |


Source: `std/math/matrix.ml:516`

<a id="function-function-std-math-matrix-subtract-function-subtract-left-as-matrix-right-as-matrix-std-math-matrix-ml-1744918504"></a>
### subtract

```ml
function subtract(left as Matrix, right as Matrix)
```

Subtract the right matrix from the left one entry by entry.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `left` | `Matrix` | — | Minuend. |
| `right` | `Matrix` | — | Subtrahend with the same shape. |


Source: `std/math/matrix.ml:208`

<a id="function-function-std-math-matrix-torows-function-torows-m-as-matrix-std-math-matrix-ml-1881016129"></a>
### toRows

```ml
function toRows(m as Matrix)
```

Copy the matrix into an array of row arrays.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Source matrix. |


Source: `std/math/matrix.ml:158`

<a id="function-function-std-math-matrix-trace-function-trace-m-as-matrix-std-math-matrix-ml-631732999"></a>
### trace

```ml
function trace(m as Matrix)
```

Sum of the main diagonal entries of a square matrix.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Square matrix. |


Source: `std/math/matrix.ml:321`

<a id="function-function-std-math-matrix-transpose-function-transpose-m-as-matrix-std-math-matrix-ml-1335748479"></a>
### transpose

```ml
function transpose(m as Matrix)
```

Swap rows and columns and keep the numeric kind.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `m` | `Matrix` | — | Source matrix. |


Source: `std/math/matrix.ml:170`

<a id="function-function-std-math-matrix-vectormultiply-function-vectormultiply-v-m-as-matrix-std-math-matrix-ml-1337235569"></a>
### vectorMultiply

```ml
function vectorMultiply(v, m as Matrix)
```

Compute v * m with v treated as a row vector.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `v` | `dynamic` | — | Row vector whose length matches the matrix rows. |
| `m` | `Matrix` | — | Matrix factor. |


Source: `std/math/matrix.ml:272`

<a id="function-function-std-math-matrix-zeros-function-zeros-rows-columns-floating-false-std-math-matrix-ml-1921429619"></a>
### zeros

```ml
function zeros(rows, columns, floating = false)
```

Create a matrix filled with zeroes.

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `rows` | `dynamic` | — | Number of rows. |
| `columns` | `dynamic` | — | Number of columns. |
| `floating` | `dynamic` | <code>false</code> | Select float entries instead of integers. |


Source: `std/math/matrix.ml:79`
