# Vectors and matrices in MiniLang

`std.math.vector` and `std.math.matrix` use the same MiniLang source in both
compiler distributions.

```minilang
import std.math.vector as vector;
import std.math.matrix as matrix;

int main(dynamic args) {
    dynamic a = vector.vec3(1, 2, 3);
    dynamic b = vector.vec3(4, 5, 6);
    print(vector.dot(a, b));            // 32
    print(vector.cross(a, b));          // [-3, 6, -3]

    dynamic A = matrix.fromRows([[1, 2, 3], [4, 5, 6]]);
    dynamic B = matrix.fromRows([[7, 8], [9, 10], [11, 12]]);
    dynamic AB = matrix.multiply(A, B);
    print(matrix.row(AB, 1));           // [139, 154]
    dynamic v = matrix.multiplyVector(A, [1.0, 0, 0]); // [1.0, 4.0]
    print(typeof(v[0]));              // float
    return 0;
}
```

## Vectors

Any numeric array is a vector, with `len(v)` giving its dimension. Use
`vec2(x, y)`, `vec3(x, y, z)`, `fromArray(values)` or
`zeros(dimension, floating = false)` to create one.

| Functions | Result |
| --- | --- |
| `add(a, b)`, `subtract(a, b)`, `scale(v, factor)` | Sum, difference or scalar multiple |
| `hadamard(a, b)`, `dot(a, b)` | Entrywise product or scalar product |
| `cross2(a, b)`, `cross(a, b)` | Signed scalar for 2D or right-handed cross product for 3D |
| `normSquared(v)`, `norm(v)`, `normalize(v)` | Squared Euclidean length, Euclidean length or unit vector |
| `distance(a, b)`, `angle(a, b)`, `project(v, axis)` | Euclidean distance, angle in radians or orthogonal projection |

## Matrices

Use `fromRows(rows)` or `fromFlat(rows, columns, values)` to copy entries
into a dense matrix. The flat array is in row-major order. Shapes can be
rectangular and may include zero dimensions. `fromRows([])` creates a 0 × 0
matrix. Use `fromFlat` or `zeros` to specify another empty shape.

Read dimensions from `m.rows` and `m.columns`. Treat matrix fields as read-only.
Indices start at zero. Constructors and operations produce new results.

| Functions | Result |
| --- | --- |
| `zeros(rows, columns, floating = false)`, `identity(n, floating = false)`, `diagonal(v)` | Zero, identity or diagonal matrix |
| `at(m, row, column)`, `row(m, i)`, `column(m, j)`, `toRows(m)` | Single entry or copied arrays |
| `transpose(m)` | Transposed matrix |
| `add(a, b)`, `subtract(a, b)`, `scale(m, factor)`, `hadamard(a, b)` | Componentwise arithmetic |
| `multiply(a, b)` | Matrix product, requiring `a.columns == b.rows` |
| `multiplyVector(m, v)`, `vectorMultiply(v, m)` | Matrix times a column vector or row vector times a matrix |
| `outer(a, b)` | Outer product, with `len(a)` rows and `len(b)` columns |
| `trace(m)`, `determinant(m)` | Trace or determinant of a square matrix |
| `solve(m, v)`, `inverse(m)` | Solution of `m * x = v` or inverse of a square matrix |

## Numeric behavior

- Integer arithmetic stays exact. Products and sums widen internally when
  their intermediate values need extra precision. An integer result outside
  MiniLang's `int` range raises an error.
- A float in either operand promotes ordinary arithmetic to floating point.
  Floating-point arithmetic preserves double precision and the float type
  for integral results.
  `norm`, `normalize`, `distance`, `angle`, `project`, `solve` and
  `inverse` always return floating-point values or entries.
- Integer determinants use fraction-free elimination. Floating-point
  determinants, solves and inverses use LU factorization with partial
  pivoting and are subject to floating-point rounding.
- Shape mismatches, invalid indices and normalization of a zero vector
  raise a catchable error. `solve` and `inverse` raise an error if a pivot
  evaluates to zero.
