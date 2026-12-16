// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Dense real matrices of arbitrary rectangular shape.

package std.math.matrix

import std.math._linear as numbers
import std.math.bigint as big

/// Row-major matrix. Treat the fields and backing array as read-only.
struct Matrix
  rows
  columns
  values
  floating
end struct

/// Validate the dimensions and return the row-major element count.
/// @internal
function _size(rows, columns)
  if typeof(rows) != "int" or typeof(columns) != "int" or rows < 0 or columns < 0 then
    return error(numbers.LINEAR_ERROR, "Invalid matrix dimensions")
  end if
  if rows != 0 and columns > numbers.MAX_INT div rows then
    return error(numbers.LINEAR_ERROR, "Matrix dimensions are too large")
  end if
  return rows * columns
end function

/// Zero literal that matches the numeric kind of a matrix.
/// @internal
function _zero(floating)
  if floating then return 0.0 end if
  return 0
end function

/// Copy a flat array in row-major order.
/// @param rows Number of rows.
/// @param columns Number of columns.
/// @param values Row-major entries.
function fromFlat(rows, columns, values)
  size = _size(rows, columns)
  floating = numbers._hasFloat(values)
  if len(values) != size then return error(numbers.LINEAR_ERROR, "Wrong number of matrix entries") end if
  return Matrix(rows, columns, numbers._copy(values, floating), floating)
end function

/// Copy a rectangular array of rows.
/// @param rows Rectangular array of numeric rows.
function fromRows(rows)
  if typeof(rows) != "array" then return error(numbers.LINEAR_ERROR, "Expected an array of rows") end if
  height = len(rows)
  if height == 0 then return Matrix(0, 0, array(0), false) end if
  if typeof(rows[0]) != "array" then return error(numbers.LINEAR_ERROR, "Expected a numeric matrix row") end if
  width = len(rows[0])
  values = array(_size(height, width))
  floating = false
  i = 0
  while i < height
    entries = rows[i]
    if numbers._hasFloat(entries) then floating = true end if
    if len(entries) != width then return error(numbers.LINEAR_ERROR, "Matrix rows must have the same length") end if
    if width > 0 then copyArray(values, i * width, entries, 0, width) end if
    i = i + 1
  end while
  if floating then
    i = 0
    while i < len(values)
      values[i] = numbers._asFloat(values[i])
      i = i + 1
    end while
  end if
  return Matrix(height, width, values, floating)
end function

/// Create a matrix filled with zeroes.
/// @param rows Number of rows.
/// @param columns Number of columns.
/// @param floating Select float entries instead of integers.
function zeros(rows, columns, floating = false)
  return Matrix(rows, columns, array(_size(rows, columns), _zero(floating)), floating)
end function

/// Create the square identity matrix of the requested dimension.
/// @param dimension Number of rows and columns.
/// @param floating Select float entries instead of integers.
function identity(dimension, floating = false)
  result = zeros(dimension, dimension, floating)
  one = 1
  if floating then one = 1.0 end if
  i = 0
  while i < dimension
    result.values[i * dimension + i] = one
    i = i + 1
  end while
  return result
end function

/// Create a square matrix with the given values on its main diagonal.
/// @param values Diagonal entries from the top left.
function diagonal(values)
  floating = numbers._hasFloat(values)
  count = len(values)
  result = zeros(count, count, floating)
  i = 0
  while i < count
    value = values[i]
    if floating then value = numbers._asFloat(value) end if
    result.values[i * count + i] = value
    i = i + 1
  end while
  return result
end function

/// Reject a row or column index outside the matrix.
/// @internal
function _index(index, count)
  if typeof(index) != "int" or index < 0 or index >= count then
    return error(numbers.LINEAR_ERROR, "Matrix index is out of bounds")
  end if
end function

/// Read the entry in row r and column c.
/// @param m Source matrix.
/// @param r Zero-based row index.
/// @param c Zero-based column index.
function at(m as Matrix, r, c)
  _index(r, m.rows)
  _index(c, m.columns)
  return m.values[r * m.columns + c]
end function

/// Copy one row into a fresh numeric array.
/// @param m Source matrix.
/// @param r Zero-based row index.
function row(m as Matrix, r)
  _index(r, m.rows)
  result = array(m.columns)
  if m.columns > 0 then copyArray(result, 0, m.values, r * m.columns, m.columns) end if
  return result
end function

/// Copy one column into a fresh numeric array.
/// @param m Source matrix.
/// @param c Zero-based column index.
function column(m as Matrix, c)
  _index(c, m.columns)
  result = array(m.rows)
  i = 0
  while i < m.rows
    result[i] = m.values[i * m.columns + c]
    i = i + 1
  end while
  return result
end function

/// Copy the matrix into an array of row arrays.
/// @param m Source matrix.
function toRows(m as Matrix)
  result = array(m.rows)
  i = 0
  while i < m.rows
    result[i] = row(m, i)
    i = i + 1
  end while
  return result
end function

/// Swap rows and columns and keep the numeric kind.
/// @param m Source matrix.
function transpose(m as Matrix)
  height = m.rows
  width = m.columns
  source = m.values
  values = array(len(source))
  if len(source) == 0 then return Matrix(width, height, values, m.floating) end if
  r = 0
  while r < height
    c = 0
    while c < width
      values[c * height + r] = source[r * width + c]
      c = c + 1
    end while
    r = r + 1
  end while
  return Matrix(width, height, values, m.floating)
end function

/// Apply a component-wise operation to two equally shaped matrices.
/// @internal
function _elementwise(left as Matrix, right as Matrix, operation)
  if left.rows != right.rows or left.columns != right.columns then
    return error(numbers.LINEAR_ERROR, "Matrix dimensions must match")
  end if
  floating = left.floating or right.floating
  return Matrix(left.rows, left.columns, numbers._combine(left.values, right.values, floating, operation), floating)
end function

/// Add two equally shaped matrices entry by entry.
/// @param left Left addend.
/// @param right Right addend with the same shape.
function add(left as Matrix, right as Matrix)
  return _elementwise(left, right, "+")
end function

/// Subtract the right matrix from the left one entry by entry.
/// @param left Minuend.
/// @param right Subtrahend with the same shape.
function subtract(left as Matrix, right as Matrix)
  return _elementwise(left, right, "-")
end function

/// Multiply two equally shaped matrices entry by entry.
/// @param left Left factor.
/// @param right Right factor with the same shape.
function hadamard(left as Matrix, right as Matrix)
  return _elementwise(left, right, "*")
end function

/// Multiply every entry by a scalar.
/// @param m Matrix to scale.
/// @param factor Int or float multiplier.
function scale(m as Matrix, factor)
  floating = numbers._isFloat(factor) or m.floating
  return Matrix(m.rows, m.columns, numbers._scale(m.values, factor, floating), floating)
end function

/// Multiply two matrices into a row-major product.
/// @param left Left factor.
/// @param right Right factor whose rows match the left columns.
function multiply(left as Matrix, right as Matrix)
  if left.columns != right.rows then return error(numbers.LINEAR_ERROR, "Matrix inner dimensions must match") end if
  height = left.rows
  width = right.columns
  shared = left.columns
  floating = left.floating or right.floating
  size = _size(height, width)
  if size == 0 or shared == 0 then return zeros(height, width, floating) end if
  values = array(size)
  // Both dot-product operands are contiguous after transposing the right matrix.
  rhs = transpose(right).values
  lhs = left.values
  r = 0
  while r < height
    c = 0
    while c < width
      values[r * width + c] = numbers._dot(lhs, r * shared, rhs, c * shared, shared, floating)
      c = c + 1
    end while
    r = r + 1
  end while
  return Matrix(height, width, values, floating)
end function

/// Compute m * v with v treated as a column vector.
/// @param m Matrix factor.
/// @param v Column vector whose length matches the matrix columns.
function multiplyVector(m as Matrix, v)
  floating = numbers._hasFloat(v) or m.floating
  if m.columns != len(v) then return error(numbers.LINEAR_ERROR, "Matrix and vector dimensions must match") end if
  result = array(m.rows)
  i = 0
  while i < m.rows
    result[i] = numbers._dot(m.values, i * m.columns, v, 0, m.columns, floating)
    i = i + 1
  end while
  return result
end function

/// Compute v * m with v treated as a row vector.
/// @param v Row vector whose length matches the matrix rows.
/// @param m Matrix factor.
function vectorMultiply(v, m as Matrix)
  floating = numbers._hasFloat(v) or m.floating
  if len(v) != m.rows then return error(numbers.LINEAR_ERROR, "Matrix and vector dimensions must match") end if
  result = array(m.columns)
  c = 0
  while c < m.columns
    result[c] = numbers._dot(v, 0, m.values, c, m.rows, floating, m.columns)
    c = c + 1
  end while
  return result
end function

/// Outer product left * right^T, including rectangular results.
/// @param left Entries of the left column.
/// @param right Entries of the right row.
function outer(left, right)
  leftFloat = numbers._hasFloat(left)
  rightFloat = numbers._hasFloat(right)
  height = len(left)
  width = len(right)
  floating = leftFloat or rightFloat
  values = array(_size(height, width))
  r = 0
  while r < height and width > 0
    factor = left[r]
    c = 0
    while c < width
      index = r * width + c
      if floating then
        values[index] = numbers._multiplyFloat(factor, right[c])
      else
        values[index] = numbers._multiplyInt(factor, right[c])
      end if
      c = c + 1
    end while
    r = r + 1
  end while
  return Matrix(height, width, values, floating)
end function

/// Return the dimension of a square matrix or raise an error.
/// @internal
function _square(m as Matrix)
  if m.rows != m.columns then return error(numbers.LINEAR_ERROR, "Expected a square matrix") end if
  return m.rows
end function

/// Sum of the main diagonal entries of a square matrix.
/// @param m Square matrix.
function trace(m as Matrix)
  dimension = _square(m)
  values = array(dimension)
  i = 0
  while i < dimension
    values[i] = m.values[i * dimension + i]
    i = i + 1
  end while
  return numbers._dot(values, 0, array(dimension, 1), 0, dimension, m.floating)
end function

/// Exchange two rows of a flat row-major matrix.
/// @internal
function _swapRows(values, width, first, second)
  a = first * width
  b = second * width
  i = 0
  while i < width
    entry = values[a + i]
    values[a + i] = values[b + i]
    values[b + i] = entry
    i = i + 1
  end while
end function

/// Exact Bareiss determinant of an integer matrix.
/// @internal
function _integerDeterminant(values, dimension)
  if dimension == 0 then return 1 end if
  if dimension == 1 then return values[0] end if
  if dimension == 2 then return numbers._differenceOfProducts(values[0], values[3], values[1], values[2], false) end if

  // Bareiss elimination keeps each division exact, even with row pivoting.
  entries = array(len(values))
  i = 0
  while i < len(values)
    entries[i] = big.fromInt(values[i])
    i = i + 1
  end while
  zero = big.fromInt(0)
  previous = big.fromInt(1)
  negate = false
  k = 0
  while k < dimension - 1
    p = k
    while p < dimension and len(entries[p * dimension + k].limbs) == 0
      p = p + 1
    end while
    if p == dimension then return 0 end if
    if p != k then
      _swapRows(entries, dimension, p, k)
      negate = not negate
    end if
    pivot = entries[k * dimension + k]
    r = k + 1
    while r < dimension
      c = k + 1
      while c < dimension
        numerator = big.subtract(big.multiply(entries[r * dimension + c], pivot),
          big.multiply(entries[r * dimension + k], entries[k * dimension + c]))
        if k != 0 then numerator = big.divRem(numerator, previous)[0] end if
        entries[r * dimension + c] = numerator
        c = c + 1
      end while
      r = r + 1
    end while
    previous = pivot
    k = k + 1
  end while
  determinant = entries[len(entries) - 1]
  if negate then determinant = big.subtract(zero, determinant) end if
  return numbers._narrow(determinant)
end function

/// LU factorization with the row permutation and the sign of that permutation.
struct LU
  values
  permutation
  sign
end struct

// Gaussian elimination with partial pivoting. Keep L below the diagonal and
// U on and above it so multiple right-hand sides can reuse one factorization.
/// Factor a square matrix into LU form with partial pivoting and record the
/// permutation together with its sign.
/// @internal
function _factor(m as Matrix, dimension)
  source = m.values
  entries = numbers._copy(source, true)
  i = 0
  while i < len(entries)
    if entries[i] - entries[i] != 0.0 then return error(numbers.LINEAR_ERROR, "Matrix entries must be finite") end if
    i = i + 1
  end while
  permutation = array(dimension)
  i = 0
  while i < dimension
    permutation[i] = i
    i = i + 1
  end while
  sign = 1
  k = 0
  while k < dimension
    p = k
    largest = numbers._absFloat(entries[k * dimension + k])
    r = k + 1
    while r < dimension
      magnitude = numbers._absFloat(entries[r * dimension + k])
      if magnitude > largest then
        largest = magnitude
        p = r
      end if
      r = r + 1
    end while
    if largest == 0.0 then return LU(entries, permutation, 0) end if
    if p != k then
      _swapRows(entries, dimension, p, k)
      entry = permutation[p]
      permutation[p] = permutation[k]
      permutation[k] = entry
      sign = -sign
    end if
    pivotStart = k * dimension
    pivot = entries[pivotStart + k]
    r = k + 1
    while r < dimension
      start = r * dimension
      ratio = numbers._divideFloat(entries[start + k], pivot)
      entries[start + k] = ratio
      if ratio != 0.0 then
        c = k + 1
        while c < dimension
          entries[start + c] = numbers._subtractProductFloat(entries[start + c], ratio, entries[pivotStart + c])
          c = c + 1
        end while
      end if
      r = r + 1
    end while
    k = k + 1
  end while
  return LU(entries, permutation, sign)
end function

/// Determinant of a square matrix; integer input stays exact.
/// @param m Square matrix.
function determinant(m as Matrix)
  dimension = _square(m)
  if not m.floating then return _integerDeterminant(m.values, dimension) end if
  factors = _factor(m, dimension)
  if factors.sign == 0 then return 0.0 end if
  result = toFloat(factors.sign)
  i = 0
  while i < dimension
    result = numbers._multiplyFloat(result, factors.values[i * dimension + i])
    i = i + 1
  end while
  return result
end function

// The right-hand side is already in the pivoted row order. Overwrite it with
// the forward and then the backward substitution result.
/// Solve the factored system for one pivoted right-hand side in place.
/// @internal
function _substitute(factors as LU, values)
  dimension = len(values)
  entries = factors.values
  r = 0
  while r < dimension
    value = values[r]
    start = r * dimension
    c = 0
    while c < r
      value = numbers._subtractProductFloat(value, entries[start + c], values[c])
      c = c + 1
    end while
    values[r] = value
    r = r + 1
  end while
  r = dimension - 1
  while r >= 0
    value = values[r]
    start = r * dimension
    c = r + 1
    while c < dimension
      value = numbers._subtractProductFloat(value, entries[start + c], values[c])
      c = c + 1
    end while
    values[r] = numbers._divideFloat(value, entries[start + r])
    r = r - 1
  end while
end function

/// Solve m * x = v in floating point.
/// @param m Square matrix of the system.
/// @param v Right-hand side with the matrix dimension.
function solve(m as Matrix, v)
  dimension = _square(m)
  numbers._hasFloat(v)
  if len(v) != dimension then return error(numbers.LINEAR_ERROR, "Matrix and vector dimensions must match") end if
  factors = _factor(m, dimension)
  if factors.sign == 0 then return error(numbers.LINEAR_ERROR, "Singular matrix") end if
  values = array(dimension)
  i = 0
  while i < dimension
    values[i] = numbers._asFloat(v[factors.permutation[i]])
    if values[i] - values[i] != 0.0 then return error(numbers.LINEAR_ERROR, "Right-hand side must be finite") end if
    i = i + 1
  end while
  _substitute(factors, values)
  return values
end function

/// Inverse of a nonsingular square matrix, computed through its LU factors.
/// @param m Square matrix.
function inverse(m as Matrix)
  dimension = _square(m)
  factors = _factor(m, dimension)
  if factors.sign == 0 then return error(numbers.LINEAR_ERROR, "Singular matrix") end if
  values = array(len(m.values))
  rhs = array(dimension)
  c = 0
  while c < dimension
    r = 0
    while r < dimension
      rhs[r] = 0.0
      if factors.permutation[r] == c then rhs[r] = 1.0 end if
      r = r + 1
    end while
    _substitute(factors, rhs)
    r = 0
    while r < dimension
      values[r * dimension + c] = rhs[r]
      r = r + 1
    end while
    c = c + 1
  end while
  return Matrix(dimension, dimension, values, true)
end function
