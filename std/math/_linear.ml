// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Shared numeric operations for vectors and matrices.

package std.math._linear

import std.math.bigint as big

#if TARGET_ARCH == "arm64"
/// Keep integral floating results in the float domain on Darwin.
/// @internal
extern function _fma(left as double, right as double, addend as double) from "/usr/lib/libSystem.B.dylib" symbol "fma" returns double
#endif

const LINEAR_ERROR = 1754
const MAX_INT = 1152921504606846975
const MIN_INT = -MAX_INT - 1
const SMALL_FACTOR = 1073741823

/// Type-check one scalar and report whether it is a float.
/// @param value Scalar to inspect.
function _isFloat(value)
  kind = typeof(value)
  if kind != "int" and kind != "float" then return error(LINEAR_ERROR, "Expected an int or float") end if
  return kind == "float"
end function

/// Validate a numeric array and report whether any component is a float.
/// @param values Numeric array to inspect.
function _hasFloat(values)
  if typeof(values) != "array" then return error(LINEAR_ERROR, "Expected an array of numbers") end if
  floating = false
  i = 0
  while i < len(values)
    if _isFloat(values[i]) then floating = true end if
    i = i + 1
  end while
  return floating
end function

/// Promote an int component to float; floats pass through unchanged.
/// @param value Int or float component.
function _asFloat(value)
  if typeof(value) == "int" then return toFloat(value) end if
  return value
end function

// Ordinary MiniLang operators can narrow integral float results to int and
// wrap them into the signed 61-bit range. These operations preserve doubles.
/// Add two scalars as doubles so integral results stay floats.
/// @param left Left addend.
/// @param right Right addend.
function _addFloat(left, right)
  a = _asFloat(left)
  b = _asFloat(right)
#if TARGET_ARCH == "arm64"
  return _fma(a, 1.0, b)
#else
  return asm x64(in a as float, in b as float) returns float
    movsd result, a
    addsd result, b
  end asm
#endif
end function

/// Subtract two scalars as doubles without narrowing the result.
/// @param left Minuend.
/// @param right Subtrahend.
function _subtractFloat(left, right)
  a = _asFloat(left)
  b = _asFloat(right)
#if TARGET_ARCH == "arm64"
  return _fma(b, -1.0, a)
#else
  return asm x64(in a as float, in b as float) returns float
    movsd result, a
    subsd result, b
  end asm
#endif
end function

/// Multiply two scalars as doubles without narrowing the result.
/// @param left Left factor.
/// @param right Right factor.
function _multiplyFloat(left, right)
  a = _asFloat(left)
  b = _asFloat(right)
#if TARGET_ARCH == "arm64"
  return _fma(a, b, 0.0)
#else
  return asm x64(in a as float, in b as float) returns float
    movsd result, a
    mulsd result, b
  end asm
#endif
end function

/// Divide two scalars as doubles.
/// @param a Dividend.
/// @param b Divisor.
function _divideFloat(a, b)
#if TARGET_ARCH == "arm64"
  return toFloat(a / b)
#else
  return asm x64(in a as float, in b as float) returns float
    movsd result, a
    divsd result, b
  end asm
#endif
end function

/// Compute value minus the product of factor and coefficient.
/// @param value Minuend.
/// @param factor First product operand.
/// @param coefficient Second product operand.
function _subtractProductFloat(value, factor, coefficient)
#if TARGET_ARCH == "arm64"
  return _subtractFloat(value, _multiplyFloat(factor, coefficient))
#else
  return asm x64(in value as float, in factor as float, in coefficient as float, scratch product as float) returns float
    movsd product, factor
    mulsd product, coefficient
    movsd result, value
    subsd result, product
  end asm
#endif
end function

/// Absolute value of a double that keeps NaN as NaN.
/// @param value Value to measure.
function _absFloat(value)
  if value < 0.0 then return _subtractFloat(0.0, value) end if
  return value
end function

/// Copy a numeric array, promoting it to float when requested.
/// @param values Source array.
/// @param floating Promote every component to float.
function _copy(values, floating)
  count = len(values)
  result = array(count)
  if floating then
    i = 0
    while i < count
      result[i] = _asFloat(values[i])
      i = i + 1
    end while
  else
    if count > 0 then copyArray(result, 0, values, 0, count) end if
  end if
  return result
end function

/// Convert a bigint back to an int, rejecting values outside the int range.
/// @param value Bigint to convert.
function _narrow(value)
  limbs = value.limbs
  count = len(limbs)
  if count == 0 then return 0 end if
  if count == 1 then
    if value.negative then return -limbs[0] end if
    return limbs[0]
  end if
  if count == 2 then
    magnitude = (limbs[1] << 30) | limbs[0]
    if value.negative then return -magnitude end if
    return magnitude
  end if
  if count == 3 and value.negative and limbs[2] == 1 and limbs[1] == 0 and limbs[0] == 0 then
    return MIN_INT
  end if
  return error(LINEAR_ERROR, "Integer result is outside the MiniLang int range")
end function

/// Report whether a sum stays inside the MiniLang int range.
/// @param left First addend.
/// @param right Second addend.
function _sumFits(left, right)
  if right > 0 then return left <= MAX_INT - right end if
  if right < 0 then return left >= MIN_INT - right end if
  return true
end function

/// Add two ints and reject a result outside the int range.
/// @param left Left addend.
/// @param right Right addend.
function _addInt(left, right)
  if not _sumFits(left, right) then return error(LINEAR_ERROR, "Integer result is outside the MiniLang int range") end if
  return left + right
end function

/// Subtract two ints and reject a result outside the int range.
/// @param left Minuend.
/// @param right Subtrahend.
function _subtractInt(left, right)
  if right > 0 then
    if left < MIN_INT + right then return error(LINEAR_ERROR, "Integer result is outside the MiniLang int range") end if
  end if
  if right < 0 then
    if left > MAX_INT + right then return error(LINEAR_ERROR, "Integer result is outside the MiniLang int range") end if
  end if
  return left - right
end function

/// Report whether both factors are small enough for a native product.
/// @param left Left factor.
/// @param right Right factor.
function _smallProduct(left, right)
  return (left >= -SMALL_FACTOR and left <= SMALL_FACTOR and right >= -SMALL_FACTOR and right <= SMALL_FACTOR) or left == 0 or right == 0
end function

/// Exact product of two ints as a bigint.
/// @param left Left factor.
/// @param right Right factor.
function _wideProduct(left, right)
  return big.multiply(big.fromInt(left), big.fromInt(right))
end function

/// Multiply two ints natively when they are small, otherwise exactly.
/// @param left Left factor.
/// @param right Right factor.
function _multiplyInt(left, right)
  if _smallProduct(left, right) then return left * right end if
  return _narrow(_wideProduct(left, right))
end function

/// Compute a * b - c * d exactly for ints and in doubles for floats.
/// @param a First left factor.
/// @param b Second left factor.
/// @param c First right factor.
/// @param d Second right factor.
/// @param floating Use doubles, so the operands may be floats.
function _differenceOfProducts(a, b, c, d, floating)
  if floating then
    return _subtractProductFloat(_multiplyFloat(a, b), _asFloat(c), _asFloat(d))
  end if
  if _smallProduct(a, b) and _smallProduct(c, d) then
    left = a * b
    right = c * d
    if _sumFits(left, -right) then return left - right end if
  end if
  return _narrow(big.subtract(_wideProduct(a, b), _wideProduct(c, d)))
end function

/// Dot product over a strided range with exact integer accumulation.
/// @param left Left array.
/// @param leftStart First index of the left array.
/// @param right Right array.
/// @param rightStart First index of the right array.
/// @param count Number of terms.
/// @param floating Use doubles instead of exact ints.
/// @param rightStride Step between consecutive right entries.
function _dot(left, leftStart, right, rightStart, count, floating, rightStride = 1)
  i = 0
  j = rightStart
  if floating then
    sum = 0.0
    while i < count
      a = left[leftStart + i]
      b = right[j]
      if typeof(a) == "int" then a = toFloat(a) end if
      if typeof(b) == "int" then b = toFloat(b) end if
#if TARGET_ARCH == "arm64"
      sum = _addFloat(sum, _multiplyFloat(a, b))
#else
      sum = asm x64(in sum as float, in a as float, in b as float, scratch product as float) returns float
        movsd product, a
        mulsd product, b
        movsd result, sum
        addsd result, product
      end asm
#endif
      i = i + 1
      j = j + rightStride
    end while
    return sum
  end if
  total = 0
  while i < count
    a = left[leftStart + i]
    b = right[j]
    if not _smallProduct(a, b) then break end if
    product = a * b
    if not _sumFits(total, product) then break end if
    total = total + product
    i = i + 1
    j = j + rightStride
  end while
  if i == count then return total end if

  // Keep the remaining terms exact even if a later term cancels the overflow.
  wide = big.fromInt(total)
  while i < count
    wide = big.add(wide, _wideProduct(left[leftStart + i], right[j]))
    i = i + 1
    j = j + rightStride
  end while
  return _narrow(wide)
end function

/// Apply a component-wise operation selected by a one-character operator.
/// @param left Left operands.
/// @param right Right operands.
/// @param floating Use doubles instead of exact ints.
/// @param operation One-character operator: "+", "-" or "*".
function _combine(left, right, floating, operation)
  count = len(left)
  result = array(count)
  i = 0
  while i < count
    a = left[i]
    b = right[i]
    if operation == "+" then
      if floating then result[i] = _addFloat(a, b) else result[i] = _addInt(a, b) end if
    else
      if operation == "-" then
        if floating then result[i] = _subtractFloat(a, b) else result[i] = _subtractInt(a, b) end if
      else
        if floating then result[i] = _multiplyFloat(a, b) else result[i] = _multiplyInt(a, b) end if
      end if
    end if
    i = i + 1
  end while
  return result
end function

/// Multiply every component by a scalar in the requested numeric kind.
/// @param values Vector to scale.
/// @param factor Multiplier.
/// @param floating Use doubles instead of exact ints.
function _scale(values, factor, floating)
  count = len(values)
  result = array(count)
  i = 0
  if floating then
    multiplier = _asFloat(factor)
    while i < count
      result[i] = _multiplyFloat(values[i], multiplier)
      i = i + 1
    end while
  else
    while i < count
      result[i] = _multiplyInt(values[i], factor)
      i = i + 1
    end while
  end if
  return result
end function
