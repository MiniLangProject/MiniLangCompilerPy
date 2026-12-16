// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Dense real vectors of any dimension, represented as numeric arrays.

package std.math.vector

import std.math as math
import std.math._linear as numbers

/// Validate matching dimensions and report whether a float path is needed.
/// @param left First vector.
/// @param right Second vector.
function _matching(left, right)
  leftFloat = numbers._hasFloat(left)
  rightFloat = numbers._hasFloat(right)
  if len(left) != len(right) then return error(numbers.LINEAR_ERROR, "Vector dimensions must match") end if
  return leftFloat or rightFloat
end function

/// Copy a numeric array, promoting every component to float if any is a float.
/// @param values Numeric components to copy.
function fromArray(values)
  return numbers._copy(values, numbers._hasFloat(values))
end function

/// Build a 2D vector, promoting both components to float when either is one.
/// @param x First component.
/// @param y Second component.
function vec2(x, y)
  return fromArray([x, y])
end function

/// Build a 3D vector, promoting all components to float when any is one.
/// @param x First component.
/// @param y Second component.
/// @param z Third component.
function vec3(x, y, z)
  return fromArray([x, y, z])
end function

/// Create a zero vector of the requested dimension.
/// @param dimension Number of components, zero or more.
/// @param floating Select float components instead of integers.
function zeros(dimension, floating = false)
  if typeof(dimension) != "int" or dimension < 0 then return error(numbers.LINEAR_ERROR, "Invalid vector dimension") end if
  if floating then return array(dimension, 0.0) end if
  return array(dimension, 0)
end function

/// Add two vectors component by component.
/// @param left Left addend.
/// @param right Right addend of the same dimension.
function add(left, right)
  return numbers._combine(left, right, _matching(left, right), "+")
end function

/// Subtract the right vector from the left one component by component.
/// @param left Minuend.
/// @param right Subtrahend of the same dimension.
function subtract(left, right)
  return numbers._combine(left, right, _matching(left, right), "-")
end function

/// Multiply two vectors component by component.
/// @param left Left factor.
/// @param right Right factor of the same dimension.
function hadamard(left, right)
  return numbers._combine(left, right, _matching(left, right), "*")
end function

/// Multiply every component by a scalar.
/// @param values Vector to scale.
/// @param factor Int or float multiplier.
function scale(values, factor)
  floating = numbers._hasFloat(values)
  factorFloat = numbers._isFloat(factor)
  return numbers._scale(values, factor, floating or factorFloat)
end function

/// Inner product of two vectors; integral input keeps an exact int result.
/// @param left Left vector.
/// @param right Right vector of the same dimension.
function dot(left, right)
  floating = _matching(left, right)
  return numbers._dot(left, 0, right, 0, len(left), floating)
end function

/// Signed 2D cross product, equal to the determinant of the two vectors.
/// @param left First 2D vector.
/// @param right Second 2D vector.
function cross2(left, right)
  floating = _matching(left, right)
  if len(left) != 2 then return error(numbers.LINEAR_ERROR, "cross2 requires two 2D vectors") end if
  return numbers._differenceOfProducts(left[0], right[1], left[1], right[0], floating)
end function

/// Right-handed 3D cross product.
/// @param left First 3D vector.
/// @param right Second 3D vector.
function cross(left, right)
  floating = _matching(left, right)
  if len(left) != 3 then return error(numbers.LINEAR_ERROR, "cross requires two 3D vectors") end if
  return [
    numbers._differenceOfProducts(left[1], right[2], left[2], right[1], floating),
    numbers._differenceOfProducts(left[2], right[0], left[0], right[2], floating),
    numbers._differenceOfProducts(left[0], right[1], left[1], right[0], floating)
  ]
end function

/// Squared length of a vector, computed without a square root.
/// @param values Vector to measure.
function normSquared(values)
  floating = numbers._hasFloat(values)
  return numbers._dot(values, 0, values, 0, len(values), floating)
end function

// Scaling keeps the squares within range even for very large or tiny values.
/// Return the largest magnitude and the length of the scaled vector so
/// that squares stay inside the double range.
/// @internal
function _scaledLength(values)
  i = 0
  largest = 0.0
  while i < len(values)
    magnitude = numbers._absFloat(numbers._asFloat(values[i]))
    if magnitude - magnitude != 0.0 then return [magnitude, 1.0] end if
    if magnitude > largest then largest = magnitude end if
    i = i + 1
  end while
  if largest == 0.0 then return [0.0, 0.0] end if
  sum = 0.0
  i = 0
  while i < len(values)
    part = values[i] / largest
    sum = sum + part * part
    i = i + 1
  end while
  return [largest, math.sqrt(sum)]
end function

/// Euclidean length that stays finite for very large and very small vectors.
/// @param values Vector to measure.
function norm(values)
  numbers._hasFloat(values)
  length = _scaledLength(values)
  return numbers._multiplyFloat(length[0], length[1])
end function

/// Unit vector with the same direction, or an error for a zero or non-finite
/// vector.
/// @param values Vector to normalize.
function normalize(values)
  numbers._hasFloat(values)
  length = _scaledLength(values)
  largest = length[0]
  if largest == 0.0 or largest - largest != 0.0 then
    return error(numbers.LINEAR_ERROR, "Normalization requires a finite nonzero vector")
  end if
  result = array(len(values))
  i = 0
  while i < len(values)
    result[i] = toFloat((values[i] / largest) / length[1])
    i = i + 1
  end while
  return result
end function

/// Euclidean distance between two vectors of equal dimension.
/// @param left First point.
/// @param right Second point.
function distance(left, right)
  floating = _matching(left, right)
  count = len(left)
  differences = array(count)
  i = 0
  while i < count
    a = left[i]
    b = right[i]
    if floating and (typeof(a) == "float" or typeof(b) == "float") then
      differences[i] = numbers._subtractFloat(a, b)
    else
      // Subtract before conversion so adjacent large ints keep their distance.
      differences[i] = _floatDifference(a, b)
    end if
    i = i + 1
  end while
  length = _scaledLength(differences)
  return numbers._multiplyFloat(length[0], length[1])
end function

/// Subtract two ints in floating point so adjacent large values keep
/// their gap.
/// @internal
function _floatDifference(left, right)
  if (right > 0 and left < numbers.MIN_INT + right) or (right < 0 and left > numbers.MAX_INT + right) then
    return numbers._subtractFloat(left, right)
  end if
  return toFloat(left - right)
end function

/// Angle between nonzero vectors in radians.
/// @param left First nonzero vector.
/// @param right Second nonzero vector.
function angle(left, right)
  _matching(left, right)
  cosine = numbers._dot(normalize(left), 0, normalize(right), 0, len(left), true)
  if cosine > 1.0 then cosine = 1.0 end if
  if cosine < -1.0 then cosine = -1.0 end if
  return toFloat(math.acos(cosine))
end function

/// Orthogonal projection of values onto a nonzero axis.
/// @param values Vector to project.
/// @param axis Nonzero direction to project onto.
function project(values, axis)
  _matching(values, axis)
  unit = normalize(axis)
  length = numbers._dot(values, 0, unit, 0, len(values), true)
  return numbers._scale(unit, length, true)
end function
