// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Finite fields for elliptic-curve arithmetic.

package std.math.ec.field

import std.array as arrays
import std.math.bigint as big
import std.math._bigint_montgomery as mont
import std.math.ec._binary as gf2
import std.math.ec._prime as packed

const FIELD_ERROR = 1752
const WORD = 0
const PRIME = 1
const BINARY = 2
const EXTENSION = 3

/// A read-only finite field and its canonical internal representations of zero and one.
struct Field
  kind
  characteristic
  order
  degree
  context
  base
  zero
  one
end struct

/// @internal
/// Enter limbs into Montgomery form for packed prime arithmetic.
function _encodePrime(context, limbs)
  width = len(context.limbs)
  output = bytes(width * 4 + 4, 0)
  mont.product(output, big._pack(limbs, width), context.squareRadix, context.packed, context.inverse)
  return output
end function

/// @internal
/// Leave Montgomery form and return the canonical limb representation.
function _decodePrime(context, value)
  width = len(context.limbs)
  output = bytes(width * 4 + 4, 0)
  mont.product(output, value, big._pack([1], width), context.packed, context.inverse)
  return big._value(false, big._unpack(output, width))
end function

/// Create GF(p) for a prime p. The caller supplies a known prime for large p.
/// The constructor checks primality exactly when p fits one bigint limb.
/// @param modulus Prime characteristic, given as int or bigint.
function prime(modulus)
  if typeof(modulus) == "int" then modulus = big.fromInt(modulus) end if
  if big.compare(modulus, big.fromInt(2)) < 0 then return error(FIELD_ERROR, "Expected a prime field characteristic") end if
  if len(modulus.limbs) == 1 then
    p = modulus.limbs[0]
    if p != 2 and (p & 1) == 0 then return error(FIELD_ERROR, "Composite field characteristic") end if
    d = 3
    while d <= p div d
      if p % d == 0 then return error(FIELD_ERROR, "Composite field characteristic") end if
      d = d + 2
    end while
    return Field(WORD, modulus, modulus, 1, p, void, 0, 1)
  end if
  if (modulus.limbs[0] & 1) == 0 then return error(FIELD_ERROR, "Composite field characteristic") end if
  context = big.prepareModulus(modulus)
  zero = bytes(len(context.packed) + 4, 0)
  return Field(PRIME, modulus, modulus, 1, context, void, zero, _encodePrime(context, [1]))
end function

/// Create GF(2^m) with an irreducible polynomial encoded as a nonnegative bit mask.
/// @param polynomial Irreducible GF(2^m) polynomial as a nonnegative bit mask.
function binaryField(polynomial)
  if typeof(polynomial) == "int" then polynomial = big.fromInt(polynomial) end if
  context = gf2.prepare(polynomial)
  orderLimbs = array((context.degree div 30) + 1, 0)
  orderLimbs[len(orderLimbs) - 1] = 1 << (context.degree % 30)
  order = big._value(false, orderLimbs)
  zero = gf2.encode(big.fromInt(0), context)
  one = gf2.encode(big.fromInt(1), context)
  return Field(BINARY, big.fromInt(2), order, context.degree, context, void, zero, one)
end function

/// Embed a signed MiniLang integer as a constant in the prime subfield.
/// @param field Target field of any kind.
/// @param value Signed integer constant.
function constant(field, value)
  if field.kind == BINARY then
    if (value & 1) == 0 then return field.zero end if
    return field.one
  end if
  if field.kind == EXTENSION then
    limbs = array(len(field.zero), field.base.zero)
    limbs[0] = constant(field.base, value)
    return limbs
  end if
  return element(field, value)
end function

/// Convert an external integer or coefficient array to a field element.
/// Binary integers encode polynomial bits. Extension coefficients are in ascending degree.
/// @param field Target field.
/// @param value Integer, bigint, or ascending coefficient array.
function element(field, value)
  if field.kind == EXTENSION then
    if typeof(value) != "array" then value = [value] end if
    width = len(field.zero)
    if len(value) > width then return error(FIELD_ERROR, "Too many extension-field coefficients") end if
    output = array(width, field.base.zero)
    i = 0
    while i < len(value)
      output[i] = element(field.base, value[i])
      i = i + 1
    end while
    return output
  end if
  if typeof(value) == "int" then value = big.fromInt(value) end if
  if field.kind == BINARY then return gf2.encode(value, field.context) end if
  canonical = big.mod(value, field.characteristic)
  if len(canonical.limbs) == 0 then return field.zero end if
  if field.kind == WORD then return canonical.limbs[0] end if
  return _encodePrime(field.context, canonical.limbs)
end function

/// Convert a field element back to its external integer or coefficient representation.
/// @param field Field the element belongs to.
/// @param value Element in its internal representation.
function coordinates(field, value)
  if field.kind == WORD then return big.fromInt(value) end if
  if field.kind == PRIME then return _decodePrime(field.context, value) end if
  if field.kind == BINARY then return gf2.decode(value) end if
  result = array(len(value), void)
  for i = 0 to len(value) - 1
    result[i] = coordinates(field.base, value[i])
  end for
  return result
end function

// Test representation compatibility, including the defining polynomial at
// every level of an extension tower. No field conversion is implicit.
/// @internal
/// Compare two fields for representation compatibility.
function _same(left, right)
  if left == right then return true end if
  if left.kind != right.kind or left.degree != right.degree or big.compare(left.characteristic, right.characteristic) != 0 then return false end if
  if left.kind == BINARY then return left.context.polynomial == right.context.polynomial end if
  if left.kind == EXTENSION then return _same(left.base, right.base) and left.context == right.context end if
  return true
end function

/// @internal
/// Combine two extension elements coefficient-wise with add or subtract.
function _coefficients(base, left, right, subtracting)
  output = array(len(left), base.zero)
  for i = 0 to len(left) - 1
    if subtracting then
      output[i] = subtract(base, left[i], right[i])
    else
      output[i] = add(base, left[i], right[i])
    end if
  end for
  return output
end function

/// Add elements of the same field.
/// @param field Field containing both operands.
/// @param left First summand.
/// @param right Second summand.
function add(field, left, right)
  if field.kind == WORD then
    sum = left + right
    if sum >= field.context then return sum - field.context end if
    return sum
  end if
  if field.kind == PRIME then return packed.sum(left, right, field.context.packed) end if
  if field.kind == BINARY then return gf2.add(left, right) end if
  return _coefficients(field.base, left, right, false)
end function

/// Subtract elements of the same field.
/// @param field Field containing both operands.
/// @param left Minuend.
/// @param right Subtrahend.
function subtract(field, left, right)
  if field.kind == WORD then
    difference = left - right
    if difference < 0 then return difference + field.context end if
    return difference
  end if
  if field.kind == PRIME then return packed.difference(left, right, field.context.packed) end if
  if field.kind == BINARY then return gf2.add(left, right) end if
  return _coefficients(field.base, left, right, true)
end function

/// @internal
/// Schoolbook product of two extension elements followed by polynomial reduction.
function _extensionProduct(field, left, right)
  base = field.base
  width = len(left)
  polynomial = field.context
  output = array(2 * width - 1, base.zero)
  for i = 0 to width - 1
    if left[i] == base.zero then continue end if
    for j = 0 to width - 1
      if right[j] == base.zero then continue end if
      output[i + j] = add(base, output[i + j], multiply(base, left[i], right[j]))
    end for
  end for
  // The reducing polynomial is monic. Its leading coefficient is implicit.
  for i = len(output) - 1 to width
    if output[i] == base.zero then continue end if
    for j = 0 to width - 1
      if polynomial[j] == base.zero then continue end if
      at = i - width + j
      output[at] = subtract(base, output[at], multiply(base, output[i], polynomial[j]))
    end for
  end for
  return arrays.slice(output, 0, width)
end function

/// Multiply elements of the same field.
/// @param field Field containing both factors.
/// @param left First factor.
/// @param right Second factor.
function multiply(field, left, right)
  if field.kind == WORD then return (left * right) % field.context end if
  if field.kind == PRIME then
    context = field.context
    output = bytes(len(context.packed) + 4, 0)
    mont.product(output, left, right, context.packed, context.inverse)
    return output
  end if
  if field.kind == BINARY then return gf2.multiply(left, right, field.context) end if
  return _extensionProduct(field, left, right)
end function

/// Square a field element.
/// @param field Field containing the element.
/// @param value Element to square.
function square(field, value)
  if field.kind == WORD then return (value * value) % field.context end if
  if field.kind == PRIME then
    context = field.context
    output = bytes(len(context.packed) + 4, 0)
    mont.square(output, value, context.packed, context.inverse)
    return output
  end if
  if field.kind == BINARY then return gf2.square(value, field.context) end if
  return _extensionProduct(field, value, value)
end function

/// Raise a field element to a nonnegative integer power.
/// @param field Field containing the base.
/// @param value Base element.
/// @param exponent Nonnegative integer exponent, as int or bigint.
function power(field, value, exponent)
  if typeof(exponent) == "int" then exponent = big.fromInt(exponent) end if
  if exponent.negative then return error(FIELD_ERROR, "Expected a nonnegative field exponent") end if
  bits = big.bitLength(exponent)
  if bits == 0 then return field.one end if
  result = value
  i = bits - 2
  while i >= 0
    result = square(field, result)
    if big._bit(exponent.limbs, i) != 0 then result = multiply(field, result, value) end if
    i = i - 1
  end while
  return result
end function

/// Invert a nonzero field element.
/// @param field Field containing the element.
/// @param value Nonzero element to invert.
function inverse(field, value)
  if value == field.zero then return error(FIELD_ERROR, "Cannot invert zero in a field") end if
  if value == field.one then return field.one end if
  if field.kind == BINARY then return gf2.inverse(value, field.context) end if
  if field.kind == EXTENSION then return power(field, value, big.subtract(field.order, big.fromInt(2))) end if
  return element(field, big.modInverse(coordinates(field, value), field.characteristic))
end function

/// @internal
/// Drop trailing zero coefficients from an extension polynomial.
function _polyTrim(base, value)
  width = len(value)
  while width > 0 and value[width - 1] == base.zero
    width = width - 1
  end while
  return arrays.slice(value, 0, width)
end function

/// @internal
/// Remainder of one base-field polynomial modulo another.
function _polyRemainder(base, left, right)
  if len(left) < len(right) then return left end if
  output = arrays.slice(left, 0, len(left))
  leadInverse = inverse(base, right[len(right) - 1])
  for i = len(output) - 1 to len(right) - 1
    if output[i] == base.zero then continue end if
    factor = multiply(base, output[i], leadInverse)
    for j = 0 to len(right) - 1
      at = i - len(right) + 1 + j
      output[at] = subtract(base, output[at], multiply(base, factor, right[j]))
    end for
  end for
  return _polyTrim(base, output)
end function

/// @internal
/// Euclidean coprimality test for two base-field polynomials.
function _polyCoprime(base, left, right)
  while len(right) > 1
    remainder = _polyRemainder(base, left, right)
    left = right
    right = remainder
  end while
  return len(right) == 1
end function

/// Create a finite extension using a monic irreducible polynomial over `base`.
/// Coefficients are ordered from the constant term through the leading one.
/// @param base Subfield the extension is built over.
/// @param coefficients Monic irreducible polynomial, constant term first.
function extension(base, coefficients)
  degree = len(coefficients) - 1
  if degree < 2 then return error(FIELD_ERROR, "Expected an extension polynomial of degree at least two") end if
  poly = array(degree + 1, base.zero)
  for i = 0 to degree
    poly[i] = element(base, coefficients[i])
  end for
  if poly[0] == base.zero or poly[degree] != base.one then
    return error(FIELD_ERROR, "Expected a monic extension polynomial with nonzero constant term")
  end if
  order = big.fromInt(1)
  for i = 1 to degree
    order = big.multiply(order, base.order)
  end for
  zero = array(degree, base.zero)
  one = array(degree, base.zero)
  one[0] = base.one
  field = Field(EXTENSION, base.characteristic, order, base.degree * degree, poly, base, zero, one)
  x = array(degree, base.zero)
  x[1] = base.one
  image = x
  checks = gf2.frobeniusChecks(degree)
  for i = 1 to degree
    image = power(field, image, base.order)
    if checks[i] and not _polyCoprime(base, poly, _polyTrim(base, subtract(field, image, x))) then
      return error(FIELD_ERROR, "Reducible extension polynomial")
    end if
  end for
  if image != x then return error(FIELD_ERROR, "Reducible extension polynomial") end if
  return field
end function
