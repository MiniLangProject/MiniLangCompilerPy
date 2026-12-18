// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Polynomial arithmetic over GF(2), packed into 30-bit limbs.

package std.math.ec._binary

import std.math.bigint as big

const MASK = 1073741823
const ERROR = 1752

/// @internal
/// Precomputed reduction context for one GF(2^m) arithmetic.
struct Reduction
  degree
  width
  polynomial
  terms
end struct

/// @internal
/// Index of the highest set polynomial bit, or -1 for zero.
function _degree(value)
  i = len(value) - 1
  while i >= 0
    if value[i] != 0 then return i * 30 + big._bitLength([value[i]]) - 1 end if
    i = i - 1
  end while
  return -1
end function

/// @internal
/// Flip a single polynomial bit inside a limb array in place.
function _xorAt(value, bit)
  at = bit div 30
  value[at] = value[at] ^ (1 << (bit % 30))
end function

/// @internal
/// XOR a limb array into output shifted by a bit count.
function _xorShift(output, value, count, bits)
  start = bits div 30
  shift = bits % 30
  carry = 0
  i = 0
  while i < count and start + i < len(output)
    word = (value[i] << shift) | carry
    output[start + i] = output[start + i] ^ (word & MASK)
    carry = word >> 30
    i = i + 1
  end while
  if carry != 0 and start + i < len(output) then output[start + i] = output[start + i] ^ carry end if
end function

/// @internal
/// Return a zero-padded copy of the limbs at the given width.
function _copy(value, width)
  output = array(width, 0)
  _xorShift(output, value, len(value), 0)
  return output
end function

/// @internal
/// Reduce limbs below the field degree using the precomputed terms.
function _reduce(value, context)
  bit = _degree(value)
  while bit >= context.degree
    if big._bit(value, bit) != 0 then
      shift = bit - context.degree
      if len(context.terms) <= len(context.polynomial) * 2 then
        for i = 0 to len(context.terms) - 1
          _xorAt(value, shift + context.terms[i])
        end for
      else
        _xorShift(value, context.polynomial, len(context.polynomial), shift)
      end if
    end if
    bit = bit - 1
  end while
  return _copy(value, context.width)
end function

/// @internal
/// Coefficient-wise XOR of two packed binary polynomials.
function add(left, right)
  output = array(len(left), 0)
  for i = 0 to len(left) - 1
    output[i] = left[i] ^ right[i]
  end for
  return output
end function

/// @internal
/// Spread the bits of one limb apart for fast carryless squaring.
function _interleave(word)
  word = (word | (word << 8)) & 0x00ff00ff
  word = (word | (word << 4)) & 0x0f0f0f0f
  word = (word | (word << 2)) & 0x33333333
  return (word | (word << 1)) & 0x55555555
end function

/// @internal
/// Square a binary field element modulo the reduction polynomial.
function square(value, context)
  limbs = array(context.width * 2, 0)
  for i = 0 to context.width - 1
    limbs[2 * i] = _interleave(value[i] & 32767)
    limbs[2 * i + 1] = _interleave(value[i] >> 15)
  end for
  return _reduce(limbs, context)
end function

/// @internal
/// Carryless product of two elements, reduced modulo the polynomial.
function multiply(left, right, context)
  // Four-bit carryless comb. Each table row is a polynomial multiple of
  // left, built using XOR shifts without a division or an allocation per bit.
  width = context.width
  table = array(16, void)
  table[0] = array(width + 1, 0)
  for i = 1 to 15
    row = void
    if (i & 1) == 0 then
      row = array(width + 1, 0)
      _xorShift(row, table[i >> 1], width + 1, 1)
    else
      row = _copy(table[i - 1], width + 1)
      _xorShift(row, left, width, 0)
    end if
    table[i] = row
  end for
  limbs = array(width * 2 + 1, 0)
  for i = 0 to width - 1
    word = right[i]
    shift = i * 30
    while word != 0
      digit = word & 15
      if digit != 0 then _xorShift(limbs, table[digit], width + 1, shift) end if
      word = word >> 4
      shift = shift + 4
    end while
  end for
  return _reduce(limbs, context)
end function

/// @internal
/// Binary extended-GCD inverse of a nonzero element.
function inverse(value, context)
  width = context.width * 2 + 2
  u = _copy(value, width)
  v = _copy(context.polynomial, width)
  g = array(width, 0)
  h = array(width, 0)
  g[0] = 1
  du = _degree(u)
  dv = context.degree
  while du > 0
    if dv < 0 then return error(ERROR, "Binary field element is not invertible") end if
    if du < dv then
      previous = u
      u = v
      v = previous
      previous = g
      g = h
      h = previous
      previous = du
      du = dv
      dv = previous
    end if
    shift = du - dv
    _xorShift(u, v, (dv div 30) + 1, shift)
    _xorShift(g, h, (_degree(h) div 30) + 1, shift)
    du = _degree(u)
  end while
  if du != 0 then return error(ERROR, "Binary field element is not invertible") end if
  return _reduce(g, context)
end function

/// @internal
/// Polynomial GCD test for coprimality at the given limb width.
function _coprime(left, right, width)
  u = _copy(left, width)
  v = _copy(right, width)
  du = _degree(u)
  dv = _degree(v)
  while du > 0 and dv > 0
    if du < dv then
      previous = u
      u = v
      v = previous
      previous = du
      du = dv
      dv = previous
    end if
    _xorShift(u, v, (dv div 30) + 1, du - dv)
    du = _degree(u)
  end while
  return du == 0 or dv == 0
end function

// Test exponents m/q for the distinct prime divisors q of m.
/// @internal
/// Mark exponents whose Frobenius tests prove irreducibility.
function frobeniusChecks(degree)
  checks = array(degree + 1, false)
  rest = degree
  q = 2
  while q <= rest div q
    if rest % q == 0 then
      checks[degree div q] = true
      while rest % q == 0
        rest = rest div q
      end while
    end if
    q = q + 1
  end while
  if rest > 1 then checks[degree div rest] = true end if
  return checks
end function

/// @internal
/// Validate a binary polynomial and build its reduction context.
function prepare(polynomial)
  degree = big.bitLength(polynomial) - 1
  if polynomial.negative or degree < 2 or (polynomial.limbs[0] & 1) == 0 then
    return error(ERROR, "Expected a binary reduction polynomial of degree at least two with constant term one")
  end if
  terms = []
  for i = 0 to degree
    if big._bit(polynomial.limbs, i) != 0 then terms = terms + [i] end if
  end for
  width = (degree + 29) div 30
  context = Reduction(degree, width, polynomial.limbs, terms)
  x = _copy([2], width)
  power = x
  checks = frobeniusChecks(degree)
  for i = 1 to degree
    power = square(power, context)
    if checks[i] and not _coprime(add(power, x), context.polynomial, len(context.polynomial)) then
      return error(ERROR, "Reducible binary field polynomial")
    end if
  end for
  if _degree(add(power, x)) != -1 then return error(ERROR, "Reducible binary field polynomial") end if
  return context
end function

/// @internal
/// Copy a nonnegative bigint into fixed-width packed limbs.
function encode(value, context)
  if value.negative or big.bitLength(value) > context.degree then
    return error(ERROR, "Binary coordinate is outside the field")
  end if
  return _copy(value.limbs, context.width)
end function

/// @internal
/// Rebuild a bigint from packed limbs, trimming leading zeros.
function decode(value)
  return big._value(false, big._trim(value))
end function
