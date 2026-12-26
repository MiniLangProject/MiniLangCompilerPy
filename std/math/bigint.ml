// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Signed integers of arbitrary precision and modular arithmetic.

package std.math.bigint

import std.array as arrays
import std.bytes as bin
import std.math._bigint_montgomery as montgomery
import std.string as strings

const BIGINT_ERROR = 1751
const CANCELLED_ERROR = 1650
const LIMB_BITS = 30
const LIMB_BASE = 1073741824
const LIMB_MASK = 1073741823
const DECIMAL_BASE = 1000000000

/// A signed integer. Use the conversion and arithmetic functions to create
/// values, and treat their representation as read-only.
struct BigInt
  negative
  limbs
end struct

/// Read-only precomputation for a positive modulus. A call allocates its own
/// working buffers, so multiple calls can use the same context.
struct Modulus
  limbs
  packed
  inverse
  squareRadix
end struct

/// Drop trailing zero limbs so a magnitude stays normalized.
/// @internal
function _trim(limbs)
  width = len(limbs)
  while width > 0 and limbs[width - 1] == 0
    width = width - 1
  end while
  if width == len(limbs) then return limbs end if
  return arrays.slice(limbs, 0, width)
end function

/// Build a BigInt from a sign flag and its magnitude limbs.
/// @internal
function _value(negative, limbs)
  return BigInt(negative and len(limbs) != 0, limbs)
end function

/// Compare two nonnegative magnitudes from the most significant limb down.
/// @internal
function _compare(left, right)
  if len(left) != len(right) then return len(left) - len(right) end if
  if len(left) == 0 then return 0 end if
  for i = len(left) - 1 to 0
    if left[i] != right[i] then return left[i] - right[i] end if
  end for
  return 0
end function

/// Add two nonnegative magnitudes with limb-wise carry propagation.
/// @internal
function _add(left, right)
  if len(left) < len(right) then return _add(right, left) end if
  if len(left) == 0 then return [] end if
  result = array(len(left) + 1, 0)
  carry = 0
  for i = 0 to len(left) - 1
    word = left[i] + carry
    if i < len(right) then word = word + right[i] end if
    result[i] = word & LIMB_MASK
    carry = word >> LIMB_BITS
  end for
  result[len(left)] = carry
  return _trim(result)
end function

// Requires left >= right.
/// Subtract a smaller nonnegative magnitude from a larger or equal one.
/// @internal
function _subtract(left, right)
  if len(left) == 0 then return [] end if
  result = array(len(left), 0)
  borrow = 0
  for i = 0 to len(left) - 1
    word = left[i] - borrow
    if i < len(right) then word = word - right[i] end if
    result[i] = word & LIMB_MASK
    borrow = (word >> LIMB_BITS) & 1
  end for
  return _trim(result)
end function

/// Multiply two nonnegative magnitudes with schoolbook limb products.
/// @internal
function _multiply(left, right)
  if len(left) == 0 or len(right) == 0 then return [] end if
  result = array(len(left) + len(right), 0)
  for i = 0 to len(left) - 1
    carry = 0
    digit = left[i]
    for j = 0 to len(right) - 1
      word = result[i + j] + digit * right[j] + carry
      result[i + j] = word & LIMB_MASK
      carry = word >> LIMB_BITS
    end for
    result[i + len(right)] = carry
  end for
  return _trim(result)
end function

/// Divide a magnitude by one limb, returning [quotient, remainder].
/// @internal
function _divideByLimb(limbs, divisor)
  if len(limbs) == 0 then return [[], 0] end if
  quotient = array(len(limbs), 0)
  remainder = 0
  for i = len(limbs) - 1 to 0
    word = (remainder << LIMB_BITS) + limbs[i]
    digit = word div divisor
    quotient[i] = digit
    remainder = word - digit * divisor
  end for
  return [_trim(quotient), remainder]
end function

// Normalized long division. With 30-bit limbs a product plus two limbs
// fits in a signed 61-bit MiniLang integer.
/// Run normalized long division on two magnitudes, returning [quotient, remainder].
/// @internal
function _divide(dividend, divisor)
  width = len(divisor)
  if width == 0 then return error(BIGINT_ERROR, "BigInt division by zero") end if
  if _compare(dividend, divisor) < 0 then return [[], dividend] end if
  if width == 1 then
    result = _divideByLimb(dividend, divisor[0])
    return [result[0], _trim([result[1]])]
  end if

  factor = LIMB_BASE div (divisor[width - 1] + 1)
  denominator = _multiply(divisor, [factor])
  scaled = _multiply(dividend, [factor])
  numerator = array(len(dividend) + 1, 0)
  for i = 0 to len(scaled) - 1
    numerator[i] = scaled[i]
  end for
  last = len(dividend) - width
  quotient = array(last + 1, 0)
  high = denominator[width - 1]
  nextLimb = denominator[width - 2]
  for i = last to 0
    lead = (numerator[i + width] << LIMB_BITS) + numerator[i + width - 1]
    digit = lead div high
    if digit > LIMB_MASK then digit = LIMB_MASK end if
    remainder = lead - digit * high
    while remainder < LIMB_BASE and digit * nextLimb > (remainder << LIMB_BITS) + numerator[i + width - 2]
      digit = digit - 1
      remainder = remainder + high
    end while

    carry = 0
    borrow = 0
    for j = 0 to width - 1
      product = digit * denominator[j] + carry
      carry = product >> LIMB_BITS
      word = numerator[i + j] - (product & LIMB_MASK) - borrow
      numerator[i + j] = word & LIMB_MASK
      borrow = (word >> LIMB_BITS) & 1
    end for
    top = numerator[i + width] - carry - borrow
    if top < 0 then
      digit = digit - 1
      carry = 0
      for j = 0 to width - 1
        word = numerator[i + j] + denominator[j] + carry
        numerator[i + j] = word & LIMB_MASK
        carry = word >> LIMB_BITS
      end for
      top = top + carry
    end if
    numerator[i + width] = top & LIMB_MASK
    quotient[i] = digit
  end for
  remainder = _divideByLimb(arrays.slice(numerator, 0, width), factor)[0]
  return [_trim(quotient), remainder]
end function

/// Count the significant bits of a nonnegative magnitude.
/// @internal
function _bitLength(limbs)
  if len(limbs) == 0 then return 0 end if
  count = (len(limbs) - 1) * LIMB_BITS
  top = limbs[len(limbs) - 1]
  while top != 0
    count = count + 1
    top = top >> 1
  end while
  return count
end function

/// Read one bit of a magnitude, counting from the least significant bit.
/// @internal
function _bit(limbs, index)
  return (limbs[index div LIMB_BITS] >> (index % LIMB_BITS)) & 1
end function

/// Convert an ordinary MiniLang integer.
/// @param value Native integer to convert, sign included.
function fromInt(value as int)
  negative = value < 0
  magnitude = value
  // Offset by one before taking the magnitude of the minimum native int.
  if negative then magnitude = -(value + 1) end if
  limbs = _trim([magnitude & LIMB_MASK, magnitude >> LIMB_BITS])
  if negative then limbs = _add(limbs, [1]) end if
  return _value(negative, limbs)
end function

/// Parse decimal text with optional surrounding whitespace and sign.
/// @param text Decimal digits, optionally signed and padded with whitespace.
function fromDecimal(text as string)
  digits = bytes(strings.trim(text))
  start = 0
  negative = false
  if len(digits) > 0 and (digits[0] == 43 or digits[0] == 45) then
    negative = digits[0] == 45
    start = 1
  end if
  if start == len(digits) then return error(BIGINT_ERROR, "Expected a decimal integer") end if
  limbs = []
  chunk = 0
  scale = 1
  for i = start to len(digits) - 1
    digit = digits[i] - 48
    if digit < 0 or digit > 9 then return error(BIGINT_ERROR, "Expected a decimal integer") end if
    chunk = chunk * 10 + digit
    scale = scale * 10
    if scale == DECIMAL_BASE or i == len(digits) - 1 then
      limbs = _add(_multiply(limbs, [scale]), [chunk])
      chunk = 0
      scale = 1
    end if
  end for
  return _value(negative, limbs)
end function

/// Format a BigInt as a canonical decimal string.
/// @param value Value to render, prefixed with '-' when negative.
function toDecimal(value as BigInt)
  limbs = value.limbs
  if len(limbs) == 0 then return "0" end if
  output = ""
  while len(limbs) > 0
    stepResult = _divideByLimb(limbs, DECIMAL_BASE)
    limbs = stepResult[0]
    chunk = str(stepResult[1])
    if len(limbs) > 0 then chunk = strings.substr("000000000", 0, 9 - len(chunk)) + chunk end if
    output = chunk + output
  end while
  if value.negative then return "-" + output end if
  return output
end function

/// Pack little-endian bytes into limbs, optionally inverting for two's complement.
/// @internal
function _fromBytes(input, negative)
  if len(input) == 0 then return fromInt(0) end if
  limbs = array((len(input) * 8 + LIMB_BITS - 1) div LIMB_BITS, 0)
  buffer = 0
  filled = 0
  at = 0
  carry = 1
  for i = 0 to len(input) - 1
    digit = input[i]
    if negative then
      digit = (digit ^ 255) + carry
      carry = digit >> 8
      digit = digit & 255
    end if
    buffer = buffer | (digit << filled)
    filled = filled + 8
    if filled >= LIMB_BITS then
      limbs[at] = buffer & LIMB_MASK
      buffer = buffer >> LIMB_BITS
      filled = filled - LIMB_BITS
      at = at + 1
    end if
  end for
  if filled > 0 then limbs[at] = buffer end if
  return _value(negative, _trim(limbs))
end function

/// Decode an unsigned little-endian magnitude. Empty input denotes zero.
/// @param input Little-endian magnitude bytes, most significant byte last.
function fromUnsignedBytesLE(input as bytes)
  return _fromBytes(input, false)
end function

/// Decode signed little-endian two's complement. Empty input denotes zero.
/// @param input Two's complement bytes whose top bit selects the sign.
function fromSignedBytesLE(input as bytes)
  return _fromBytes(input, len(input) > 0 and input[len(input) - 1] >= 128)
end function

/// Serialize a magnitude to little-endian bytes plus optional extra padding.
/// @internal
function _magnitudeBytes(limbs, extra)
  width = (_bitLength(limbs) + 7) >> 3
  if width == 0 then return bytes(1, 0) end if
  output = bytes(width + extra, 0)
  buffer = 0
  filled = 0
  at = 0
  for i = 0 to width - 1
    if filled < 8 and at < len(limbs) then
      buffer = buffer | (limbs[at] << filled)
      filled = filled + LIMB_BITS
      at = at + 1
    end if
    output[i] = buffer & 255
    buffer = buffer >> 8
    filled = filled - 8
  end for
  return output
end function

/// Encode a nonnegative BigInt as minimal unsigned little-endian bytes.
/// @param value Nonnegative value to encode; a negative input is an error.
function toUnsignedBytesLE(value as BigInt)
  if value.negative then return error(BIGINT_ERROR, "Expected a nonnegative BigInt") end if
  return _magnitudeBytes(value.limbs, 0)
end function

/// Encode a BigInt as minimal signed little-endian two's complement.
/// @param value Value to encode in two's complement form.
function toSignedBytesLE(value as BigInt)
  output = _magnitudeBytes(value.limbs, 1)
  width = len(output)
  if value.negative then
    carry = 1
    for i = 0 to width - 1
      digit = (output[i] ^ 255) + carry
      output[i] = digit & 255
      carry = digit >> 8
    end for
    if width > 1 and output[width - 2] >= 128 then return slice(output, 0, width - 1) end if
  else
    if width > 1 and output[width - 2] < 128 then return slice(output, 0, width - 1) end if
  end if
  return output
end function

/// Number of significant bits in the magnitude.
/// @param value Value whose absolute magnitude is measured.
function bitLength(value as BigInt)
  return _bitLength(value.limbs)
end function

/// Compare two signed values, returning a negative number, zero, or a positive number.
/// @param left First operand of the comparison.
/// @param right Second operand of the comparison.
function compare(left as BigInt, right as BigInt)
  if left.negative != right.negative then
    if left.negative then return -1 end if
    return 1
  end if
  order = _compare(left.limbs, right.limbs)
  if left.negative then return -order end if
  return order
end function

/// Add two signed values.
/// @param left First summand.
/// @param right Second summand.
function add(left as BigInt, right as BigInt)
  if left.negative == right.negative then return _value(left.negative, _add(left.limbs, right.limbs)) end if
  order = _compare(left.limbs, right.limbs)
  if order >= 0 then return _value(left.negative, _subtract(left.limbs, right.limbs)) end if
  return _value(right.negative, _subtract(right.limbs, left.limbs))
end function

/// Subtract two signed values.
/// @param left Minuend.
/// @param right Subtrahend.
function subtract(left as BigInt, right as BigInt)
  return add(left, _value(not right.negative, right.limbs))
end function

/// Multiply two signed values.
/// @param left First factor.
/// @param right Second factor.
function multiply(left as BigInt, right as BigInt)
  return _value(left.negative != right.negative, _multiply(left.limbs, right.limbs))
end function

/// Return [quotient, remainder], with quotient truncated toward zero.
/// @param left Dividend of the division.
/// @param right Nonzero divisor.
function divRem(left as BigInt, right as BigInt)
  result = _divide(left.limbs, right.limbs)
  return [_value(left.negative != right.negative, result[0]), _value(left.negative, result[1])]
end function

/// Reduce a value by a magnitude, mapping negatives into [0, modulus).
/// @internal
function _remainder(value, modulus)
  remainder = _divide(value.limbs, modulus)[1]
  if value.negative and len(remainder) != 0 then return _subtract(modulus, remainder) end if
  return remainder
end function

/// Return the canonical residue in [0, modulus) for a positive modulus.
/// @param value Value to reduce.
/// @param modulus Positive modulus defining the residue range.
function mod(value as BigInt, modulus as BigInt)
  if modulus.negative or len(modulus.limbs) == 0 then return error(BIGINT_ERROR, "Expected a positive modulus") end if
  return _value(false, _remainder(value, modulus.limbs))
end function

/// Return the nonnegative greatest common divisor.
/// @param left First operand of the gcd.
/// @param right Second operand of the gcd.
function gcd(left as BigInt, right as BigInt)
  a = left.limbs
  b = right.limbs
  while len(b) != 0
    remainder = _divide(a, b)[1]
    a = b
    b = remainder
  end while
  return _value(false, a)
end function

/// Return the canonical multiplicative inverse modulo a positive modulus.
/// @param value Value to invert; it must be coprime to the modulus.
/// @param modulus Positive modulus of the inversion.
function modInverse(value as BigInt, modulus as BigInt)
  remainder = modulus
  nextRemainder = mod(value, modulus)
  coefficient = fromInt(0)
  nextCoefficient = fromInt(1)
  while len(nextRemainder.limbs) != 0
    division = divRem(remainder, nextRemainder)
    remainder = nextRemainder
    nextRemainder = division[1]
    nextValue = subtract(coefficient, multiply(division[0], nextCoefficient))
    coefficient = nextCoefficient
    nextCoefficient = nextValue
  end while
  if _compare(remainder.limbs, [1]) != 0 then return error(BIGINT_ERROR, "No modular inverse exists") end if
  return mod(coefficient, modulus)
end function

/// Serialize limbs as fixed-width little-endian 32-bit words.
/// @internal
function _pack(limbs, width)
  packed = bytes(width * 4, 0)
  i = 0
  while i < len(limbs)
    bin.writeU32LE(packed, i * 4, limbs[i])
    i = i + 1
  end while
  return packed
end function

/// Rebuild trimmed limbs from fixed-width little-endian 32-bit words.
/// @internal
function _unpack(packed, width)
  limbs = array(width, 0)
  for i = 0 to width - 1
    limbs[i] = bin.readU32LE(packed, i * 4)
  end for
  return _trim(limbs)
end function

/// Prepare a positive modulus for repeated multiplication and exponentiation.
/// @param modulus Positive modulus; odd moduli additionally receive Montgomery data.
function prepareModulus(modulus as BigInt)
  limbs = modulus.limbs
  width = len(limbs)
  if modulus.negative or width == 0 then return error(BIGINT_ERROR, "Expected a positive modulus") end if
  if width == 1 or (limbs[0] & 1) == 0 then return Modulus(limbs, void, 0, void) end if
#if TARGET_ARCH != "x64"
  // The portable division path supports odd moduli without packed x64 limbs.
  return Modulus(limbs, void, 0, void)
#else

  // Newton iteration doubles the number of correct inverse bits each round.
  inverse = 1
  for i = 1 to 5
    inverse = (inverse * ((2 - ((limbs[0] * inverse) & LIMB_MASK)) & LIMB_MASK)) & LIMB_MASK
  end for
  inverse = (-inverse) & LIMB_MASK
  radixSquared = array(width * 2 + 1, 0)
  radixSquared[width * 2] = 1
  squareRadix = _pack(_divide(radixSquared, limbs)[1], width)
  return Modulus(limbs, _pack(limbs, width), inverse, squareRadix)
#endif
end function

/// Multiply modulo a prepared positive modulus. The result is canonical.
/// @param left First factor, reduced into the modulus range.
/// @param right Second factor, reduced into the modulus range.
/// @param context Prepared modulus from prepareModulus.
function multiplyMod(left as BigInt, right as BigInt, context as Modulus)
  a = _remainder(left, context.limbs)
  b = _remainder(right, context.limbs)
  if len(a) == 0 or len(b) == 0 then return fromInt(0) end if
  if len(context.limbs) == 1 then return fromInt((a[0] * b[0]) % context.limbs[0]) end if
  if context.packed == void then return _value(false, _divide(_multiply(a, b), context.limbs)[1]) end if
  width = len(context.limbs)
  encoded = bytes(width * 4 + 4, 0)
  result = bytes(width * 4 + 4, 0)
  montgomery.product(encoded, _pack(a, width), context.squareRadix, context.packed, context.inverse)
  montgomery.product(result, encoded, _pack(b, width), context.packed, context.inverse)
  return _value(false, _unpack(result, width))
end function

/// Raise CANCELLED_ERROR once the cancellation callback reports a stop.
/// @internal
function _checkCancellation(cancelled, state)
  if cancelled != void and cancelled(state) then return error(CANCELLED_ERROR, "BigInt exponentiation cancelled") end if
end function

/// Binary exponentiation with native integer arithmetic for single-limb moduli.
/// @internal
function _wordPower(base, exponent, count, modulus, cancelled, state)
  result = base
  for bit = count - 2 to 0
    _checkCancellation(cancelled, state)
    result = (result * result) % modulus
    if _bit(exponent, bit) != 0 then result = (result * base) % modulus end if
  end for
  return result
end function

/// Binary exponentiation via long division for unprepared or even moduli.
/// @internal
function _divisionPower(base, exponent, count, limbs, cancelled, state)
  result = base
  for bit = count - 2 to 0
    _checkCancellation(cancelled, state)
    result = _divide(_multiply(result, result), limbs)[1]
    if _bit(exponent, bit) != 0 then result = _divide(_multiply(result, base), limbs)[1] end if
  end for
  return result
end function

/// Pick a sliding-window exponent size from bit length and popcount.
/// @internal
function _windowSize(exponent, count)
  if count < 128 then return 1 end if
  ones = 0
  for i = 0 to len(exponent) - 1
    limb = exponent[i]
#if TARGET_ARCH == "x64"
    ones = ones + (asm x64(in limb as int) returns int
      popcnt result, limb
    end asm)
#else
    while limb != 0
      ones = ones + (limb & 1)
      limb = limb >> 1
    end while
#endif
  end for
  // Sparse exponents seldom reuse an odd power. Dense inputs can amortize
  // a larger table as their bit length grows.
  if ones * 4 < count then return 1 end if
  if count >= 3072 then return 7 end if
  if count >= 1024 then return 6 end if
  if count >= 384 then return 5 end if
  return 4
end function

/// Sliding-window exponentiation over packed Montgomery residues.
/// @internal
function _montgomeryPower(base, exponent, count, context, cancelled, state)
  width = len(context.limbs)
  bufferSize = width * 4 + 4
  modulus = context.packed
  inverse = context.inverse
  encoded = bytes(bufferSize, 0)
  montgomery.product(encoded, _pack(base, width), context.squareRadix, modulus, inverse)

  window = _windowSize(exponent, count)
  powers = array(1 << (window - 1), encoded)
  if window > 1 then
    square = bytes(bufferSize, 0)
    montgomery.square(square, encoded, modulus, inverse)
    for i = 1 to len(powers) - 1
      power = bytes(bufferSize, 0)
      montgomery.product(power, powers[i - 1], square, modulus, inverse)
      powers[i] = power
    end for
  end if

  accumulator = void
  scratch = bytes(bufferSize, 0)
  top = count - 1
  while top >= 0
    _checkCancellation(cancelled, state)
    low = top
    index = _bit(exponent, top)
    if index != 0 then
      low = top - window + 1
      if low < 0 then low = 0 end if
      while _bit(exponent, low) == 0
        low = low + 1
      end while
      if top > low then
        for i = top - 1 to low
          index = (index << 1) | _bit(exponent, i)
        end for
      end if
    end if
    if accumulator == void then
      // Copy the leading nonzero window so the table stays read-only.
      accumulator = bin.copy(powers[index >> 1])
    else
      for i = low to top
        montgomery.square(scratch, accumulator, modulus, inverse)
        previous = accumulator
        accumulator = scratch
        scratch = previous
      end for
      if index != 0 then
        montgomery.product(scratch, accumulator, powers[index >> 1], modulus, inverse)
        previous = accumulator
        accumulator = scratch
        scratch = previous
      end if
    end if
    top = low - 1
  end while
  montgomery.product(scratch, accumulator, _pack([1], width), modulus, inverse)
  return _unpack(scratch, width)
end function

/// Raise a BigInt to a nonnegative power using a prepared modulus. An optional
/// cancelled(state) callback is polled during the computation. Exponentiation
/// has data-dependent timing and is intended for general arithmetic.
/// @param value Base to raise, reduced into the modulus range first.
/// @param exponent Nonnegative exponent read bit by bit.
/// @param context Prepared modulus from prepareModulus.
/// @param cancelled Optional predicate polled for cancellation; void disables it.
/// @param state Value handed to cancelled on each poll; unused without cancelled.
function modPowWithContext(value as BigInt, exponent as BigInt, context as Modulus, cancelled = void, state = void)
  if exponent.negative then return error(BIGINT_ERROR, "Expected a nonnegative modular exponent") end if
  _checkCancellation(cancelled, state)
  if _compare(context.limbs, [1]) == 0 then return fromInt(0) end if
  count = _bitLength(exponent.limbs)
  if count == 0 then return fromInt(1) end if
  base = _remainder(value, context.limbs)
  if len(base) == 0 then return fromInt(0) end if
  if count == 1 then return _value(false, base) end if
  if len(context.limbs) == 1 then return fromInt(_wordPower(base[0], exponent.limbs, count, context.limbs[0], cancelled, state)) end if
  if context.packed == void then return _value(false, _divisionPower(base, exponent.limbs, count, context.limbs, cancelled, state)) end if
  return _value(false, _montgomeryPower(base, exponent.limbs, count, context, cancelled, state))
end function

/// Raise a BigInt to a nonnegative power modulo a positive modulus.
/// @param value Base to raise.
/// @param exponent Nonnegative exponent.
/// @param modulus Positive modulus for the reduction.
/// @param cancelled Optional predicate polled for cancellation; void disables it.
/// @param state Value handed to cancelled on each poll; unused without cancelled.
function modPow(value as BigInt, exponent as BigInt, modulus as BigInt, cancelled = void, state = void)
  return modPowWithContext(value, exponent, prepareModulus(modulus), cancelled, state)
end function
