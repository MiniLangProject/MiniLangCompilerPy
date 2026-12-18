/*
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

//! Provides the std json package.

package std.json

import std.ds.hashmap as hm
import std.sort as sort
import std.bytes as bin
import std.math.bigint as bigint
import std.string_builder as sb

// RFC 8259 JSON parser and serializer for MiniLang values.
//
// DOM mapping (parse):
// - void    -> null
// - bool    -> boolean
// - int     -> number (integers without fraction/exponent that fit MiniLang's
//              61-bit int range stay int)
// - float   -> number (everything with fraction/exponent, or integers outside
//              the int range)
// - string  -> string
// - array   -> array
// - object  -> std.ds.hashmap.HashMap with string keys
//
// Contracts:
// - Strict RFC 8259: no comments, no trailing commas, no NaN/Infinity
//   literals, no leading zeros, no lone surrogates.
// - Duplicate object keys: the last occurrence wins (HashMap semantics).
// - Nesting depth is capped at MAX_DEPTH (512); deeper documents fail with
//   error 2701 instead of exhausting the stack.
// - Errors are error(JSON_ERR, "invalid JSON at byte N: <reason>") where N is
//   the 0-based byte offset of the offending byte (or of the offending
//   construct's start for unterminated constructs).
// - Strings are UTF-8; \uXXXX escapes with surrogate pairs are supported.
// - stringify produces compact, deterministic output: object keys are sorted
//   by UTF-8 byte order. stringifyPretty indents with `indent` spaces per
//   level (default 2).
// - Floats are parsed and rendered exactly: numbers are converted to and from
//   their IEEE-754 bit pattern with bigint arithmetic, never through MiniLang
//   float arithmetic (which would fold integral doubles above 2^60 into the
//   61-bit int range). Rendering uses the shortest digit string that parses
//   back to the same bit pattern (at most 17 significant digits), fixed
//   notation for 1e-6 <= |value| < 1e17 and exponent notation otherwise. Every
//   integer float keeps a '.0' suffix so the value stays a float on reparse.
// - Numbers that overflow the double range (|value| > DBL_MAX) are rejected
//   with error 2701; values below the smallest subnormal underflow to zero.

/// Error code used by every std.json failure.
const JSON_ERR = 2701

/// Maximum accepted nesting depth (array/object levels) for parse.
const MAX_DEPTH = 512

// ---------------------------------------------------------------------------
// Internal helpers: errors, state, buffers
// ---------------------------------------------------------------------------

/// Build a std.json error carrying a 0-based byte offset.
/// @internal
function _errAt(pos, msg)
  return error(JSON_ERR, "invalid JSON at byte " + str(pos) + ": " + msg)
end function

/// Parser cursor. Structs are passed by reference, so a fresh _State per
/// parse call keeps parsing re-entrant without globals.
/// @internal
struct _State
  /// Input bytes associated with `_State`.
  b
  /// Current byte offset associated with `_State`.
  pos
  /// Input length in bytes associated with `_State`.
  stop
  /// Current nesting depth associated with `_State`.
  depth
end struct

/// Mutable byte accumulator used while scanning strings and numbers.
/// @internal
struct _Buf
  /// Underlying byte buffer associated with `_Buf`.
  data
  /// Initialized byte count associated with `_Buf`.
  n
end struct

/// @internal
function _bufNew()
  return _Buf(bytes(32), 0)
end function

/// @internal
function _bufPush(buf, c)
  if buf.n == len(buf.data) then
    grown = bytes(len(buf.data) * 2)
    copyBytes(grown, 0, buf.data, 0, buf.n)
    buf.data = grown
  end if
  buf.data[buf.n] = c
  buf.n = buf.n + 1
end function

/// @internal
function _bufString(buf)
  if buf.n <= 0 then
    return ""
  end if
  return decode(slice(buf.data, 0, buf.n))
end function

/// @internal
function _skipWs(st)
  while st.pos < st.stop
    c = st.b[st.pos]
    if c == 32 or c == 9 or c == 10 or c == 13 then
      st.pos = st.pos + 1
    else
      break
    end if
  end while
end function

/// Hex digit value (0-15) or -1 for non-hex bytes.
/// @internal
function _hexVal(c)
  if c >= 48 and c <= 57 then
    return c - 48
  end if
  if c >= 97 and c <= 102 then
    return c - 87
  end if
  if c >= 65 and c <= 70 then
    return c - 55
  end if
  return -1
end function

/// Read four hex digits at st.pos (advances st.pos).
/// @internal
function _readHex4(st)
  if st.pos + 4 > st.stop then
    return _errAt(st.pos, "truncated unicode escape")
  end if
  v = 0
  i = 0
  while i < 4
    h = _hexVal(st.b[st.pos])
    if h < 0 then
      return _errAt(st.pos, "invalid unicode escape")
    end if
    v = v * 16 + h
    st.pos = st.pos + 1
    i = i + 1
  end while
  return v
end function

/// Append a code point as UTF-8 bytes.
/// @internal
function _pushUtf8(buf, cp)
  if cp < 128 then
    _bufPush(buf, cp)
  else if cp < 2048 then
    _bufPush(buf, 192 + (cp >> 6))
    _bufPush(buf, 128 + (cp & 63))
  else if cp < 65536 then
    _bufPush(buf, 224 + (cp >> 12))
    _bufPush(buf, 128 + ((cp >> 6) & 63))
    _bufPush(buf, 128 + (cp & 63))
  else
    _bufPush(buf, 240 + (cp >> 18))
    _bufPush(buf, 128 + ((cp >> 12) & 63))
    _bufPush(buf, 128 + ((cp >> 6) & 63))
    _bufPush(buf, 128 + (cp & 63))
  end if
end function

// ---------------------------------------------------------------------------
// Internal: string scanning
// ---------------------------------------------------------------------------

/// Parse a JSON string starting at the opening quote (st.b[st.pos] == '"').
/// @internal
function _parseString(st)
  quotePos = st.pos
  st.pos = st.pos + 1
  buf = _bufNew()
  while true
    if st.pos >= st.stop then
      return _errAt(quotePos, "unterminated string")
    end if
    c = st.b[st.pos]
    if c == 34 then
      st.pos = st.pos + 1
      return _bufString(buf)
    else if c == 92 then
      escPos = st.pos
      st.pos = st.pos + 1
      if st.pos >= st.stop then
        return _errAt(escPos, "unterminated string escape")
      end if
      e = st.b[st.pos]
      if e == 34 then
        _bufPush(buf, 34)
        st.pos = st.pos + 1
      else if e == 92 then
        _bufPush(buf, 92)
        st.pos = st.pos + 1
      else if e == 47 then
        _bufPush(buf, 47)
        st.pos = st.pos + 1
      else if e == 98 then
        _bufPush(buf, 8)
        st.pos = st.pos + 1
      else if e == 102 then
        _bufPush(buf, 12)
        st.pos = st.pos + 1
      else if e == 110 then
        _bufPush(buf, 10)
        st.pos = st.pos + 1
      else if e == 114 then
        _bufPush(buf, 13)
        st.pos = st.pos + 1
      else if e == 116 then
        _bufPush(buf, 9)
        st.pos = st.pos + 1
      else if e == 117 then
        st.pos = st.pos + 1
        cp = _readHex4(st)
        if cp >= 55296 and cp <= 56319 then
          // High surrogate: require a following \uDC00-\uDFFF pair.
          if st.pos + 2 > st.stop then
            return _errAt(escPos, "lone surrogate in string")
          end if
          if st.b[st.pos] == 92 and st.b[st.pos + 1] == 117 then
            st.pos = st.pos + 2
            cp2 = _readHex4(st)
            if cp2 < 56320 or cp2 > 57343 then
              return _errAt(escPos, "invalid low surrogate")
            end if
            cp = 65536 + (cp - 55296) * 1024 + (cp2 - 56320)
          else
            return _errAt(escPos, "lone surrogate in string")
          end if
        else if cp >= 56320 and cp <= 57343 then
          return _errAt(escPos, "lone low surrogate")
        end if
        _pushUtf8(buf, cp)
      else
        return _errAt(escPos, "invalid escape sequence")
      end if
    else if c < 32 then
      return _errAt(st.pos, "control character in string")
    else if c < 128 then
      _bufPush(buf, c)
      st.pos = st.pos + 1
    else if c >= 194 and c <= 223 then
      // Well-formed 2-byte UTF-8 (no overlong encodings).
      if st.pos + 1 >= st.stop then
        return _errAt(st.pos, "truncated UTF-8 sequence")
      end if
      c1 = st.b[st.pos + 1]
      if c1 < 128 or c1 > 191 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      _bufPush(buf, c)
      _bufPush(buf, c1)
      st.pos = st.pos + 2
    else if c >= 224 and c <= 239 then
      // 3-byte UTF-8; reject overlong (E0 A0..) and surrogates (ED A0..).
      if st.pos + 2 >= st.stop then
        return _errAt(st.pos, "truncated UTF-8 sequence")
      end if
      c1 = st.b[st.pos + 1]
      c2 = st.b[st.pos + 2]
      if c1 < 128 or c1 > 191 or c2 < 128 or c2 > 191 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      if c == 224 and c1 < 160 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      if c == 237 and c1 > 159 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      _bufPush(buf, c)
      _bufPush(buf, c1)
      _bufPush(buf, c2)
      st.pos = st.pos + 3
    else if c >= 240 and c <= 244 then
      // 4-byte UTF-8; reject overlong (F0 80..) and > U+10FFFF (F4 90..).
      if st.pos + 3 >= st.stop then
        return _errAt(st.pos, "truncated UTF-8 sequence")
      end if
      c1 = st.b[st.pos + 1]
      c2 = st.b[st.pos + 2]
      c3 = st.b[st.pos + 3]
      if c1 < 128 or c1 > 191 or c2 < 128 or c2 > 191 or c3 < 128 or c3 > 191 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      if c == 240 and c1 < 144 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      if c == 244 and c1 > 143 then
        return _errAt(st.pos, "invalid UTF-8 sequence")
      end if
      _bufPush(buf, c)
      _bufPush(buf, c1)
      _bufPush(buf, c2)
      _bufPush(buf, c3)
      st.pos = st.pos + 4
    else
      return _errAt(st.pos, "invalid UTF-8 sequence")
    end if
  end while
end function

// ---------------------------------------------------------------------------
// Internal: exact decimal <-> IEEE-754 binary64 conversion
// ---------------------------------------------------------------------------
//
// MiniLang integers are signed 61-bit values and the runtime normalises
// exact-integral double results outside that range to int, so large
// magnitudes must never pass through arithmetic. Everything below works on
// bigints and assembles/decodes the IEEE-754 bit pattern directly, which
// keeps parsing and formatting exact over the whole double range.

/// bigint value of 5^k for k >= 0, built from small exact factors.
/// @internal
function _bigPow5(k)
  v = bigint.fromInt(1)
  rem = k
  while rem >= 13
    v = bigint.multiply(v, bigint.fromInt(1220703125))
    rem = rem - 13
  end while
  while rem > 0
    v = bigint.multiply(v, bigint.fromInt(5))
    rem = rem - 1
  end while
  return v
end function

/// Multiply a bigint by 2^k for k >= 0.
/// @internal
function _bigShiftLeft(v, k)
  rem = k
  while rem >= 59
    v = bigint.multiply(v, bigint.fromInt(576460752303423488))
    rem = rem - 59
  end while
  if rem > 0 then
    v = bigint.multiply(v, bigint.fromInt(1 << rem))
  end if
  return v
end function

/// Assemble IEEE-754 words from sign, biased exponent and 52-bit mantissa.
/// @internal
function _floatBits(negative, biased, mant)
  hi = (mant >> 32) | ((biased & 2047) << 20)
  if negative then
    hi = hi | (1 << 31)
  end if
  return [mant & 4294967295, hi]
end function

/// Turn IEEE-754 words into a float value without arithmetic.
/// @internal
function _bitsFloat(lo, hi)
  b = bytes(8)
  bin.writeU32LE(b, 0, lo)
  bin.writeU32LE(b, 4, hi)
  return bin.readF64LE(b, 0)
end function

/// Round `digits` (ASCII, no leading zero) to `p` significant digits and
/// return [bytes, exponentAdjust]; carry overflow raises the exponent by one.
/// @internal
function _roundDigits(digits, p)
  n = len(digits)
  if p >= n then
    return [digits, 0]
  end if
  head = bin.sub(digits, 0, p)
  if digits[p] >= 53 then
    i = p - 1
    carry = true
    while i >= 0 and carry
      d = head[i] + 1
      if d > 57 then
        head[i] = 48
        i = i - 1
      else
        head[i] = d
        carry = false
      end if
    end while
    if carry then
      z = bytes(p)
      i = 1
      while i < p
        z[i] = 48
        i = i + 1
      end while
      z[0] = 49
      return [z, 1]
    end if
  end if
  return [head, 0]
end function

/// Convert `digits` * 10^e10 into the rounded IEEE-754 words of the nearest
/// double (round-half-to-even). Returns [low, high] or error(2701) when the
/// value overflows the double range; underflow returns signed zero.
/// @internal
function _decimalBits(negative, digits, e10)
  n = len(digits)
  trimmed = n
  while trimmed > 1 and digits[trimmed - 1] == 48
    trimmed = trimmed - 1
    e10 = e10 + 1
  end while
  if trimmed != n then
    digits = bin.sub(digits, 0, trimmed)
  end if
  mag = trimmed + e10
  if mag > 310 then
    return error(JSON_ERR, "number out of double range")
  end if
  if mag < -330 then
    return _floatBits(negative, 0, 0)
  end if

  a = bigint.fromDecimal(decode(digits))
  b = bigint.fromInt(1)
  shift = 0
  if e10 >= 0 then
    a = bigint.multiply(a, _bigPow5(e10))
    shift = e10
  else
    b = _bigPow5(0 - e10)
    shift = e10
  end if

  // q = floor(a * 2^s / b) with 2^53 <= q < 2^55
  bitsA = bigint.bitLength(a)
  bitsB = bigint.bitLength(b)
  s = 54 - (bitsA - bitsB)
  num = a
  den = b
  if s >= 0 then
    num = _bigShiftLeft(a, s)
  else
    den = _bigShiftLeft(b, 0 - s)
  end if
  qr = bigint.divRem(num, den)
  q = qr[0]
  r = qr[1]
  bitsQ = bigint.bitLength(q)
  mant = 0
  bexp = 0
  if bitsQ > 53 then
    down = bitsQ - 53
    split = bigint.divRem(q, _bigShiftLeft(bigint.fromInt(1), down))
    mant = toNumber(bigint.toDecimal(split[0]))
    dropped = toNumber(bigint.toDecimal(split[1]))
    bexp = shift - s + down
    // compare (dropped + r/b) with 0.5 ulp
    lhs = bigint.add(bigint.multiply(den, bigint.fromInt(dropped)), r)
    rhs = bigint.multiply(den, bigint.fromInt(1 << (down - 1)))
    cmp = bigint.compare(lhs, rhs)
    roundUp = false
    if cmp > 0 then
      roundUp = true
    else if cmp == 0 and (mant % 2) == 1 then
      roundUp = true
    end if
    if roundUp then
      mant = mant + 1
      if mant == 9007199254740992 then
        mant = 4503599627370496
        bexp = bexp + 1
      end if
    end if
  else
    mant = toNumber(bigint.toDecimal(q))
    bexp = shift - s
  end if

  biased = bexp + 1075
  if biased >= 2047 then
    return error(JSON_ERR, "number out of double range")
  end if
  if biased >= 1 then
    return _floatBits(negative, biased, mant - 4503599627370496)
  end if

  // Subnormal range: round to whole units of 2^-1074.
  t = shift + 1074
  num2 = a
  den2 = b
  if t >= 0 then
    num2 = _bigShiftLeft(a, t)
  else
    den2 = _bigShiftLeft(b, 0 - t)
  end if
  qr2 = bigint.divRem(num2, den2)
  m2 = toNumber(bigint.toDecimal(qr2[0]))
  twice = bigint.multiply(qr2[1], bigint.fromInt(2))
  c2 = bigint.compare(twice, den2)
  if c2 > 0 or (c2 == 0 and (m2 % 2) == 1) then
    m2 = m2 + 1
  end if
  if m2 >= 4503599627370496 then
    return _floatBits(negative, 1, 0)
  end if
  return _floatBits(negative, 0, m2)
end function

/// Render digits * 10^(decExp - len(digits)) as a JSON number literal.
/// Fixed notation is used for 1e-7 <= |value| < 1e21, exponent notation
/// otherwise; the result always contains a '.' or an exponent.
/// @internal
function _renderNumber(negative, digits, decExp)
  n = len(digits)
  x = decExp - 1
  body = ""
  if x >= 17 or x <= -7 then
    mant = decode(bin.sub(digits, 0, 1))
    if n > 1 then
      mant = mant + "." + decode(bin.sub(digits, 1, n - 1))
    end if
    if x < 0 then
      body = mant + "e-" + str(0 - x)
    else
      body = mant + "e+" + str(x)
    end if
  else if x >= 0 then
    intLen = x + 1
    if n <= intLen then
      body = decode(digits) + stringRepeat("0", intLen - n) + ".0"
    else
      body = decode(bin.sub(digits, 0, intLen)) + "." + decode(bin.sub(digits, intLen, n - intLen))
    end if
  else
    body = "0." + stringRepeat("0", 0 - x - 1) + decode(digits)
  end if
  if negative then
    return "-" + body
  end if
  return body
end function

// ---------------------------------------------------------------------------
// Internal: number scanning
// ---------------------------------------------------------------------------

/// Parse a JSON number at st.pos ('-' or digit guaranteed by caller).
/// Integers without fraction/exponent that fit the MiniLang int range become
/// int; every other number becomes the correctly rounded float.
/// @internal
function _parseNumber(st)
  startPos = st.pos
  neg = false
  c = st.b[st.pos]
  if c == 45 then
    neg = true
    st.pos = st.pos + 1
    if st.pos >= st.stop then
      return _errAt(st.pos, "unexpected end of input in number")
    end if
    c = st.b[st.pos]
  end if

  // Integer part: '0' or [1-9][0-9]*
  intBuf = _bufNew()
  intLen = 0
  if c == 48 then
    _bufPush(intBuf, 48)
    intLen = 1
    st.pos = st.pos + 1
  else if c >= 49 and c <= 57 then
    while st.pos < st.stop
      d = st.b[st.pos]
      if d >= 48 and d <= 57 then
        _bufPush(intBuf, d)
        intLen = intLen + 1
        st.pos = st.pos + 1
      else
        break
      end if
    end while
  else
    return _errAt(st.pos, "expected digit")
  end if

  // Optional fraction: '.' 1*DIGIT
  hasFrac = false
  fracBuf = _bufNew()
  fracLen = 0
  if st.pos < st.stop and st.b[st.pos] == 46 then
    hasFrac = true
    st.pos = st.pos + 1
    if st.pos >= st.stop then
      return _errAt(st.pos, "expected digit after '.'")
    end if
    d0 = st.b[st.pos]
    if d0 < 48 or d0 > 57 then
      return _errAt(st.pos, "expected digit after '.'")
    end if
    while st.pos < st.stop
      d = st.b[st.pos]
      if d >= 48 and d <= 57 then
        _bufPush(fracBuf, d)
        fracLen = fracLen + 1
        st.pos = st.pos + 1
      else
        break
      end if
    end while
  end if

  // Optional exponent: ("e"|"E") [minus/plus] 1*DIGIT
  expVal = 0
  hasExp = false
  if st.pos < st.stop then
    c2 = st.b[st.pos]
    if c2 == 101 or c2 == 69 then
      hasExp = true
      st.pos = st.pos + 1
      expNeg = false
      if st.pos < st.stop then
        c3 = st.b[st.pos]
        if c3 == 45 then
          expNeg = true
          st.pos = st.pos + 1
        else if c3 == 43 then
          st.pos = st.pos + 1
        end if
      end if
      if st.pos >= st.stop then
        return _errAt(st.pos, "expected digit in exponent")
      end if
      d0 = st.b[st.pos]
      if d0 < 48 or d0 > 57 then
        return _errAt(st.pos, "expected digit in exponent")
      end if
      while st.pos < st.stop
        d = st.b[st.pos]
        if d >= 48 and d <= 57 then
          if expVal < 100000 then
            expVal = expVal * 10 + (d - 48)
          end if
          st.pos = st.pos + 1
        else
          break
        end if
      end while
      if expNeg then
        expVal = 0 - expVal
      end if
    end if
  end if

  // Plain integers inside the MiniLang int range stay int. The range check is
  // lexicographic (no large literals): |digits| <= 18 is always safe, 19
  // digits are compared against 2^60 as digit strings.
  digits = _bufString(intBuf)
  if hasFrac then
    digits = digits + _bufString(fracBuf)
  end if
  dl = len(digits)
  inRange = dl < 19
  if dl == 19 then
    head = bytes(digits)
    if neg then
      inRange = bytesCompare(head, bytes("1152921504606846976")) <= 0
    else
      inRange = bytesCompare(head, bytes("1152921504606846976")) < 0
    end if
  end if
  if not hasFrac and not hasExp and inRange then
    v = 0
    if neg then
      v = toNumber("-" + digits)
    else
      v = toNumber(digits)
    end if
    if typeof(v) == "int" then
      return v
    end if
  end if

  // Everything else becomes a float: strip leading zeros, then convert the
  // decimal significand exactly.
  db = bytes(digits)
  lead = 0
  while lead < dl and db[lead] == 48
    lead = lead + 1
  end while
  if lead == dl then
    bits = _floatBits(neg, 0, 0)
    return _bitsFloat(bits[0], bits[1])
  end if
  sig = bin.sub(db, lead, dl - lead)
  r = try(_decimalBits(neg, sig, expVal - fracLen))
  if typeof(r) == "error" then
    return _errAt(startPos, "number out of double range")
  end if
  return _bitsFloat(r[0], r[1])
end function

// ---------------------------------------------------------------------------
// Internal: value scanning
// ---------------------------------------------------------------------------

/// Parse one JSON value at st.pos (whitespace is skipped here).
/// Array/object members are parsed inline so that each nesting level costs
/// exactly one stack frame.
/// @internal
function _parseValue(st)
  _skipWs(st)
  if st.pos >= st.stop then
    return _errAt(st.pos, "unexpected end of input")
  end if
  c = st.b[st.pos]
  if c == 123 then
    // Object. The depth check lives in the container branches so scalar
    // leaves directly inside a 512-deep container are still accepted.
    if st.depth > MAX_DEPTH then
      return _errAt(st.pos, "maximum nesting depth (" + str(MAX_DEPTH) + ") exceeded")
    end if
    st.pos = st.pos + 1
    map = hm.HashMap.new()
    if st.pos < st.stop then
      if st.b[st.pos] == 125 then
        st.pos = st.pos + 1
        return map
      end if
    end if
    while true
      _skipWs(st)
      if st.pos >= st.stop then
        return _errAt(st.pos, "unexpected end of input in object")
      end if
      if st.b[st.pos] != 34 then
        return _errAt(st.pos, "expected string key")
      end if
      key = _parseString(st)
      _skipWs(st)
      if st.pos >= st.stop then
        return _errAt(st.pos, "unexpected end of input in object")
      end if
      if st.b[st.pos] != 58 then
        return _errAt(st.pos, "expected ':'")
      end if
      st.pos = st.pos + 1
      st.depth = st.depth + 1
      val = _parseValue(st)
      st.depth = st.depth - 1
      map.set(key, val)
      _skipWs(st)
      if st.pos >= st.stop then
        return _errAt(st.pos, "unexpected end of input in object")
      end if
      c2 = st.b[st.pos]
      if c2 == 44 then
        st.pos = st.pos + 1
        continue
      else if c2 == 125 then
        st.pos = st.pos + 1
        return map
      else
        return _errAt(st.pos, "expected ',' or '}' in object")
      end if
    end while
  else if c == 91 then
    // Array
    if st.depth > MAX_DEPTH then
      return _errAt(st.pos, "maximum nesting depth (" + str(MAX_DEPTH) + ") exceeded")
    end if
    st.pos = st.pos + 1
    _skipWs(st)
    if st.pos < st.stop then
      if st.b[st.pos] == 93 then
        st.pos = st.pos + 1
        return array(0)
      end if
    end if
    cap = 8
    arr = array(cap)
    cnt = 0
    while true
      st.depth = st.depth + 1
      v = _parseValue(st)
      st.depth = st.depth - 1
      if cnt == len(arr) then
        cap = cap * 2
        grown = array(cap)
        copyArray(grown, 0, arr, 0, cnt)
        arr = grown
      end if
      arr[cnt] = v
      cnt = cnt + 1
      _skipWs(st)
      if st.pos >= st.stop then
        return _errAt(st.pos, "unexpected end of input in array")
      end if
      c2 = st.b[st.pos]
      if c2 == 44 then
        st.pos = st.pos + 1
        continue
      else if c2 == 93 then
        st.pos = st.pos + 1
        break
      else
        return _errAt(st.pos, "expected ',' or ']' in array")
      end if
    end while
    ob = array(cnt)
    copyArray(ob, 0, arr, 0, cnt)
    return ob
  else if c == 34 then
    return _parseString(st)
  else if c == 116 then
    if st.pos + 4 <= st.stop then
      if st.b[st.pos + 1] == 114 and st.b[st.pos + 2] == 117 and st.b[st.pos + 3] == 101 then
        st.pos = st.pos + 4
        return true
      end if
    end if
    return _errAt(st.pos, "invalid literal")
  else if c == 102 then
    if st.pos + 5 <= st.stop then
      if st.b[st.pos + 1] == 97 and st.b[st.pos + 2] == 108 and st.b[st.pos + 3] == 115 and st.b[st.pos + 4] == 101 then
        st.pos = st.pos + 5
        return false
      end if
    end if
    return _errAt(st.pos, "invalid literal")
  else if c == 110 then
    if st.pos + 4 <= st.stop then
      if st.b[st.pos + 1] == 117 and st.b[st.pos + 2] == 108 and st.b[st.pos + 3] == 108 then
        st.pos = st.pos + 4
        return
      end if
    end if
    return _errAt(st.pos, "invalid literal")
  else
    isDigit = false
    if c >= 48 and c <= 57 then
      isDigit = true
    end if
    if c == 45 or isDigit then
      return _parseNumber(st)
    end if
    return _errAt(st.pos, "unexpected character")
  end if
end function

// ---------------------------------------------------------------------------
// Internal: serialization helpers
// ---------------------------------------------------------------------------

/// Render a float as the shortest JSON number literal that parses back to the
/// same bit pattern. Non-finite floats return error(2701).
/// @internal
function _formatFloat(f)
  if typeof(f) != "float" then
    return error(JSON_ERR, "cannot stringify non-float value")
  end if
  words = bytes(8)
  bin.writeF64LE(words, 0, f)
  parts = bin.readU64Parts(words, 0)
  lo = parts[0]
  hi = parts[1]
  negative = ((hi >> 31) & 1) == 1
  biased = (hi >> 20) & 2047
  mant = ((hi & 1048575) << 32) | lo
  if biased == 2047 then
    return error(JSON_ERR, "cannot stringify non-finite float")
  end if
  if biased == 0 and mant == 0 then
    if negative then
      return "-0.0"
    end if
    return "0.0"
  end if

  // Exact decimal expansion of mant * 2^exp2.
  exp2 = 0
  if biased == 0 then
    exp2 = -1074
  else
    mant = mant | 4503599627370496
    exp2 = biased - 1075
  end if
  digits = bytes(0)
  decExp = 0
  if exp2 >= 0 then
    digits = bytes(bigint.toDecimal(_bigShiftLeft(bigint.fromInt(mant), exp2)))
    decExp = len(digits)
  else
    k = 0 - exp2
    digits = bytes(bigint.toDecimal(bigint.multiply(bigint.fromInt(mant), _bigPow5(k))))
    decExp = len(digits) - k
  end if

  // Shortest round-trip precision: try 1..17 significant digits.
  best = digits
  bestExp = decExp
  p = 1
  while p <= 17
    cand = _roundDigits(digits, p)
    text = cand[0]
    width = len(text)
    chk = try(_decimalBits(negative, text, decExp + cand[1] - width))
    if typeof(chk) != "error" and chk[0] == lo and chk[1] == hi then
      best = text
      bestExp = decExp + cand[1]
      break
    end if
    p = p + 1
  end while
  while len(best) > 1 and best[len(best) - 1] == 48
    best = bin.sub(best, 0, len(best) - 1)
  end while
  return _renderNumber(negative, best, bestExp)
end function

/// @internal
function _appendIndent(ob, w, level)
  if w > 0 and level > 0 then
    ob.append(stringRepeat(" ", w * level))
  end if
end function

/// Stringify an object key (string/int/bytes) for JSON output.
/// @internal
function _keyString(k)
  kt = typeof(k)
  if kt == "string" then
    return k
  else if kt == "int" then
    return str(k)
  else if kt == "bytes" then
    return decode(k)
  end if
  return error(JSON_ERR, "invalid object key type")
end function

/// @internal
function _pairLess(a, b)
  c = bytesCompare(bytes(a[0]), bytes(b[0]))
  return c < 0
end function

/// @internal
function _sortedPairs(map)
  keys = map.keysArray()
  n = len(keys)
  pairs = array(n)
  i = 0
  while i < n
    pairs[i] = [_keyString(keys[i]), map.get(keys[i])]
    i = i + 1
  end while
  sort.sortBy(pairs, _pairLess)
  return pairs
end function

/// Write one DOM value into the builder. Errors propagate automatically.
/// @internal
function _writeValue(ob, value, pretty, level, w)
  t = typeof(value)
  if t == "void" then
    ob.appendString("null")
  else if t == "bool" then
    if value then
      ob.appendString("true")
    else
      ob.appendString("false")
    end if
  else if t == "int" then
    ob.append(value)
  else if t == "float" then
    ob.appendString(_formatFloat(value))
  else if t == "string" then
    ob.appendString("\"")
    ob.appendString(escape(value))
    ob.appendString("\"")
  else if t == "array" then
    n = len(value)
    if n == 0 then
      ob.appendString("[]")
    else
      ob.appendString("[")
      i = 0
      while i < n
        if i > 0 then
          ob.appendString(",")
        end if
        if pretty then
          ob.appendString("\n")
          _appendIndent(ob, w, level + 1)
        end if
        _writeValue(ob, value[i], pretty, level + 1, w)
        i = i + 1
      end while
      if pretty then
        ob.appendString("\n")
        _appendIndent(ob, w, level)
      end if
      ob.appendString("]")
    end if
  else if t == "struct" then
    if value is hm.HashMap then
      pairs = _sortedPairs(value)
      n = len(pairs)
      if n == 0 then
        ob.appendString("{}")
      else
        ob.appendString("{")
        i = 0
        while i < n
          if i > 0 then
            ob.appendString(",")
          end if
          if pretty then
            ob.appendString("\n")
            _appendIndent(ob, w, level + 1)
          end if
          ob.appendString("\"")
          ob.appendString(escape(pairs[i][0]))
          ob.appendString("\":")
          if pretty then
            ob.appendString(" ")
          end if
          _writeValue(ob, pairs[i][1], pretty, level + 1, w)
          i = i + 1
        end while
        if pretty then
          ob.appendString("\n")
          _appendIndent(ob, w, level)
        end if
        ob.appendString("}")
      end if
    else
      return error(JSON_ERR, "cannot stringify struct value")
    end if
  else
    return error(JSON_ERR, "cannot stringify value of type " + t)
  end if
end function

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse a JSON text (RFC 8259) into a MiniLang DOM.
///
/// Mapping: null -> void, true/false -> bool, integral numbers within the
/// MiniLang int range -> int, every other number -> float (correctly rounded,
/// see the module header), strings -> string, arrays -> array, objects ->
/// std.ds.hashmap.HashMap (string keys). Numbers outside the double range are
/// rejected with error 2701.
/// Duplicate keys: the last occurrence wins. Nesting deeper than MAX_DEPTH
/// (512) is rejected. On invalid input the function returns
/// error(2701, "invalid JSON at byte N: ...") with a 0-based byte offset;
/// the error propagates automatically unless the call is wrapped in try().
/// @param text JSON text as a string.
function parse(text)
  if typeof(text) != "string" then
    return error(JSON_ERR, "parse: expected a string argument")
  end if
  st = _State(bytes(text), 0, len(text), 1)
  v = _parseValue(st)
  _skipWs(st)
  if st.pos < st.stop then
    return _errAt(st.pos, "unexpected trailing characters")
  end if
  return v
end function

/// Parse a JSON text, returning void instead of raising an error.
/// @param text JSON text as a string.
function tryParse(text)
  if typeof(text) != "string" then
    return
  end if
  r = try(parse(text))
  if typeof(r) == "error" then
    return
  end if
  return r
end function

/// Serialize a DOM value to compact JSON.
///
/// Object keys are sorted by UTF-8 byte order, making the output
/// deterministic. Floats use the shortest round-trip representation. Non-finite
/// floats and unsupported values (other structs, bytes, ...) return
/// error(2701, ...).
/// @param value DOM value to serialize.
function stringify(value)
  ob = sb.StringBuilder.new()
  _writeValue(ob, value, false, 0, 0)
  return ob.toString()
end function

/// Serialize a DOM value to indented JSON.
///
/// Same rules as stringify; each nesting level adds `indent` spaces.
/// `indent` may be void (or omitted) for the default of 2; other invalid
/// arguments (non-int or negative) return void.
/// @param value DOM value to serialize.
/// @param indent Spaces per level (int >= 0); optional, defaults to 2.
function stringifyPretty(value, indent as int? = void)
  w = 2
  if typeof(indent) != "void" then
    if indent < 0 then
      return
    end if
    w = indent
  end if
  ob = sb.StringBuilder.new()
  _writeValue(ob, value, true, 0, w)
  return ob.toString()
end function

/// Walk a dotted path into a DOM value.
///
/// Path syntax: `name`, `name[0]`, chained segments such as `a.b[0].c`.
/// Returns void when any segment is missing, when an index is out of range,
/// when the path is malformed, or when a segment is not an int (a JSON null
/// is indistinguishable from absence).
/// @param value DOM value to walk into.
/// @param path Dotted path string.
function get(value, path)
  if typeof(path) != "string" then
    return
  end if
  pb = bytes(path)
  n = len(pb)
  cur = value
  i = 0
  while true
    if typeof(cur) == "void" then
      return
    end if
    segStart = i
    while i < n
      c = pb[i]
      if c == 46 or c == 91 then
        break
      end if
      i = i + 1
    end while
    segLen = i - segStart
    if segLen == 0 then
      // Empty segments are only valid right before an index ("[0]").
      if i >= n then
        return
      end if
      if pb[i] != 91 then
        return
      end if
    else
      if typeof(cur) == "array" then
        return
      end if
      if typeof(cur) == "struct" then
        if cur is hm.HashMap then
          keyStr = decode(slice(pb, segStart, segLen))
          got = cur.get(keyStr)
          if typeof(got) == "void" then
            return
          end if
          cur = got
        else
          return
        end if
      else
        return
      end if
    end if
    while i < n
      if pb[i] != 91 then
        break
      end if
      i = i + 1
      numStart = i
      while i < n
        c2 = pb[i]
        if c2 == 93 or c2 == 46 then
          break
        end if
        i = i + 1
      end while
      if i >= n or pb[i] != 93 then
        return
      end if
      numStr = decode(slice(pb, numStart, i - numStart))
      idx = -1
      nl = len(numStr)
      if nl > 0 and nl <= 18 then
        ok = true
        nb = bytes(numStr)
        j = 0
        while j < nl
          d = nb[j]
          if d < 48 or d > 57 then
            ok = false
            break
          end if
          j = j + 1
        end while
        if ok then
          idx = toNumber(numStr)
        end if
      end if
      if idx < 0 then
        return
      end if
      i = i + 1
      if typeof(cur) != "array" then
        return
      end if
      if idx >= len(cur) then
        return
      end if
      cur = cur[idx]
    end while
    if i >= n then
      return cur
    end if
    if pb[i] == 46 then
      i = i + 1
      continue
    end if
    return
  end while
end function

/// JSON-escape a string's contents without adding surrounding quotes.
///
/// Escapes `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t` and all control bytes
/// below 0x20 as `\u00XX`; other bytes (including UTF-8 sequences) pass
/// through unchanged. Non-string arguments return void.
/// @param text String to escape.
function escape(text)
  if typeof(text) != "string" then
    return
  end if
  ob = sb.StringBuilder.new()
  b = bytes(text)
  n = len(b)
  runStart = -1
  i = 0
  while i < n
    c = b[i]
    plain = true
    if c == 34 or c == 92 then
      plain = false
    else if c < 32 then
      plain = false
    end if
    if not plain then
      if runStart >= 0 then
        ob.appendSlice(text, runStart, i - runStart)
        runStart = -1
      end if
      if c == 34 then
        ob.appendString("\\\"")
      else if c == 92 then
        ob.appendString("\\\\")
      else if c == 8 then
        ob.appendString("\\b")
      else if c == 9 then
        ob.appendString("\\t")
      else if c == 10 then
        ob.appendString("\\n")
      else if c == 12 then
        ob.appendString("\\f")
      else if c == 13 then
        ob.appendString("\\r")
      else
        ob.appendString("\\u00")
        d = c >> 4
        if d > 9 then
          d = d + 87
        else
          d = d + 48
        end if
        ob.appendString(decode(bytes(1, d)))
        d2 = c & 15
        if d2 > 9 then
          d2 = d2 + 87
        else
          d2 = d2 + 48
        end if
        ob.appendString(decode(bytes(1, d2)))
      end if
    else
      if runStart < 0 then
        runStart = i
      end if
    end if
    i = i + 1
  end while
  if runStart >= 0 then
    ob.appendSlice(text, runStart, n - runStart)
  end if
  return ob.toString()
end function

/// Concrete JSON type name of a DOM value.
///
/// Returns "null", "boolean", "int", "float", "string", "array" or "object";
/// anything else yields "unknown". Note: bare calls resolve to the built-in
/// typeName; use the qualified name json.typeName.
/// @param value DOM value to inspect.
function typeName(value)
  t = typeof(value)
  if t == "void" then
    return "null"
  else if t == "bool" then
    return "boolean"
  else if t == "int" then
    return "int"
  else if t == "float" then
    return "float"
  else if t == "string" then
    return "string"
  else if t == "array" then
    return "array"
  else if t == "struct" then
    if value is hm.HashMap then
      return "object"
    end if
  end if
  return "unknown"
end function
