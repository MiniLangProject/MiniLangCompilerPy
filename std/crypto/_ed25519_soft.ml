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

// Portable RFC 8032 Ed25519 signature verification, key derivation and
// signing.
//
// This module exists because no tested platform provider exposes Ed25519 on
// Windows: BCrypt has no Ed25519/EdDSA algorithm, even on Windows 11 24H2 and
// later, and the "ed25519" ECCCurnveName property is rejected. Verification
// only consumes public data (public key, message and signature), so a portable
// implementation has no secret-dependent timing requirement. Signing and key
// derivation handle secret scalars with the same plain double-and-add ladder
// and therefore share that limitation; other targets use the native provider
// instead.

//! Provides the internal portable Ed25519 verifier and signer.
package std.crypto._ed25519_soft

import std.crypto as crypto
import std.math.bigint as big

/// A point in extended twisted-Edwards coordinates (X:Y:Z:T).
struct Point
  x,
  y,
  z,
  t
end struct

/// Return p = 2^255 - 19.
/// @internal
function _prime()
  encoded = bytes(32, 0xFF)
  encoded[0] = 0xED
  encoded[31] = 0x7F
  return big.fromUnsignedBytesLE(encoded)
end function

/// Return the order L = 2^252 + 27742317777372353535851937790883648493.
/// @internal
function _order()
  encoded = bytes(32, 0)
  encoded[0] = 0xED
  encoded[1] = 0xD3
  encoded[2] = 0xF5
  encoded[3] = 0x5C
  encoded[4] = 0x1A
  encoded[5] = 0x63
  encoded[6] = 0x12
  encoded[7] = 0x58
  encoded[8] = 0xD6
  encoded[9] = 0x9C
  encoded[10] = 0xF7
  encoded[11] = 0xA2
  encoded[12] = 0xDE
  encoded[13] = 0xF9
  encoded[14] = 0xDE
  encoded[15] = 0x14
  encoded[31] = 0x10
  return big.fromUnsignedBytesLE(encoded)
end function

/// Report whether a scalar is canonical (0 <= value < L).
/// @internal
function _canonical(value, order)
  return big.compare(value, big.fromInt(0)) >= 0 and big.compare(value, order) < 0
end function

/// Return the neutral extended-coordinates point.
/// @internal
function _identity()
  one = big.fromInt(1)
  return Point(big.fromInt(0), one, one, big.fromInt(0))
end function

/// Add two extended-coordinate points with a = -1 (add-2008-hwcd-3).
/// @internal
function _add(left, right, p, context, twiceD)
  a = big.multiplyMod(big.subtract(left.y, left.x), big.subtract(right.y, right.x), context)
  b = big.multiplyMod(big.add(left.y, left.x), big.add(right.y, right.x), context)
  c = big.multiplyMod(big.multiplyMod(left.t, twiceD, context), right.t, context)
  d = big.multiplyMod(big.add(left.z, left.z), right.z, context)
  e = big.mod(big.subtract(b, a), p)
  f = big.mod(big.subtract(d, c), p)
  g = big.mod(big.add(d, c), p)
  h = big.mod(big.add(b, a), p)
  return Point(big.multiplyMod(e, f, context), big.multiplyMod(g, h, context), big.multiplyMod(f, g, context), big.multiplyMod(e, h, context))
end function

/// Double an extended-coordinate point with a = -1 (dbl-2008-hwcd).
/// @internal
function _double(point, p, context)
  a = big.multiplyMod(point.x, point.x, context)
  b = big.multiplyMod(point.y, point.y, context)
  c = big.mod(big.add(big.multiplyMod(point.z, point.z, context), big.multiplyMod(point.z, point.z, context)), p)
  d = big.mod(big.subtract(p, a), p)
  e = big.mod(big.subtract(big.subtract(big.multiplyMod(big.add(point.x, point.y), big.add(point.x, point.y), context), a), b), p)
  g = big.mod(big.add(d, b), p)
  f = big.mod(big.subtract(g, c), p)
  h = big.mod(big.subtract(d, b), p)
  return Point(big.multiplyMod(e, f, context), big.multiplyMod(g, h, context), big.multiplyMod(f, g, context), big.multiplyMod(e, h, context))
end function

/// Multiply a point by a nonnegative scalar with a plain double-and-add ladder.
/// @internal
function _multiply(point, scalar, p, context, twiceD)
  result = _identity()
  addend = point
  remaining = scalar
  zero = big.fromInt(0)
  while big.compare(remaining, zero) > 0
    parts = big.divRem(remaining, big.fromInt(2))
    remaining = parts[0]
    if big.compare(parts[1], zero) > 0 then result = _add(result, addend, p, context, twiceD) end if
    if big.compare(remaining, zero) > 0 then addend = _double(addend, p, context) end if
  end while
  return result
end function

/// Recover the affine x coordinate of a curve point, or return void.
/// @internal
function _recoverX(y, sign, p, context, d, sqrtMinusOne)
  one = big.fromInt(1)
  zero = big.fromInt(0)
  ySquared = big.multiplyMod(y, y, context)
  u = big.mod(big.subtract(ySquared, one), p)
  v = big.mod(big.add(big.multiplyMod(d, ySquared, context), one), p)
  if big.compare(v, zero) == 0 then return void end if
  vSquared = big.multiplyMod(v, v, context)
  vCubed = big.multiplyMod(vSquared, v, context)
  vSeventh = big.multiplyMod(big.multiplyMod(vCubed, vCubed, context), v, context)
  exponentParts = big.divRem(big.subtract(p, big.fromInt(5)), big.fromInt(8))
  exponent = exponentParts[0]
  power = big.modPowWithContext(big.multiplyMod(u, vSeventh, context), exponent, context)
  x = big.multiplyMod(big.multiplyMod(u, vCubed, context), power, context)
  checkParts = big.divRem(big.multiplyMod(v, big.multiplyMod(x, x, context), context), p)
  check = checkParts[1]
  if big.compare(check, u) != 0 then
    negativeU = big.mod(big.subtract(p, u), p)
    if big.compare(check, negativeU) != 0 then return void end if
    x = big.multiplyMod(x, sqrtMinusOne, context)
  end if
  if big.compare(x, zero) == 0 and sign != 0 then return void end if
  oddParts = big.divRem(x, big.fromInt(2))
  odd = big.compare(oddParts[1], one) == 0
  if odd != (sign != 0) then x = big.mod(big.subtract(p, x), p) end if
  return x
end function

/// Decode a compressed Edwards point.
/// @internal
function _decodePoint(encoded, p, context, d, sqrtMinusOne)
  if typeof(encoded) != "bytes" or len(encoded) != 32 then return void end if
  sign = 0
  if (encoded[31] & 0x80) != 0 then sign = 1 end if
  masked = bytes(32, 0)
  copyBytes(masked, 0, encoded, 0, 32)
  masked[31] = masked[31] & 0x7F
  y = big.fromUnsignedBytesLE(masked)
  if big.compare(y, p) >= 0 then return void end if
  x = _recoverX(y, sign, p, context, d, sqrtMinusOne)
  if typeof(x) == "void" then return void end if
  one = big.fromInt(1)
  return Point(x, y, one, big.multiplyMod(x, y, context))
end function

/// Report whether two projective points are equal.
/// @internal
function _equal(left, right, p, context)
  return big.compare(big.multiplyMod(left.x, right.z, context), big.multiplyMod(right.x, left.z, context)) == 0 and
    big.compare(big.multiplyMod(left.y, right.z, context), big.multiplyMod(right.y, left.z, context)) == 0
end function

/// Verify an RFC 8032 Ed25519 signature over a raw message.
/// @internal
function ed25519Verify(publicKey, message, signature)
  if typeof(publicKey) != "bytes" or len(publicKey) != 32 then return false end if
  if typeof(signature) != "bytes" or len(signature) != 64 then return false end if
  if typeof(message) != "bytes" then return false end if

  p = _prime()
  order = _order()
  context = big.prepareModulus(p)

  scalarS = big.fromUnsignedBytesLE(slice(signature, 32, 32))
  if not _canonical(scalarS, order) then return false end if

  // d = -121665/121666 mod p
  inverseDenominator = big.modInverse(big.fromInt(121666), p)
  d = big.mod(big.subtract(p, big.mod(big.multiply(big.fromInt(121665), inverseDenominator), p)), p)
  twiceD = big.mod(big.add(d, d), p)
  // sqrt(-1) = 2^((p-1)/4) mod p
  sqrtParts = big.divRem(big.subtract(p, big.fromInt(1)), big.fromInt(4))
  sqrtExponent = sqrtParts[0]
  sqrtMinusOne = big.modPowWithContext(big.fromInt(2), sqrtExponent, context)

  pointA = _decodePoint(publicKey, p, context, d, sqrtMinusOne)
  if typeof(pointA) == "void" then return false end if
  pointR = _decodePoint(slice(signature, 0, 32), p, context, d, sqrtMinusOne)
  if typeof(pointR) == "void" then return false end if

  // h = SHA-512(R || A || M) mod L
  digest = crypto.sha512(slice(signature, 0, 32) + publicKey + message)
  if typeof(digest) == "error" then return false end if
  scalarH = big.mod(big.fromUnsignedBytesLE(digest), order)

  // Base point B: y = 4/5 mod p, x recovered with sign bit 0.
  baseY = big.mod(big.multiply(big.fromInt(4), big.modInverse(big.fromInt(5), p)), p)
  baseX = _recoverX(baseY, 0, p, context, d, sqrtMinusOne)
  if typeof(baseX) == "void" then return false end if
  base = Point(baseX, baseY, big.fromInt(1), big.multiplyMod(baseX, baseY, context))

  left = _multiply(base, scalarS, p, context, twiceD)
  right = _add(pointR, _multiply(pointA, scalarH, p, context, twiceD), p, context, twiceD)
  crypto.secureZero(digest)
  return _equal(left, right, p, context)
end function

/// Compute the curve constants shared by the portable signer.
/// Returns [p, context, d, twiceD, sqrtMinusOne].
/// @internal
function _curveConstants()
  p = _prime()
  context = big.prepareModulus(p)
  // d = -121665/121666 mod p
  inverseDenominator = big.modInverse(big.fromInt(121666), p)
  d = big.mod(big.subtract(p, big.mod(big.multiply(big.fromInt(121665), inverseDenominator), p)), p)
  twiceD = big.mod(big.add(d, d), p)
  // sqrt(-1) = 2^((p-1)/4) mod p
  sqrtParts = big.divRem(big.subtract(p, big.fromInt(1)), big.fromInt(4))
  sqrtExponent = sqrtParts[0]
  sqrtMinusOne = big.modPowWithContext(big.fromInt(2), sqrtExponent, context)
  return [p, context, d, twiceD, sqrtMinusOne]
end function

/// Return the standard base point B (y = 4/5 mod p, x even), or void.
/// @internal
function _basePoint(constants)
  p = constants[0]
  context = constants[1]
  d = constants[2]
  sqrtMinusOne = constants[4]
  // Base point B: y = 4/5 mod p, x recovered with sign bit 0.
  baseY = big.mod(big.multiply(big.fromInt(4), big.modInverse(big.fromInt(5), p)), p)
  baseX = _recoverX(baseY, 0, p, context, d, sqrtMinusOne)
  if typeof(baseX) == "void" then return void end if
  return Point(baseX, baseY, big.fromInt(1), big.multiplyMod(baseX, baseY, context))
end function

/// Convert a projective extended-coordinate point to affine coordinates.
/// @internal
function _toAffine(point, p, context)
  invZ = big.modInverse(point.z, p)
  x = big.multiplyMod(point.x, invZ, context)
  y = big.multiplyMod(point.y, invZ, context)
  return Point(x, y, big.fromInt(1), big.multiplyMod(x, y, context))
end function

/// Encode a point with the RFC 8032 compressed form: little-endian y plus the
/// low bit of x in the high bit of the last byte. The point must be affine.
/// @internal
function _encodePoint(point)
  encoded = bytes(32, 0)
  yBytes = big.toUnsignedBytesLE(point.y)
  if typeof(yBytes) == "error" then return void end if
  count = len(yBytes)
  if count > 32 then count = 32 end if
  copyBytes(encoded, 0, yBytes, 0, count)
  oddParts = big.divRem(point.x, big.fromInt(2))
  if big.compare(oddParts[1], big.fromInt(1)) == 0 then encoded[31] = encoded[31] | 0x80 end if
  return encoded
end function

/// Clamp the first half of an SHA-512 digest into an Ed25519 scalar
/// (RFC 8032 section 5.1.5).
/// @internal
function _clampScalar(digest)
  scalarBytes = slice(digest, 0, 32)
  scalarBytes[0] = scalarBytes[0] & 248
  scalarBytes[31] = scalarBytes[31] & 127
  scalarBytes[31] = scalarBytes[31] | 64
  return big.fromUnsignedBytesLE(scalarBytes)
end function

/// Encode a canonical scalar as 32 fixed-width little-endian bytes.
/// @internal
function _scalarBytes(value)
  encoded = bytes(32, 0)
  minimal = big.toUnsignedBytesLE(value)
  if typeof(minimal) == "error" then return void end if
  count = len(minimal)
  if count > 32 then count = 32 end if
  copyBytes(encoded, 0, minimal, 0, count)
  return encoded
end function

/// Derive the RFC 8032 public key for a 32-byte seed, or return void.
/// @internal
function ed25519PublicKeyFromSeed(seed)
  if typeof(seed) != "bytes" or len(seed) != 32 then return void end if
  digest = crypto.sha512(seed)
  if typeof(digest) == "error" then return void end if
  constants = _curveConstants()
  scalar = _clampScalar(digest)
  base = _basePoint(constants)
  if typeof(base) == "void" then return void end if
  point = _multiply(base, scalar, constants[0], constants[1], constants[3])
  point = _toAffine(point, constants[0], constants[1])
  encoded = _encodePoint(point)
  crypto.secureZero(digest)
  return encoded
end function

/// Sign a message with a 32-byte RFC 8032 seed, or return void on failure.
/// The signature is the 64-byte `R || S` encoding of RFC 8032 section 5.1.6.
/// @internal
function ed25519Sign(privateKey, message)
  if typeof(privateKey) != "bytes" or len(privateKey) != 32 then return void end if
  if typeof(message) != "bytes" then return void end if

  digest = crypto.sha512(privateKey)
  if typeof(digest) == "error" then return void end if
  scalar = _clampScalar(digest)
  prefix = slice(digest, 32, 32)

  constants = _curveConstants()
  order = _order()
  orderContext = big.prepareModulus(order)
  base = _basePoint(constants)
  if typeof(base) == "void" then return void end if

  // A = [s]B
  pointA = _multiply(base, scalar, constants[0], constants[1], constants[3])
  pointA = _toAffine(pointA, constants[0], constants[1])
  publicKey = _encodePoint(pointA)
  if typeof(publicKey) != "bytes" then return void end if

  // r = SHA-512(prefix || M) mod L
  rDigest = crypto.sha512(prefix + message)
  if typeof(rDigest) == "error" then return void end if
  scalarR = big.mod(big.fromUnsignedBytesLE(rDigest), order)
  crypto.secureZero(rDigest)
  pointR = _multiply(base, scalarR, constants[0], constants[1], constants[3])
  pointR = _toAffine(pointR, constants[0], constants[1])
  encodedR = _encodePoint(pointR)
  if typeof(encodedR) != "bytes" then return void end if

  // k = SHA-512(R || A || M) mod L
  kDigest = crypto.sha512(encodedR + publicKey + message)
  if typeof(kDigest) == "error" then return void end if
  scalarK = big.mod(big.fromUnsignedBytesLE(kDigest), order)
  crypto.secureZero(kDigest)

  // S = (r + k*s) mod L
  scalarS = big.mod(big.add(big.multiplyMod(scalarK, scalar, orderContext), scalarR), order)
  crypto.secureZero(digest)
  scalarSBytes = _scalarBytes(scalarS)
  if typeof(scalarSBytes) != "bytes" then return void end if
  return encodedR + scalarSBytes
end function
