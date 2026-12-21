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

// RSA signature verification through the platform crypto provider.
//
// Public keys are exchanged as raw big-endian modulus and exponent byte
// strings, which is exactly the representation used by SSH (rsa-sha2-256,
// rsa-sha2-512) and JWK. No DER/BER parser runs in MiniLang.

//! Provides RSA PKCS#1 v1.5 and PSS signature verification.

package std.crypto.rsa

import std.crypto as crypto
import std.bytes as bin
import std.math.bigint as bigint
#if TARGET_OS == "windows"
import std.crypto._cng as backend
#else
#if TARGET_OS == "minux"
import std.crypto._minux as backend
#else
import std.crypto._openssl as backend
#endif
#endif

/// A raw RSA key pair in big-endian encoding.
struct KeyPair
  /// Modulus n.
  modulus,
  /// Public exponent e (65537 for generated keys).
  exponent,
  /// Private exponent d.
  d,
  /// First prime factor p.
  p,
  /// Second prime factor q.
  q
end struct

/// Error code returned for invalid RSA arguments or backend failures.
const RSA_ERR = 243

/// Provide the rsa error operation for this standard-library module.
/// @internal
function _error(message)
  return error(RSA_ERR, message)
end function

/// Report whether this target provides native RSA verification.
function supported()
#if TARGET_OS == "minux"
  return false
#else
  return true
#endif
end function

/// Return the digest length for a supported hash name, or zero.
/// @internal
function _digestLength(hashName)
  if hashName == "SHA256" then return 32 end if
  if hashName == "SHA384" then return 48 end if
  if hashName == "SHA512" then return 64 end if
  return 0
end function

/// Hash a message with the named SHA-2 family digest.
/// @internal
function _hash(message, hashName)
  if hashName == "SHA256" then return crypto.sha256(message) end if
  if hashName == "SHA384" then return crypto.sha384(message) end if
  return crypto.sha512(message)
end function

/// Report whether a raw public key is plausible for the platform provider.
/// @internal
function _validKey(modulus, exponent)
  if typeof(modulus) != "bytes" or len(modulus) < 64 then return false end if
  if typeof(exponent) != "bytes" or len(exponent) == 0 or len(exponent) > 8 then return false end if
  if modulus[0] == 0 then return false end if
  return true
end function

/// Validate the common digest, signature and key arguments.
/// @internal
function _validPair(modulus, exponent, digest, signature, hashName)
  length = _digestLength(hashName)
  if length == 0 then return false end if
  if not _validKey(modulus, exponent) then return false end if
  if typeof(digest) != "bytes" or len(digest) != length then return false end if
  if typeof(signature) != "bytes" or len(signature) != len(modulus) then return false end if
  return true
end function

/// Verify a PKCS#1 v1.5 signature over a precomputed digest.
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param digest Digest of the signed message.
/// @param signature Big-endian signature of modulus length.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
function verifyPkcs1Digest(modulus, exponent, digest, signature, hashName = "SHA256")
  if not _validPair(modulus, exponent, digest, signature, hashName) then return false end if
  return backend.rsaVerifyPkcs1(modulus, exponent, digest, signature, hashName)
end function

/// Verify a PKCS#1 v1.5 signature over a message (rsa-sha2-256/384/512).
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param message Message that was signed.
/// @param signature Big-endian signature of modulus length.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
function verifyPkcs1(modulus, exponent, message, signature, hashName = "SHA256")
  if typeof(message) != "bytes" then return _error("RSA message must be bytes") end if
  if _digestLength(hashName) == 0 then return _error("RSA hash must be SHA256, SHA384 or SHA512") end if
  digest = _hash(message, hashName)
  if typeof(digest) == "error" then return digest end if
  ok = verifyPkcs1Digest(modulus, exponent, digest, signature, hashName)
  crypto.secureZero(digest)
  return ok
end function

/// Verify a PSS signature over a precomputed digest.
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param digest Digest of the signed message.
/// @param signature Big-endian signature of modulus length.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
/// @param saltLength PSS salt length in bytes.
function verifyPssDigest(modulus, exponent, digest, signature, hashName = "SHA256", saltLength = 32)
#if TARGET_OS == "minux"
  return false
#else
  if typeof(saltLength) != "int" or saltLength < 0 then return false end if
  if not _validPair(modulus, exponent, digest, signature, hashName) then return false end if
  return backend.rsaVerifyPss(modulus, exponent, digest, signature, hashName, saltLength)
#endif
end function

/// Verify a PSS signature over a message.
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param message Message that was signed.
/// @param signature Big-endian signature of modulus length.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
/// @param saltLength PSS salt length in bytes.
function verifyPss(modulus, exponent, message, signature, hashName = "SHA256", saltLength = 32)
  if typeof(message) != "bytes" then return _error("RSA message must be bytes") end if
  if _digestLength(hashName) == 0 then return _error("RSA hash must be SHA256, SHA384 or SHA512") end if
  digest = _hash(message, hashName)
  if typeof(digest) == "error" then return digest end if
  ok = verifyPssDigest(modulus, exponent, digest, signature, hashName, saltLength)
  crypto.secureZero(digest)
  return ok
end function

/// Report whether a private key triple has plausible lengths.
/// @internal
function _validPrivate(modulus, exponent, d)
  if not _validKey(modulus, exponent) then return false end if
  if typeof(d) != "bytes" or len(d) < 2 then return false end if
  for i = 0 to len(d) - 1
    if d[i] != 0 then return true end if
  end for
  return false
end function

/// Return a one-byte buffer holding the given value.
/// @internal
function _oneByte(value)
  result = bytes(1, 0)
  result[0] = value
  return result
end function

/// Reverse a byte string, mapping big-endian keys onto little-endian limbs.
/// @internal
function _reverseBytes(input)
  n = len(input)
  result = bytes(n, 0)
  for i = 0 to n - 1
    result[i] = input[n - 1 - i]
  end for
  return result
end function

/// Convert a big-endian byte string into a non-negative bigint.
/// @internal
function _bigFromBigEndian(input)
  return bigint.fromUnsignedBytesLE(_reverseBytes(input))
end function

/// Convert a bigint into a fixed-width big-endian byte string.
/// @internal
function _bigToBigEndian(value, width)
  raw = _reverseBytes(bigint.toUnsignedBytesLE(value))
  result = bytes(width, 0)
  if len(raw) >= width then
    start = len(raw) - width
    for i = 0 to width - 1
      result[i] = raw[start + i]
    end for
  else
    start = width - len(raw)
    for i = 0 to len(raw) - 1
      result[start + i] = raw[i]
    end for
  end if
  return result
end function

/// Count trailing zero bits of a little-endian magnitude.
/// @internal
function _trailingZeroBits(le)
  for i = 0 to len(le) - 1
    if le[i] != 0 then
      for j = 0 to 7
        if (le[i] & (1 << j)) != 0 then return i * 8 + j end if
      end for
    end if
  end for
  return len(le) * 8
end function

/// Shift a little-endian magnitude right by whole and partial bits.
/// @internal
function _shiftRight(le, shift)
  byteShift = shift >> 3
  bitShift = shift & 7
  n = len(le)
  if byteShift >= n then return bigint.fromInt(0) end if
  result = bytes(n - byteShift, 0)
  for i = 0 to len(result) - 1
    low = le[i + byteShift] >> bitShift
    high = 0
    if bitShift != 0 and i + byteShift + 1 < n then
      high = (le[i + byteShift + 1] << (8 - bitShift)) & 255
    end if
    result[i] = (low | high) & 255
  end for
  return bigint.fromUnsignedBytesLE(result)
end function

/// Report whether an odd integer below 1000 divides the candidate.
/// @internal
function _hasSmallFactor(candidate)
  zero = bigint.fromInt(0)
  d = 3
  while d < 1000
    if bigint.compare(bigint.divRem(candidate, bigint.fromInt(d))[1], zero) == 0 then
      return true
    end if
    d = d + 2
  end while
  return false
end function

/// Run one Miller-Rabin round with the given base.
/// @internal
function _passesMillerRabin(candidate, base)
  one = bigint.fromInt(1)
  n1 = bigint.subtract(candidate, one)
  le = bigint.toUnsignedBytesLE(n1)
  s = _trailingZeroBits(le)
  d = _shiftRight(le, s)
  x = bigint.modPow(bigint.fromInt(base), d, candidate)
  if bigint.compare(x, one) == 0 then return true end if
  if bigint.compare(x, n1) == 0 then return true end if
  i = 1
  while i < s
    x = bigint.mod(bigint.multiply(x, x), candidate)
    if bigint.compare(x, n1) == 0 then return true end if
    if bigint.compare(x, one) == 0 then return false end if
    i = i + 1
  end while
  return false
end function

/// Draw a random odd candidate of exactly the requested bit length.
/// @internal
function _randomCandidate(bits)
  count = (bits + 7) >> 3
  raw = crypto.secureRandom(count)
  if typeof(raw) == "error" then return raw end if
  raw[0] = raw[0] | 0xC0
  raw[count - 1] = raw[count - 1] | 1
  return _bigFromBigEndian(raw)
end function

/// Draw a random probable prime with the requested bit length.
/// @internal
function _randomPrime(bits)
  bases = [2, 3, 5, 7, 11, 13, 17]
  attempts = 0
  candidate = bigint.fromInt(0)
  while true
    candidate = _randomCandidate(bits)
    if typeof(candidate) == "error" then return candidate end if
    prime = true
    if _hasSmallFactor(candidate) then
      prime = false
    else
      for i = 0 to len(bases) - 1
        if prime and not _passesMillerRabin(candidate, bases[i]) then
          prime = false
        end if
      end for
    end if
    if prime then return candidate end if
    attempts = attempts + 1
    if attempts > 100000 then return _error("RSA prime generation did not converge") end if
  end while
end function

/// Generate an RSA key pair with the requested modulus size.
/// @param bits Modulus size in bits, a multiple of 8 between 512 and 4096.
function generateKeyPair(bits = 2048)
  if typeof(bits) != "int" or bits < 512 or bits > 4096 or (bits & 7) != 0 then
    return _error("RSA key size must be a multiple of 8 between 512 and 4096 bits")
  end if
  half = bits >> 1
  one = bigint.fromInt(1)
  e = bigint.fromInt(65537)
  found = false
  p = bigint.fromInt(0)
  q = bigint.fromInt(0)
  n = bigint.fromInt(0)
  d = bigint.fromInt(0)
  while not found
    p = _randomPrime(half)
    if typeof(p) == "error" then return p end if
    q = _randomPrime(half)
    if typeof(q) == "error" then return q end if
    if bigint.compare(p, q) != 0 then
      candidate = bigint.multiply(p, q)
      if bigint.bitLength(candidate) == bits then
        phi = bigint.multiply(bigint.subtract(p, one), bigint.subtract(q, one))
        inverse = try(bigint.modInverse(e, phi))
        if typeof(inverse) != "error" then
          n = candidate
          d = inverse
          found = true
        end if
      end if
    end if
  end while
  width = (bits + 7) >> 3
  return KeyPair(_bigToBigEndian(n, width), bin.fromHex("010001"),
                 _bigToBigEndian(d, width), _bigToBigEndian(p, half >> 3),
                 _bigToBigEndian(q, half >> 3))
end function

/// Return the PKCS#1 v1.5 DigestInfo prefix of a supported hash name.
/// @internal
function _digestInfoPrefix(hashName)
  if hashName == "SHA256" then return bin.fromHex("3031300d060960864801650304020105000420") end if
  if hashName == "SHA384" then return bin.fromHex("3041300d060960864801650304020205000430") end if
  return bin.fromHex("3051300d060960864801650304020305000440")
end function

/// Expand a seed with MGF1 to the requested length.
/// @internal
function _mgf1(seed, length, hashName)
  hLen = _digestLength(hashName)
  result = bytes(length, 0)
  encoded = bytes(4, 0)
  counter = 0
  filled = 0
  while filled < length
    encoded[0] = (counter >> 24) & 255
    encoded[1] = (counter >> 16) & 255
    encoded[2] = (counter >> 8) & 255
    encoded[3] = counter & 255
    block = _hash(bin.concat(seed, encoded), hashName)
    if typeof(block) == "error" then return block end if
    take = hLen
    if filled + take > length then take = length - filled end if
    for i = 0 to take - 1
      result[filled + i] = block[i]
    end for
    filled = filled + take
    counter = counter + 1
  end while
  return result
end function

/// Sign a precomputed digest with PKCS#1 v1.5 padding.
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param d Big-endian RSA private exponent.
/// @param digest Digest to sign.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
function signPkcs1Digest(modulus, exponent, d, digest, hashName = "SHA256")
  if _digestLength(hashName) == 0 then return _error("RSA hash must be SHA256, SHA384 or SHA512") end if
  if not _validPrivate(modulus, exponent, d) then return _error("Invalid RSA private key") end if
  if typeof(digest) != "bytes" or len(digest) != _digestLength(hashName) then
    return _error("RSA digest length mismatch")
  end if
  k = len(modulus)
  info = bin.concat(_digestInfoPrefix(hashName), digest)
  if k < len(info) + 11 then return _error("RSA modulus too small for the digest") end if
  em = bytes(k, 0)
  em[1] = 1
  for i = 2 to k - len(info) - 2
    em[i] = 255
  end for
  em[k - len(info) - 1] = 0
  for i = 0 to len(info) - 1
    em[k - len(info) + i] = info[i]
  end for
  signature = bigint.modPow(_bigFromBigEndian(em), _bigFromBigEndian(d), _bigFromBigEndian(modulus))
  return _bigToBigEndian(signature, k)
end function

/// Sign a precomputed digest with PSS padding (RFC 8017).
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param d Big-endian RSA private exponent.
/// @param digest Digest to sign.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
/// @param saltLength PSS salt length in bytes.
function signPssDigest(modulus, exponent, d, digest, hashName = "SHA256", saltLength = 32)
  if _digestLength(hashName) == 0 then return _error("RSA hash must be SHA256, SHA384 or SHA512") end if
  if not _validPrivate(modulus, exponent, d) then return _error("Invalid RSA private key") end if
  if typeof(saltLength) != "int" or saltLength < 0 then
    return _error("RSA PSS salt length must be a non-negative int")
  end if
  hLen = _digestLength(hashName)
  if typeof(digest) != "bytes" or len(digest) != hLen then
    return _error("RSA digest length mismatch")
  end if
  n = _bigFromBigEndian(modulus)
  emBits = bigint.bitLength(n) - 1
  emLen = (emBits + 7) >> 3
  if emLen < hLen + saltLength + 2 then return _error("RSA modulus too small for the PSS salt") end if
  salt = crypto.secureRandom(saltLength)
  if typeof(salt) == "error" then return salt end if
  mprime = bin.concat(bin.concat(bytes(8, 0), digest), salt)
  h = _hash(mprime, hashName)
  if typeof(h) == "error" then return h end if
  db = bin.concat(bin.concat(bytes(emLen - saltLength - hLen - 2, 0), _oneByte(1)), salt)
  mask = _mgf1(h, emLen - hLen - 1, hashName)
  if typeof(mask) == "error" then return mask end if
  masked = bin.xor(db, mask)
  extra = 8 * emLen - emBits
  if extra > 0 then
    masked[0] = masked[0] & (255 >> extra)
  end if
  em = bin.concat(bin.concat(masked, h), _oneByte(0xBC))
  k = len(modulus)
  while len(em) < k
    em = bin.concat(_oneByte(0), em)
  end while
  signature = bigint.modPow(_bigFromBigEndian(em), _bigFromBigEndian(d), n)
  return _bigToBigEndian(signature, k)
end function

/// Sign a message with PKCS#1 v1.5 padding (rsa-sha2-256/384/512).
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param d Big-endian RSA private exponent.
/// @param message Message to sign.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
function signPkcs1(modulus, exponent, d, message, hashName = "SHA256")
  if typeof(message) != "bytes" then return _error("RSA message must be bytes") end if
  if _digestLength(hashName) == 0 then return _error("RSA hash must be SHA256, SHA384 or SHA512") end if
  digest = _hash(message, hashName)
  if typeof(digest) == "error" then return digest end if
  signature = signPkcs1Digest(modulus, exponent, d, digest, hashName)
  crypto.secureZero(digest)
  return signature
end function

/// Sign a message with PSS padding.
/// @param modulus Big-endian RSA modulus n.
/// @param exponent Big-endian RSA public exponent e.
/// @param d Big-endian RSA private exponent.
/// @param message Message to sign.
/// @param hashName `SHA256`, `SHA384` or `SHA512`.
/// @param saltLength PSS salt length in bytes.
function signPss(modulus, exponent, d, message, hashName = "SHA256", saltLength = 32)
  if typeof(message) != "bytes" then return _error("RSA message must be bytes") end if
  if _digestLength(hashName) == 0 then return _error("RSA hash must be SHA256, SHA384 or SHA512") end if
  digest = _hash(message, hashName)
  if typeof(digest) == "error" then return digest end if
  signature = signPssDigest(modulus, exponent, d, digest, hashName, saltLength)
  crypto.secureZero(digest)
  return signature
end function
