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
#if TARGET_OS == "windows"
import std.crypto._cng as backend
#else
#if TARGET_OS == "minux"
import std.crypto._minux as backend
#else
import std.crypto._openssl as backend
#endif
#endif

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
