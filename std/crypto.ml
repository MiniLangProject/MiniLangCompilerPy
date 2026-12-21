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

//! Provides the std crypto package.

package std.crypto
#if TARGET_OS == "windows"
import std.crypto._cng as cng
#else
#if TARGET_OS == "minux"
import std.crypto._minux as cng
#elif TARGET_OS == "macos"
import std.crypto._macos as cng
#else
import std.crypto._openssl as cng
#endif
#endif

/// Erase a byte range through the platform's wipe primitive. Windows exposes no
/// dedicated secure-zero export, so the call crosses the kernel32 DLL boundary;
/// generated MiniLang code cannot elide it. Linux and MinUX use explicit_bzero.
/// @internal
#if TARGET_OS == "windows"
extern function _wipeNative(value as ptr, count as u64) from "kernel32.dll" symbol "RtlZeroMemory" returns ptr
#else
#if TARGET_OS == "minux"
extern function _wipeNative(value as ptr, count as u64) from "libminilang_minux.so" symbol "mlc_explicit_bzero" returns void
#elif TARGET_OS == "macos"
extern function _wipeNative(value as ptr, count as u64) from "/usr/lib/libSystem.B.dylib" symbol "explicit_bzero" returns void
#else
extern function _wipeNative(value as ptr, count as u64) from "libc.so.6" symbol "explicit_bzero" returns void
#endif
#endif

/// Track the crypto err value used by this standard-library module.
const CRYPTO_ERR = 240

/// Provide the crypto error operation for this standard-library module.
/// @internal
function _cryptoError(message)
  return error(CRYPTO_ERR, message)
end function

/// Compute SHA-256 through the platform crypto backend.
/// @param input Value supplied for `input`.
function sha256(input)
  if typeof(input) != "bytes" then return _cryptoError("sha256 expects bytes") end if
  output = bytes(32, 0)
  if not cng.hash("SHA256", void, input, output) then return _cryptoError("SHA-256 backend failure") end if
  return output
end function

/// Compute SHA-384 through the platform crypto backend.
/// @param input Value supplied for `input`.
function sha384(input)
  if typeof(input) != "bytes" then return _cryptoError("sha384 expects bytes") end if
  output = bytes(48, 0)
  if not cng.hash("SHA384", void, input, output) then return _cryptoError("SHA-384 backend failure") end if
  return output
end function

/// Compute SHA-512 through the platform crypto backend.
/// @param input Value supplied for `input`.
function sha512(input)
  if typeof(input) != "bytes" then return _cryptoError("sha512 expects bytes") end if
  output = bytes(64, 0)
  if not cng.hash("SHA512", void, input, output) then return _cryptoError("SHA-512 backend failure") end if
  return output
end function

/// Compute HMAC-SHA-256 through the platform crypto backend.
/// @param key Value supplied for `key`.
/// @param input Value supplied for `input`.
function hmacSha256(key, input)
  if typeof(key) != "bytes" or typeof(input) != "bytes" then return _cryptoError("hmacSha256 expects bytes") end if
  output = bytes(32, 0)
  if not cng.hash("SHA256", key, input, output) then return _cryptoError("HMAC-SHA-256 backend failure") end if
  return output
end function

/// Compute HMAC-SHA-384 through the platform crypto backend.
/// @param key Value supplied for `key`.
/// @param input Value supplied for `input`.
function hmacSha384(key, input)
  if typeof(key) != "bytes" or typeof(input) != "bytes" then return _cryptoError("hmacSha384 expects bytes") end if
  output = bytes(48, 0)
  if not cng.hash("SHA384", key, input, output) then return _cryptoError("HMAC-SHA-384 backend failure") end if
  return output
end function

/// Compute HMAC-SHA-512 through the platform crypto backend.
/// @param key Value supplied for `key`.
/// @param input Value supplied for `input`.
function hmacSha512(key, input)
  if typeof(key) != "bytes" or typeof(input) != "bytes" then return _cryptoError("hmacSha512 expects bytes") end if
  output = bytes(64, 0)
  if not cng.hash("SHA512", key, input, output) then return _cryptoError("HMAC-SHA-512 backend failure") end if
  return output
end function

/// Provide the hkdf operation for this standard-library module.
/// @internal
function _hkdf(hashAlgorithm, digestLength, inputKeyMaterial, salt, info, length)
  if typeof(inputKeyMaterial) != "bytes" or typeof(salt) != "bytes" or typeof(info) != "bytes" then
    return _cryptoError("HKDF expects bytes")
  end if
  if typeof(length) != "int" or length < 0 or length > 255 * digestLength then
    return _cryptoError("Invalid HKDF output length")
  end if
  output = bytes(length, 0)
  if not cng.hkdf(hashAlgorithm, digestLength, inputKeyMaterial, salt, info, output) then
    return _cryptoError("HKDF backend failure")
  end if
  return output
end function

/// RFC-5869 HKDF-SHA-256 (extract and expand).
/// @param inputKeyMaterial Value supplied for `inputKeyMaterial`.
/// @param salt Value supplied for `salt`.
/// @param info Value supplied for `info`.
/// @param length Number of elements or bytes to process.
function hkdfSha256(inputKeyMaterial, salt, info, length)
  return _hkdf("SHA256", 32, inputKeyMaterial, salt, info, length)
end function

/// RFC-5869 HKDF-SHA-384 (extract and expand).
/// @param inputKeyMaterial Value supplied for `inputKeyMaterial`.
/// @param salt Value supplied for `salt`.
/// @param info Value supplied for `info`.
/// @param length Number of elements or bytes to process.
function hkdfSha384(inputKeyMaterial, salt, info, length)
  return _hkdf("SHA384", 48, inputKeyMaterial, salt, info, length)
end function

/// RFC-5869 HKDF-SHA-512 (extract and expand).
/// @param inputKeyMaterial Value supplied for `inputKeyMaterial`.
/// @param salt Value supplied for `salt`.
/// @param info Value supplied for `info`.
/// @param length Number of elements or bytes to process.
function hkdfSha512(inputKeyMaterial, salt, info, length)
  return _hkdf("SHA512", 64, inputKeyMaterial, salt, info, length)
end function

/// Provide the pbkdf2 operation for this standard-library module.
/// @internal
function _pbkdf2(hashAlgorithm, password, salt, iterations, length)
  if typeof(password) != "bytes" or typeof(salt) != "bytes" then return _cryptoError("PBKDF2 expects bytes") end if
  if typeof(iterations) != "int" or iterations <= 0 or iterations > 0x7FFFFFFF then return _cryptoError("Invalid PBKDF2 iteration count") end if
  if typeof(length) != "int" or length < 0 or length > 0x7FFFFFFF then return _cryptoError("Invalid PBKDF2 output length") end if
  output = bytes(length, 0)
  if not cng.pbkdf2(hashAlgorithm, password, salt, iterations, output) then return _cryptoError("PBKDF2 backend failure") end if
  return output
end function

/// Derive key material using PBKDF2-HMAC-SHA-256.
/// @param password Value supplied for `password`.
/// @param salt Value supplied for `salt`.
/// @param iterations Value supplied for `iterations`.
/// @param length Number of elements or bytes to process.
function pbkdf2Sha256(password, salt, iterations, length)
  return _pbkdf2("SHA256", password, salt, iterations, length)
end function

/// Derive key material using PBKDF2-HMAC-SHA-384.
/// @param password Value supplied for `password`.
/// @param salt Value supplied for `salt`.
/// @param iterations Value supplied for `iterations`.
/// @param length Number of elements or bytes to process.
function pbkdf2Sha384(password, salt, iterations, length)
  return _pbkdf2("SHA384", password, salt, iterations, length)
end function

/// Obtain cryptographically secure random bytes from the platform provider.
/// @param length Number of elements or bytes to process.
function secureRandom(length)
  if typeof(length) != "int" or length < 0 or length > 0x7FFFFFFF then return _cryptoError("Invalid random length") end if
  output = bytes(length, 0)
  if not cng.random(output) then return _cryptoError("Secure random backend failure") end if
  return output
end function

/// Compare two bytes values without content-dependent early exits.
/// @param a First input value.
/// @param b Second input value.
function constantTimeEquals(a, b)
  if typeof(a) != "bytes" or typeof(b) != "bytes" then return false end if
  return bytesConstantTimeEquals(a, b)
end function

/// In-place erasure through the platform's native wipe primitive (Windows kernel32!RtlZeroMemory, glibc explicit_bzero, MinUX explicit_bzero). The write happens inside an imported native call, so generated code cannot elide it. Callers must still avoid prior copies of key material.
/// @param buffer Buffer to process.
function secureZero(buffer)
  if typeof(buffer) != "bytes" then return false end if
  if len(buffer) > 0 then _wipeNative(nativeBytesPtr(buffer), len(buffer)) end if
  return true
end function

/// Derive the RFC-7748 public key for a 32-byte X25519 private scalar.
/// @param privateKey Value supplied for `privateKey`.
function x25519PublicKey(privateKey)
  if typeof(privateKey) != "bytes" or len(privateKey) != 32 then return _cryptoError("X25519 private key must be 32 bytes") end if
  output = bytes(32, 0)
  if not cng.x25519Public(privateKey, output) then return _cryptoError("X25519 public-key derivation failed") end if
  return output
end function

/// Derive an X25519 shared secret. CNG errors and all-zero weak results are rejected without returning secret bytes.
/// @param privateKey Value supplied for `privateKey`.
/// @param peerPublicKey Value supplied for `peerPublicKey`.
function x25519(privateKey, peerPublicKey)
  if typeof(privateKey) != "bytes" or len(privateKey) != 32 then return _cryptoError("X25519 private key must be 32 bytes") end if
  if typeof(peerPublicKey) != "bytes" or len(peerPublicKey) != 32 then return _cryptoError("X25519 public key must be 32 bytes") end if
  output = bytes(32, 0)
  if not cng.x25519(privateKey, peerPublicKey, output) then return _cryptoError("X25519 agreement failed") end if
  zero = bytes(32, 0)
  weak = bytesConstantTimeEquals(output, zero)
  secureZero(zero)
  if weak then
    secureZero(output)
    return _cryptoError("X25519 rejected a weak public key")
  end if
  return output
end function
