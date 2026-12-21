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

//! Provides ECDSA-P256 key generation, signing and verification backed by the
//! platform crypto provider.

package std.crypto.ecdsa_p256

import std.crypto as crypto
#if TARGET_OS == "windows"
import std.crypto._cng as backend
#else
#if TARGET_OS == "minux"
import std.crypto._minux as backend
#elif TARGET_OS == "macos"
import std.crypto._macos as backend
#else
import std.crypto._openssl as backend
#endif
#endif

/// Error code returned for invalid ECDSA-P256 arguments or backend failures.
const ECDSA_P256_ERR = 242

/// A raw P-256 key pair. The private key is a 32-byte big-endian scalar and the
/// public key is the 64-byte big-endian affine point X||Y.
struct KeyPair
  /// Nonzero 32-byte private scalar.
  privateKey,
  /// Public point as X||Y.
  publicKey
end struct

/// Provide the ecdsa error operation for this standard-library module.
/// @internal
function _error(message)
  return error(ECDSA_P256_ERR, message)
end function

/// Reports whether a byte string contains at least one nonzero byte.
/// @internal
function _nonZero(value, expectedLength)
  if typeof(value) != "bytes" or len(value) != expectedLength then return false end if
  for i = 0 to len(value) - 1
    if value[i] != 0 then return true end if
  end for
  return false
end function

/// Report whether this target provides native P-256 key generation and signing.
function supportedSigning()
#if TARGET_OS == "minux"
  return false
#else
  return true
#endif
end function

/// Generate a P-256 key pair with the platform provider.
function generateKeyPair()
#if TARGET_OS == "minux"
  return _error("ECDSA-P256 key generation is not available on this target")
#else
  privateKey = bytes(32, 0)
  publicKey = bytes(64, 0)
  if not backend.ecdsaP256GenerateKey(privateKey, publicKey) then
    crypto.secureZero(privateKey)
    crypto.secureZero(publicKey)
    return _error("ECDSA-P256 key generation failed")
  end if
  return KeyPair(privateKey, publicKey)
#endif
end function

/// Sign a precomputed 32-byte digest.
/// The public key is required because Windows CNG imports a private key only as
/// a complete X||Y||d blob.
/// @param privateKey Nonzero 32-byte private scalar.
/// @param publicKey Matching 64-byte X||Y public point.
/// @param digest 32-byte digest to sign.
function signDigest(privateKey, publicKey, digest)
#if TARGET_OS == "minux"
  return _error("ECDSA-P256 signing is not available on this target")
#else
  if not _nonZero(privateKey, 32) then return _error("ECDSA-P256 private key must be a nonzero 32-byte scalar") end if
  if not _nonZero(publicKey, 64) then return _error("ECDSA-P256 public key must be a 64-byte X||Y point") end if
  if typeof(digest) != "bytes" or len(digest) != 32 then return _error("ECDSA-P256 digest must be 32 bytes") end if
  signature = bytes(64, 0)
  if not backend.ecdsaP256Sign(privateKey, publicKey, digest, signature) then
    crypto.secureZero(signature)
    return _error("ECDSA-P256 signing failed")
  end if
  return signature
#endif
end function

/// Hash a message with SHA-256 and sign it.
/// @param privateKey Nonzero 32-byte private scalar.
/// @param publicKey Matching 64-byte X||Y public point.
/// @param message Message whose SHA-256 digest is signed.
function sign(privateKey, publicKey, message)
  if typeof(message) != "bytes" then return _error("ECDSA-P256 message must be bytes") end if
  digest = crypto.sha256(message)
  if typeof(digest) == "error" then return digest end if
  signature = signDigest(privateKey, publicKey, digest)
  crypto.secureZero(digest)
  return signature
end function

/// Verify a precomputed 32-byte digest.
/// @param publicKey Raw P-256 public key.
/// @param digest 32-byte digest that was signed.
/// @param signature Raw IEEE-P1363 signature.
function verifyDigest(publicKey, digest, signature)
  if typeof(publicKey) != "bytes" or len(publicKey) != 64 then return false end if
  if typeof(digest) != "bytes" or len(digest) != 32 then return false end if
  if typeof(signature) != "bytes" or len(signature) != 64 then return false end if
  return backend.ecdsaP256Verify(publicKey, digest, signature)
end function

/// Verify a SHA-256 ECDSA-P256 signature.
/// Public keys use the 64-byte big-endian X||Y representation. Signatures use
/// the fixed-width 64-byte IEEE-P1363 r||s representation.
/// @param publicKey Raw P-256 public key.
/// @param message Message whose signature is checked.
/// @param signature Raw IEEE-P1363 signature.
function verify(publicKey, message, signature)
  if typeof(publicKey) != "bytes" or len(publicKey) != 64 then return false end if
  if typeof(message) != "bytes" then return false end if
  if typeof(signature) != "bytes" or len(signature) != 64 then return false end if
  digest = crypto.sha256(message)
  if typeof(digest) == "error" then return false end if
  ok = backend.ecdsaP256Verify(publicKey, digest, signature)
  crypto.secureZero(digest)
  return ok
end function
