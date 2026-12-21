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

// Ed25519 key generation, signing and signature verification.
//
// Windows CNG has no Ed25519/EdDSA algorithm provider (verified absent on
// Windows 11 build 26300 / 26H2), and the "ed25519" ECCCurnveName property is
// rejected. Windows therefore uses the portable RFC 8032 implementation, which
// covers verification (public data only) plus key derivation and signing.
// Linux uses OpenSSL 3's raw Ed25519 EVP keys for all three operations. MinUX
// has no native Ed25519 support yet: verification reports `false` and the
// key-generation and signing entry points report an error.

//! Provides Ed25519 key generation, signing and verification.

package std.crypto.ed25519

import std.crypto as crypto

#if TARGET_OS == "windows"
import std.crypto._ed25519_soft as edbackend
#else
#if TARGET_OS == "minux"
// No native provider on MinUX yet; see docs/NATIVE_PRIMITIVES.md.
#else
import std.crypto._openssl as edbackend

// OpenSSL 3 raw Ed25519 bridge for key derivation and signing. The symbols
// are redeclared here because the private (underscore-prefixed) helpers of
// _openssl are not callable across module boundaries; signatures match the
// declarations in _openssl so there is no ABI conflict.

/// Track the evp pkey ed25519 value used by this standard-library module.
/// @internal
const EVP_PKEY_ED25519 = 1087

/// Creates new raw Ed25519 private key.
/// @internal
extern function _osslNewRawPrivateKey(kind as int, engine as ptr, key as ptr, keyLength as u64) from "libcrypto.so.3" symbol "EVP_PKEY_new_raw_private_key" returns ptr
/// Returns the raw Ed25519 public key of an imported private key.
/// @internal
extern function _osslGetRawPublicKey(key as ptr, output as ptr, outputLength as bytes) from "libcrypto.so.3" symbol "EVP_PKEY_get_raw_public_key" returns i32
/// Provide the key free operation for this standard-library module.
/// @internal
extern function _osslKeyFree(key as ptr) from "libcrypto.so.3" symbol "EVP_PKEY_free" returns void
/// Allocate a digest context.
/// @internal
extern function _osslMdContextNew() from "libcrypto.so.3" symbol "EVP_MD_CTX_new" returns ptr
/// Release a digest context.
/// @internal
extern function _osslMdContextFree(context as ptr) from "libcrypto.so.3" symbol "EVP_MD_CTX_free" returns void
/// Start a one-shot signature computation.
/// @internal
extern function _osslDigestSignInit(context as ptr, pctx as ptr, digest as ptr, engine as ptr, key as ptr) from "libcrypto.so.3" symbol "EVP_DigestSignInit" returns i32
/// Sign a message in one shot.
/// @internal
extern function _osslDigestSign(context as ptr, signature as ptr, signatureLength as ptr, data as ptr, dataLength as u64) from "libcrypto.so.3" symbol "EVP_DigestSign" returns i32
#endif
#endif

/// Error code returned for invalid Ed25519 arguments.
const ED25519_ERR = 244

/// A raw Ed25519 key pair.
struct KeyPair
  /// 32-byte Ed25519 public key (compressed point).
  publicKey,
  /// 32-byte Ed25519 private seed (RFC 8032 scalar prefix input).
  privateKey
end struct

/// Provide the ed25519 error operation for this standard-library module.
/// @internal
function _error(message)
  return error(ED25519_ERR, message)
end function

/// Write a low 64-bit value into an 8-byte little-endian buffer.
/// @internal
function _putU64(buffer, value)
  i = 0
  while i < 8
    buffer[i] = (value >> (i * 8)) & 0xFF
    i = i + 1
  end while
end function

/// Read a low 64-bit value from an 8-byte little-endian buffer.
/// @internal
function _getU64(buffer)
  value = 0
  i = 7
  while i >= 0
    value = (value << 8) | buffer[i]
    i = i - 1
  end while
  return value
end function

/// Report whether this target provides Ed25519 verification.
function supported()
#if TARGET_OS == "minux"
  return false
#else
  return true
#endif
end function

/// Verify an Ed25519 signature over a raw message.
/// Public keys are 32-byte compressed points and signatures are 64 bytes
/// (`R || S`), matching RFC 8032 and OpenSSH wire encoding.
/// @param publicKey 32-byte Ed25519 public key.
/// @param message Message that was signed.
/// @param signature 64-byte Ed25519 signature.
function verify(publicKey, message, signature)
  if typeof(publicKey) != "bytes" or len(publicKey) != 32 then return false end if
  if typeof(message) != "bytes" then return false end if
  if typeof(signature) != "bytes" or len(signature) != 64 then return false end if
#if TARGET_OS == "minux"
  return false
#else
  return edbackend.ed25519Verify(publicKey, message, signature)
#endif
end function

/// Generate a fresh Ed25519 key pair from the platform CSPRNG.
/// The private key is the 32-byte seed, the public key the compressed point
/// `[seed]B` of RFC 8032.
function keyPair()
#if TARGET_OS == "minux"
  return _error("Ed25519 is not available on this target")
#else
  seed = crypto.secureRandom(32)
  if typeof(seed) == "error" then return seed end if
  publicKey = publicKeyFromSeed(seed)
  if typeof(publicKey) == "error" then
    crypto.secureZero(seed)
    return publicKey
  end if
  return KeyPair(publicKey, seed)
#endif
end function

/// Derive the Ed25519 public key for a 32-byte private seed.
/// @param seed 32-byte RFC 8032 private seed.
function publicKeyFromSeed(seed)
#if TARGET_OS == "windows"
  if typeof(seed) != "bytes" or len(seed) != 32 then return _error("Ed25519 private key must be a 32-byte seed") end if
  publicKey = edbackend.ed25519PublicKeyFromSeed(seed)
  if typeof(publicKey) != "bytes" then return _error("Ed25519 public-key derivation failed") end if
  return publicKey
#else
#if TARGET_OS == "minux"
  return _error("Ed25519 is not available on this target")
#else
  if typeof(seed) != "bytes" or len(seed) != 32 then return _error("Ed25519 private key must be a 32-byte seed") end if
  key = _osslNewRawPrivateKey(EVP_PKEY_ED25519, 0, nativeBytesPtr(seed), 32)
  if key == 0 then return _error("Ed25519 private-key import failed") end if
  publicKey = bytes(32, 0)
  outputLength = bytes(8, 0)
  _putU64(outputLength, 32)
  ok = _osslGetRawPublicKey(key, nativeBytesPtr(publicKey), outputLength) == 1
  produced = _getU64(outputLength)
  crypto.secureZero(outputLength)
  _osslKeyFree(key)
  if not ok or produced != 32 then
    crypto.secureZero(publicKey)
    return _error("Ed25519 public-key derivation failed")
  end if
  return publicKey
#endif
#endif
end function

/// Sign a message with a 32-byte private seed (RFC 8032, section 5.1.6).
/// The result is the 64-byte `R || S` signature.
/// @param privateKey 32-byte Ed25519 private seed.
/// @param message Message that is signed.
function sign(privateKey, message)
#if TARGET_OS == "windows"
  if typeof(privateKey) != "bytes" or len(privateKey) != 32 then return _error("Ed25519 private key must be a 32-byte seed") end if
  if typeof(message) != "bytes" then return _error("Ed25519 message must be bytes") end if
  signature = edbackend.ed25519Sign(privateKey, message)
  if typeof(signature) != "bytes" then return _error("Ed25519 signing failed") end if
  if len(signature) != 64 then
    crypto.secureZero(signature)
    return _error("Ed25519 signing failed")
  end if
  return signature
#else
#if TARGET_OS == "minux"
  return _error("Ed25519 is not available on this target")
#else
  if typeof(privateKey) != "bytes" or len(privateKey) != 32 then return _error("Ed25519 private key must be a 32-byte seed") end if
  if typeof(message) != "bytes" then return _error("Ed25519 message must be bytes") end if
  key = _osslNewRawPrivateKey(EVP_PKEY_ED25519, 0, nativeBytesPtr(privateKey), 32)
  if key == 0 then return _error("Ed25519 private-key import failed") end if
  context = _osslMdContextNew()
  ok = context != 0
  if ok then ok = _osslDigestSignInit(context, 0, 0, 0, key) == 1 end if
  signature = bytes(64, 0)
  signatureLength = bytes(8, 0)
  if ok then
    _putU64(signatureLength, 64)
    ok = _osslDigestSign(context, nativeBytesPtr(signature), nativeBytesPtr(signatureLength), nativeBytesPtr(message), len(message)) == 1
    produced = _getU64(signatureLength)
    if ok then ok = produced == 64 end if
  end if
  if context != 0 then _osslMdContextFree(context) end if
  _osslKeyFree(key)
  crypto.secureZero(signatureLength)
  if not ok then
    crypto.secureZero(signature)
    return _error("Ed25519 signing failed")
  end if
  return signature
#endif
#endif
end function
