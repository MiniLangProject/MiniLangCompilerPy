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

// Ed25519 signature verification.
//
// Windows CNG has no Ed25519/EdDSA algorithm provider (verified absent on
// Windows 11 build 26300 / 26H2), and the "ed25519" ECCCurnveName property is
// rejected. Windows therefore uses the portable RFC 8032 verifier, which only
// touches public data. Linux uses OpenSSL 3's raw Ed25519 EVP keys. MinUX has
// no native Ed25519 support yet and reports `false`.

//! Provides Ed25519 signature verification.

package std.crypto.ed25519

#if TARGET_OS == "windows"
import std.crypto._ed25519_soft as edbackend
#else
#if TARGET_OS == "minux"
// No native provider on MinUX yet; see docs/NATIVE_PRIMITIVES.md.
#else
import std.crypto._openssl as edbackend
#endif
#endif

/// Error code returned for invalid Ed25519 arguments.
const ED25519_ERR = 244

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
