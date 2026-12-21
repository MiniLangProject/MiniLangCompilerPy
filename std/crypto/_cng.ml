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

// Internal Windows CNG bridge.  Public callers use std.crypto and
// std.crypto.aes_gcm; this module only marshals validated byte buffers into
// BCrypt.  Cryptographic transformations never run in MiniLang loops.
//! Provides the std crypto _cng package.

package std.crypto._cng

/// Provide the bcrypt open algorithm provider operation for this standard-library module.
/// @internal
extern function BCryptOpenAlgorithmProvider(result as bytes, algorithm as wstr, implementation as ptr, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt close algorithm provider operation for this standard-library module.
/// @internal
extern function BCryptCloseAlgorithmProvider(handle as ptr, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt hash operation for this standard-library module.
/// @internal
extern function BCryptHash(handle as ptr, secret as ptr, secretLength as u32, input as ptr, inputLength as u32, output as ptr, outputLength as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt gen random operation for this standard-library module.
/// @internal
extern function BCryptGenRandom(handle as ptr, output as ptr, outputLength as u32, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt set property w operation for this standard-library module.
/// @internal
extern function BCryptSetPropertyW(handle as ptr, property as wstr, value as wstr, valueLength as u32, flags as u32) from "bcrypt.dll" symbol "BCryptSetProperty" returns i32
/// Provide the bcrypt set property bytes operation for this standard-library module.
/// @internal
extern function BCryptSetPropertyBytes(handle as ptr, property as wstr, value as bytes, valueLength as u32, flags as u32) from "bcrypt.dll" symbol "BCryptSetProperty" returns i32
/// Provide the bcrypt generate symmetric key operation for this standard-library module.
/// @internal
extern function BCryptGenerateSymmetricKey(handle as ptr, result as bytes, keyObject as ptr, keyObjectLength as u32, secret as ptr, secretLength as u32, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt destroy key operation for this standard-library module.
/// @internal
extern function BCryptDestroyKey(handle as ptr) from "bcrypt.dll" returns i32
/// Provide the bcrypt encrypt operation for this standard-library module.
/// @internal
extern function BCryptEncrypt(key as ptr, input as ptr, inputLength as u32, paddingInfo as ptr, iv as ptr, ivLength as u32, output as ptr, outputLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt decrypt operation for this standard-library module.
/// @internal
extern function BCryptDecrypt(key as ptr, input as ptr, inputLength as u32, paddingInfo as ptr, iv as ptr, ivLength as u32, output as ptr, outputLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt key derivation operation for this standard-library module.
/// @internal
extern function BCryptKeyDerivation(key as ptr, parameters as ptr, output as ptr, outputLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt import key pair operation for this standard-library module.
/// @internal
extern function BCryptImportKeyPair(algorithm as ptr, importKey as ptr, blobType as wstr, result as bytes, input as ptr, inputLength as u32, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt export key operation for this standard-library module.
/// @internal
extern function BCryptExportKey(key as ptr, exportKey as ptr, blobType as wstr, output as ptr, outputLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt secret agreement operation for this standard-library module.
/// @internal
extern function BCryptSecretAgreement(privateKey as ptr, publicKey as ptr, result as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt derive key operation for this standard-library module.
/// @internal
extern function BCryptDeriveKey(secret as ptr, kdf as wstr, parameters as ptr, output as ptr, outputLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt destroy secret operation for this standard-library module.
/// @internal
extern function BCryptDestroySecret(secret as ptr) from "bcrypt.dll" returns i32
/// Provide the bcrypt derive key pbkdf2 operation for this standard-library module.
/// @internal
extern function BCryptDeriveKeyPBKDF2(provider as ptr, password as ptr, passwordLength as u32, salt as ptr, saltLength as u32, iterations as u64, output as ptr, outputLength as u32, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt generate key pair operation for this standard-library module.
/// @internal
extern function BCryptGenerateKeyPair(algorithm as ptr, result as bytes, keyLength as u32, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt finalize key pair operation for this standard-library module.
/// @internal
extern function BCryptFinalizeKeyPair(key as ptr, flags as u32) from "bcrypt.dll" returns i32
/// Provide the bcrypt sign hash operation for this standard-library module.
/// @internal
extern function BCryptSignHash(key as ptr, paddingInfo as ptr, hash as ptr, hashLength as u32, signature as ptr, signatureLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" returns i32
/// Verify an asymmetric signature over a caller-supplied digest.
/// @internal
extern function BCryptVerifySignature(key as ptr, paddingInfo as ptr, hash as ptr, hashLength as u32, signature as ptr, signatureLength as u32, flags as u32) from "bcrypt.dll" returns i32

/// Track the bcrypt alg handle hmac flag value used by this standard-library module.
/// @internal
const BCRYPT_ALG_HANDLE_HMAC_FLAG = 0x00000008
/// Track the bcrypt use system preferred rng value used by this standard-library module.
/// @internal
const BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002
/// Track the bcrypt kdf hkdf info value used by this standard-library module.
/// @internal
const BCRYPT_KDF_HKDF_INFO = 0x14
/// Track the bcrypt ecdh public generic magic value used by this standard-library module.
/// @internal
const BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC = 0x504B4345
/// Track the bcrypt ecdh private generic magic value used by this standard-library module.
/// @internal
const BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC = 0x564B4345
/// Magic used by a CNG P-256 ECDSA public-key blob.
/// @internal
const BCRYPT_ECDSA_PUBLIC_P256_MAGIC = 0x31534345
/// Magic used by a CNG P-256 ECDSA private-key blob.
/// @internal
const BCRYPT_ECDSA_PRIVATE_P256_MAGIC = 0x32534345
/// Magic used by a CNG raw RSA public-key blob (big-endian "RSA1").
/// @internal
const BCRYPT_RSAPUBLIC_MAGIC = 0x31415352
/// Padding flag selecting PKCS#1 v1.5 in `BCryptVerifySignature`.
/// @internal
const BCRYPT_PAD_PKCS1 = 0x00000002
/// Padding flag selecting PSS in `BCryptVerifySignature`.
/// @internal
const BCRYPT_PAD_PSS = 0x00000008

/// Encode a low 64-bit native address into a C structure.
/// @internal
function _putPtr(buffer, offset, value)
  for i = 0 to 7
    buffer[offset + i] = (value >> (i * 8)) & 0xFF
  end for
end function

/// Provide the put u32 operation for this standard-library module.
/// @internal
function _putU32(buffer, offset, value)
  buffer[offset] = value & 0xFF
  buffer[offset + 1] = (value >> 8) & 0xFF
  buffer[offset + 2] = (value >> 16) & 0xFF
  buffer[offset + 3] = (value >> 24) & 0xFF
end function

/// Returns get ptr.
/// @internal
function _getPtr(buffer)
  value = 0
  for i = 0 to 7
    value = value | (buffer[i] << (i * 8))
  end for
  return value
end function

/// Returns get u32.
/// @internal
function _getU32(buffer)
  return buffer[0] | (buffer[1] << 8) | (buffer[2] << 16) | (buffer[3] << 24)
end function

/// Provide the zero operation for this standard-library module.
/// @internal
function _zero(buffer)
  if typeof(buffer) == "bytes" and len(buffer) > 0 then
    fillBytes(buffer, 0, len(buffer), 0)
  end if
end function

/// Run SHA-2 or HMAC-SHA-2 through the BCrypt one-shot hash API.
/// @internal
function hash(algorithm, key, input, output)
  // Windows 10+ exposes immutable SHA-2 algorithm pseudo-handles. BCryptHash
  // accepts them directly, avoiding provider discovery/open/close on every
  // one-shot hash; the HMAC handles are distinct from plain SHA handles.
  provider = 0
  if algorithm == "SHA256" then
    if typeof(key) == "bytes" then provider = 0xB1 else provider = 0x41 end if
  else if algorithm == "SHA384" then
    if typeof(key) == "bytes" then provider = 0xC1 else provider = 0x51 end if
  else if algorithm == "SHA512" then
    if typeof(key) == "bytes" then provider = 0xD1 else provider = 0x61 end if
  end if
  if provider == 0 then
    _zero(output)
    return false
  end if
  secretPtr = 0
  secretLength = 0
  if typeof(key) == "bytes" then
    secretPtr = nativeBytesPtr(key)
    secretLength = len(key)
  end if
  status = BCryptHash(provider, secretPtr, secretLength, nativeBytesPtr(input), len(input), nativeBytesPtr(output), len(output))
  ok = status == 0
  if not ok then _zero(output) end if
  return ok
end function

/// Fill output with bytes from the system-preferred CNG random provider.
/// @internal
function random(output)
  if len(output) == 0 then return true end if
  status = BCryptGenRandom(0, nativeBytesPtr(output), len(output), BCRYPT_USE_SYSTEM_PREFERRED_RNG)
  if status != 0 then _zero(output) end if
  return status == 0
end function

/// Derive PBKDF2 output with the native CNG password-based KDF.
/// @internal
function pbkdf2(hashAlgorithm, password, salt, iterations, output)
  providerBytes = bytes(8, 0)
  status = BCryptOpenAlgorithmProvider(providerBytes, hashAlgorithm, 0, BCRYPT_ALG_HANDLE_HMAC_FLAG)
  provider = _getPtr(providerBytes)
  ok = status == 0 and provider != 0
  if ok and len(output) > 0 then
    status = BCryptDeriveKeyPBKDF2(provider, nativeBytesPtr(password), len(password), nativeBytesPtr(salt), len(salt), iterations, nativeBytesPtr(output), len(output), 0)
    ok = status == 0
  end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  if not ok then _zero(output) end if
  return ok
end function

/// Derive HKDF output using the native CNG HKDF provider.
/// @internal
function hkdf(hashAlgorithm, digestLength, inputKeyMaterial, salt, info, output)
  providerBytes = bytes(8, 0)
  keyBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  parameter = bytes(16, 0)
  descriptor = bytes(16, 0)
  effectiveSalt = salt
  if len(effectiveSalt) == 0 then effectiveSalt = bytes(digestLength, 0) end if

  status = BCryptOpenAlgorithmProvider(providerBytes, "HKDF", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = BCryptGenerateSymmetricKey(provider, keyBytes, 0, 0, nativeBytesPtr(inputKeyMaterial), len(inputKeyMaterial), 0)
    keyHandle = _getPtr(keyBytes)
    ok = status == 0 and keyHandle != 0
  end if
  if ok then
    status = BCryptSetPropertyW(keyHandle, "HkdfHashAlgorithm", hashAlgorithm, (len(hashAlgorithm) + 1) * 2, 0)
    ok = status == 0
  end if
  if ok then
    status = BCryptSetPropertyBytes(keyHandle, "HkdfSaltAndFinalize", effectiveSalt, len(effectiveSalt), 0)
    ok = status == 0
  end if

  parametersPtr = 0
  if ok and len(info) > 0 then
    _putU32(parameter, 0, len(info))
    _putU32(parameter, 4, BCRYPT_KDF_HKDF_INFO)
    _putPtr(parameter, 8, nativeBytesPtr(info))
    _putU32(descriptor, 0, 0)
    _putU32(descriptor, 4, 1)
    _putPtr(descriptor, 8, nativeBytesPtr(parameter))
    parametersPtr = nativeBytesPtr(descriptor)
  end if
  if ok and len(output) > 0 then
    status = BCryptKeyDerivation(keyHandle, parametersPtr, nativeBytesPtr(output), len(output), resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == len(output)
  end if

  if keyHandle != 0 then BCryptDestroyKey(keyHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyBytes)
  _zero(resultLength)
  _zero(parameter)
  _zero(descriptor)
  if effectiveSalt != salt then _zero(effectiveSalt) end if
  if not ok then _zero(output) end if
  return ok
end function

/// Encrypt/decrypt one AES-GCM message. For encryption input is plaintext and output is ciphertext||tag. For decryption input is ciphertext||tag and output is plaintext. CNG authenticates before this function reports success.
/// @internal
function aesGcm(encrypting, key, nonce, aad, input, output, tagLength)
  providerBytes = bytes(8, 0)
  keyBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  authInfo = bytes(88, 0)

  status = BCryptOpenAlgorithmProvider(providerBytes, "AES", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = BCryptSetPropertyW(provider, "ChainingMode", "ChainingModeGCM", 32, 0)
    ok = status == 0
  end if
  if ok then
    status = BCryptGenerateSymmetricKey(provider, keyBytes, 0, 0, nativeBytesPtr(key), len(key), 0)
    keyHandle = _getPtr(keyBytes)
    ok = status == 0 and keyHandle != 0
  end if

  payloadLength = len(input)
  tagPtr = 0
  if encrypting then
    tagPtr = nativeBytesPtr(output) + payloadLength
  else
    payloadLength = len(input) - tagLength
    tagPtr = nativeBytesPtr(input) + payloadLength
  end if
  _putU32(authInfo, 0, 88)
  _putU32(authInfo, 4, 1)
  _putPtr(authInfo, 8, nativeBytesPtr(nonce))
  _putU32(authInfo, 16, len(nonce))
  if len(aad) > 0 then _putPtr(authInfo, 24, nativeBytesPtr(aad)) end if
  _putU32(authInfo, 32, len(aad))
  _putPtr(authInfo, 40, tagPtr)
  _putU32(authInfo, 48, tagLength)

  if ok and encrypting then
    status = BCryptEncrypt(keyHandle, nativeBytesPtr(input), payloadLength, nativeBytesPtr(authInfo), 0, 0, nativeBytesPtr(output), payloadLength, resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == payloadLength
  end if
  if ok and not encrypting then
    status = BCryptDecrypt(keyHandle, nativeBytesPtr(input), payloadLength, nativeBytesPtr(authInfo), 0, 0, nativeBytesPtr(output), payloadLength, resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == payloadLength
  end if

  if keyHandle != 0 then BCryptDestroyKey(keyHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyBytes)
  _zero(resultLength)
  _zero(authInfo)
  if not ok then _zero(output) end if
  return ok
end function

/// Provide the open x25519 operation for this standard-library module.
/// @internal
function _openX25519(providerBytes)
  status = BCryptOpenAlgorithmProvider(providerBytes, "ECDH", 0, 0)
  provider = _getPtr(providerBytes)
  if status != 0 or provider == 0 then return 0 end if
  status = BCryptSetPropertyW(provider, "ECCCurveName", "curve25519", 22, 0)
  if status != 0 then
    BCryptCloseAlgorithmProvider(provider, 0)
    return 0
  end if
  return provider
end function

/// Creates make x25519 private blob.
/// @internal
function _makeX25519PrivateBlob(privateKey)
  blob = bytes(104, 0)
  _putU32(blob, 0, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC)
  _putU32(blob, 4, 32)
  copyBytes(blob, 72, privateKey, 0, 32)
  // CNG consumes the clamped DivHTimesH representation.
  blob[72] = blob[72] & 248
  blob[103] = (blob[103] & 127) | 64
  return blob
end function

/// Creates make x25519 public blob.
/// @internal
function _makeX25519PublicBlob(publicKey)
  blob = bytes(72, 0)
  _putU32(blob, 0, BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC)
  _putU32(blob, 4, 32)
  copyBytes(blob, 8, publicKey, 0, 32)
  return blob
end function

/// Derive an RFC-7748 public key from a 32-byte private scalar.
/// @internal
function x25519Public(privateKey, output)
  providerBytes = bytes(8, 0)
  privateHandleBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  privateBlob = _makeX25519PrivateBlob(privateKey)
  publicBlob = bytes(72, 0)
  provider = _openX25519(providerBytes)
  privateHandle = 0
  ok = provider != 0
  if ok then
    status = BCryptImportKeyPair(provider, 0, "ECCPRIVATEBLOB", privateHandleBytes, nativeBytesPtr(privateBlob), len(privateBlob), 0)
    privateHandle = _getPtr(privateHandleBytes)
    ok = status == 0 and privateHandle != 0
  end if
  if ok then
    status = BCryptExportKey(privateHandle, 0, "ECCPUBLICBLOB", nativeBytesPtr(publicBlob), len(publicBlob), resultLength, 0)
    ok = status == 0 and _getU32(resultLength) >= 40
  end if
  if ok then copyBytes(output, 0, publicBlob, 8, 32) end if
  if privateHandle != 0 then BCryptDestroyKey(privateHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(privateHandleBytes)
  _zero(resultLength)
  _zero(privateBlob)
  _zero(publicBlob)
  if not ok then _zero(output) end if
  return ok
end function

/// Perform RFC-7748 X25519 and reject all-zero shared secrets.
/// @internal
function x25519(privateKey, publicKey, output)
  providerBytes = bytes(8, 0)
  privateHandleBytes = bytes(8, 0)
  publicHandleBytes = bytes(8, 0)
  secretHandleBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  privateBlob = _makeX25519PrivateBlob(privateKey)
  publicBlob = _makeX25519PublicBlob(publicKey)
  provider = _openX25519(providerBytes)
  privateHandle = 0
  publicHandle = 0
  secretHandle = 0
  ok = provider != 0
  if ok then
    status = BCryptImportKeyPair(provider, 0, "ECCPRIVATEBLOB", privateHandleBytes, nativeBytesPtr(privateBlob), len(privateBlob), 0)
    privateHandle = _getPtr(privateHandleBytes)
    ok = status == 0 and privateHandle != 0
  end if
  if ok then
    status = BCryptImportKeyPair(provider, 0, "ECCPUBLICBLOB", publicHandleBytes, nativeBytesPtr(publicBlob), len(publicBlob), 0)
    publicHandle = _getPtr(publicHandleBytes)
    ok = status == 0 and publicHandle != 0
  end if
  if ok then
    status = BCryptSecretAgreement(privateHandle, publicHandle, secretHandleBytes, 0)
    secretHandle = _getPtr(secretHandleBytes)
    ok = status == 0 and secretHandle != 0
  end if
  if ok then
    status = BCryptDeriveKey(secretHandle, "TRUNCATE", 0, nativeBytesPtr(output), len(output), resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == 32
    if ok then
      // BCrypt's raw-secret KDF exports the integer in the opposite byte
      // order from RFC 7748.  Convert only the representation; the scalar
      // multiplication itself remains entirely inside CNG.
      for i = 0 to 15
        j = 31 - i
        tmp = output[i]
        output[i] = output[j]
        output[j] = tmp
      end for
    end if
  end if

  if secretHandle != 0 then BCryptDestroySecret(secretHandle) end if
  if publicHandle != 0 then BCryptDestroyKey(publicHandle) end if
  if privateHandle != 0 then BCryptDestroyKey(privateHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(privateHandleBytes)
  _zero(publicHandleBytes)
  _zero(secretHandleBytes)
  _zero(resultLength)
  _zero(privateBlob)
  _zero(publicBlob)
  if not ok then _zero(output) end if
  return ok
end function

/// Verify a raw IEEE-P1363 ECDSA-P256 signature over a SHA-256 digest.
/// Public keys are the 64-byte big-endian X||Y representation and signatures
/// are the 64-byte big-endian r||s representation.
/// @internal
function ecdsaP256Verify(publicKey, digest, signature)
  providerBytes = bytes(8, 0)
  keyHandleBytes = bytes(8, 0)
  publicBlob = bytes(72, 0)
  _putU32(publicBlob, 0, BCRYPT_ECDSA_PUBLIC_P256_MAGIC)
  _putU32(publicBlob, 4, 32)
  copyBytes(publicBlob, 8, publicKey, 0, 64)

  status = BCryptOpenAlgorithmProvider(providerBytes, "ECDSA_P256", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = BCryptImportKeyPair(provider, 0, "ECCPUBLICBLOB", keyHandleBytes, nativeBytesPtr(publicBlob), len(publicBlob), 0)
    keyHandle = _getPtr(keyHandleBytes)
    ok = status == 0 and keyHandle != 0
  end if
  if ok then
    ok = BCryptVerifySignature(keyHandle, 0, nativeBytesPtr(digest), len(digest), nativeBytesPtr(signature), len(signature), 0) == 0
  end if

  if keyHandle != 0 then BCryptDestroyKey(keyHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyHandleBytes)
  _zero(publicBlob)
  return ok
end function

/// Build a CNG P-256 private-key blob from a raw scalar and public point.
/// @internal
function _makeEcdsaP256PrivateBlob(privateKey, publicKey)
  blob = bytes(104, 0)
  _putU32(blob, 0, BCRYPT_ECDSA_PRIVATE_P256_MAGIC)
  _putU32(blob, 4, 32)
  copyBytes(blob, 8, publicKey, 0, 64)
  copyBytes(blob, 72, privateKey, 0, 32)
  return blob
end function

/// Generate a P-256 key pair inside CNG and export the raw scalar and point.
/// @internal
function ecdsaP256GenerateKey(privateKey, publicKey)
  providerBytes = bytes(8, 0)
  keyBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  privateBlob = bytes(104, 0)

  status = BCryptOpenAlgorithmProvider(providerBytes, "ECDSA_P256", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = BCryptGenerateKeyPair(provider, keyBytes, 256, 0)
    keyHandle = _getPtr(keyBytes)
    ok = status == 0 and keyHandle != 0
  end if
  if ok then
    status = BCryptFinalizeKeyPair(keyHandle, 0)
    ok = status == 0
  end if
  if ok then
    status = BCryptExportKey(keyHandle, 0, "ECCPRIVATEBLOB", nativeBytesPtr(privateBlob), len(privateBlob), resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == len(privateBlob)
  end if
  if ok then
    copyBytes(privateKey, 0, privateBlob, 72, 32)
    copyBytes(publicKey, 0, privateBlob, 8, 64)
  end if

  if keyHandle != 0 then BCryptDestroyKey(keyHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyBytes)
  _zero(resultLength)
  _zero(privateBlob)
  if not ok then
    _zero(privateKey)
    _zero(publicKey)
  end if
  return ok
end function

/// Sign a caller-supplied digest with a P-256 private key.
/// @internal
function ecdsaP256Sign(privateKey, publicKey, digest, signature)
  providerBytes = bytes(8, 0)
  keyBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  privateBlob = _makeEcdsaP256PrivateBlob(privateKey, publicKey)

  status = BCryptOpenAlgorithmProvider(providerBytes, "ECDSA_P256", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = BCryptImportKeyPair(provider, 0, "ECCPRIVATEBLOB", keyBytes, nativeBytesPtr(privateBlob), len(privateBlob), 0)
    keyHandle = _getPtr(keyBytes)
    ok = status == 0 and keyHandle != 0
  end if
  if ok then
    status = BCryptSignHash(keyHandle, 0, nativeBytesPtr(digest), len(digest), nativeBytesPtr(signature), len(signature), resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == len(signature)
  end if

  if keyHandle != 0 then BCryptDestroyKey(keyHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyBytes)
  _zero(resultLength)
  _zero(privateBlob)
  if not ok then _zero(signature) end if
  return ok
end function

/// Encode a hash name as a NUL-terminated UTF-16LE string for CNG padding info.
/// @internal
function _wideAlgId(hashName)
  raw = bytes(hashName)
  output = bytes((len(raw) + 1) * 2, 0)
  for i = 0 to len(raw) - 1
    output[i * 2] = raw[i]
  end for
  return output
end function

/// Verify an RSA signature through BCryptVerifySignature.
/// Public keys arrive as raw big-endian modulus and exponent, which map
/// directly onto the BCRYPT_RSAKEY_BLOB wire layout.
/// @internal
function _rsaVerify(modulus, exponent, digest, signature, hashName, saltLength, flags)
  blobLength = 24 + len(exponent) + len(modulus)
  blob = bytes(blobLength, 0)
  _putU32(blob, 0, BCRYPT_RSAPUBLIC_MAGIC)
  _putU32(blob, 4, len(modulus) * 8)
  _putU32(blob, 8, len(exponent))
  _putU32(blob, 12, len(modulus))
  _putU32(blob, 16, 0)
  _putU32(blob, 20, 0)
  copyBytes(blob, 24, exponent, 0, len(exponent))
  copyBytes(blob, 24 + len(exponent), modulus, 0, len(modulus))

  algId = _wideAlgId(hashName)
  padding = bytes(16, 0)
  _putPtr(padding, 0, nativeBytesPtr(algId))
  if flags == BCRYPT_PAD_PSS then _putU32(padding, 8, saltLength) end if

  providerBytes = bytes(8, 0)
  keyBytes = bytes(8, 0)
  status = BCryptOpenAlgorithmProvider(providerBytes, "RSA", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = BCryptImportKeyPair(provider, 0, "RSAPUBLICBLOB", keyBytes, nativeBytesPtr(blob), len(blob), 0)
    keyHandle = _getPtr(keyBytes)
    ok = status == 0 and keyHandle != 0
  end if
  if ok then
    ok = BCryptVerifySignature(keyHandle, nativeBytesPtr(padding), nativeBytesPtr(digest), len(digest), nativeBytesPtr(signature), len(signature), flags) == 0
  end if

  if keyHandle != 0 then BCryptDestroyKey(keyHandle) end if
  if provider != 0 then BCryptCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyBytes)
  _zero(blob)
  _zero(padding)
  _zero(algId)
  return ok
end function

/// Verify a PKCS#1 v1.5 signature over a caller-supplied digest.
/// @internal
function rsaVerifyPkcs1(modulus, exponent, digest, signature, hashName)
  return _rsaVerify(modulus, exponent, digest, signature, hashName, 0, BCRYPT_PAD_PKCS1)
end function

/// Verify a PSS signature over a caller-supplied digest.
/// @internal
function rsaVerifyPss(modulus, exponent, digest, signature, hashName, saltLength)
  return _rsaVerify(modulus, exponent, digest, signature, hashName, saltLength, BCRYPT_PAD_PSS)
end function
