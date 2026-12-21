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

//! Provides the std crypto aes_ctr package.

package std.crypto.aes_ctr

// AES-CTR built as an ECB keystream plus XOR.
//
// Windows CNG has no counter mode: BCryptSetProperty rejects
// "ChainingModeCTR" with STATUS_INVALID_PARAMETER. The keystream is
// therefore produced from AES-ECB instead -- the n = ceil(len/16) counter
// blocks counter, counter+1, ... are encrypted in one ECB call and XORed
// into the data. Linux uses the very same construction through OpenSSL
// EVP_aes_128/192/256_ecb with padding disabled. MinUX has no AES backend
// and reports error(281, "CTR unsupported").
//
// The counter block is a big-endian 128-bit integer that wraps modulo
// 2^128. CTR provides confidentiality only; use std.crypto.aes_gcm or
// std.crypto.chacha20poly1305 when integrity is required.

/// Track the aes ctr err value used by this standard-library module.
const AES_CTR_ERR = 281

#if TARGET_OS == "windows"
/// Open a CNG algorithm provider handle.
/// @internal
extern function _ctrOpenAlgorithmProvider(result as bytes, algorithm as wstr, implementation as ptr, flags as u32) from "bcrypt.dll" symbol "BCryptOpenAlgorithmProvider" returns i32
/// Close a CNG algorithm provider handle.
/// @internal
extern function _ctrCloseAlgorithmProvider(handle as ptr, flags as u32) from "bcrypt.dll" symbol "BCryptCloseAlgorithmProvider" returns i32
/// Set a CNG provider or key property from a wide string.
/// @internal
extern function _ctrSetProperty(handle as ptr, property as wstr, value as wstr, valueLength as u32, flags as u32) from "bcrypt.dll" symbol "BCryptSetProperty" returns i32
/// Generate a CNG symmetric key handle from raw key material.
/// @internal
extern function _ctrGenerateSymmetricKey(handle as ptr, result as bytes, keyObject as ptr, keyObjectLength as u32, secret as ptr, secretLength as u32, flags as u32) from "bcrypt.dll" symbol "BCryptGenerateSymmetricKey" returns i32
/// Destroy a CNG symmetric key handle.
/// @internal
extern function _ctrDestroyKey(handle as ptr) from "bcrypt.dll" symbol "BCryptDestroyKey" returns i32
/// Run CNG BCryptEncrypt over a raw byte range.
/// @internal
extern function _ctrEncrypt(key as ptr, input as ptr, inputLength as u32, paddingInfo as ptr, iv as ptr, ivLength as u32, output as ptr, outputLength as u32, resultLength as bytes, flags as u32) from "bcrypt.dll" symbol "BCryptEncrypt" returns i32
#else
#if TARGET_OS == "minux"
// MinUX has no AES backend; _encryptBlocks below always fails.
#else
/// Create an OpenSSL EVP cipher context.
/// @internal
extern function _ctrCtxNew() from "libcrypto.so.3" symbol "EVP_CIPHER_CTX_new" returns ptr
/// Free an OpenSSL EVP cipher context.
/// @internal
extern function _ctrCtxFree(context as ptr) from "libcrypto.so.3" symbol "EVP_CIPHER_CTX_free" returns void
/// Select the AES-128-ECB cipher.
/// @internal
extern function _ctrAes128Ecb() from "libcrypto.so.3" symbol "EVP_aes_128_ecb" returns ptr
/// Select the AES-192-ECB cipher.
/// @internal
extern function _ctrAes192Ecb() from "libcrypto.so.3" symbol "EVP_aes_192_ecb" returns ptr
/// Select the AES-256-ECB cipher.
/// @internal
extern function _ctrAes256Ecb() from "libcrypto.so.3" symbol "EVP_aes_256_ecb" returns ptr
/// Disable padding on an OpenSSL EVP cipher context.
/// @internal
extern function _ctrSetPadding(context as ptr, padding as int) from "libcrypto.so.3" symbol "EVP_CIPHER_CTX_set_padding" returns i32
/// Initialize an OpenSSL EVP encrypt context.
/// @internal
extern function _ctrEncryptInit(context as ptr, cipher as ptr, implementation as ptr, key as ptr, iv as ptr) from "libcrypto.so.3" symbol "EVP_EncryptInit_ex" returns i32
/// Run one OpenSSL EVP encrypt update.
/// @internal
extern function _ctrEncryptUpdate(context as ptr, output as ptr, outputLength as bytes, input as ptr, inputLength as int) from "libcrypto.so.3" symbol "EVP_EncryptUpdate" returns i32
/// Finalize an OpenSSL EVP encrypt context.
/// @internal
extern function _ctrEncryptFinal(context as ptr, output as ptr, outputLength as bytes) from "libcrypto.so.3" symbol "EVP_EncryptFinal_ex" returns i32
#endif
#endif

/// Construct a consistent argument/backend error for this module.
/// @internal
function _aesCtrError(message)
  return error(AES_CTR_ERR, message)
end function

/// Read a little-endian native pointer from an 8-byte buffer.
/// @internal
function _getPtr(buffer)
  value = 0
  i = 7
  while i >= 0
    value = (value << 8) | buffer[i]
    i = i - 1
  end while
  return value
end function

/// Read a little-endian 32-bit length from a 4-byte buffer.
/// @internal
function _getU32(buffer)
  return buffer[0] | (buffer[1] << 8) | (buffer[2] << 16) | (buffer[3] << 24)
end function

/// Zero a byte buffer in place.
/// @internal
function _zero(buffer)
  if typeof(buffer) == "bytes" and len(buffer) > 0 then
    fillBytes(buffer, 0, len(buffer), 0)
  end if
end function

/// Report whether the platform provides an AES-CTR backend.
/// @internal
function _supported()
#if TARGET_OS == "windows"
  return true
#else
#if TARGET_OS == "minux"
  return false
#else
  return true
#endif
#endif
end function

#if TARGET_OS == "windows"
/// Encrypt whole blocks through the CNG AES provider in ECB mode.
/// CNG applies no padding because paddingInfo is NULL, so the output is
/// exactly as long as the input. Handles are always released again.
/// @internal
function _encryptBlocks(key, input, output)
  providerBytes = bytes(8, 0)
  keyBytes = bytes(8, 0)
  resultLength = bytes(4, 0)
  status = _ctrOpenAlgorithmProvider(providerBytes, "AES", 0, 0)
  provider = _getPtr(providerBytes)
  keyHandle = 0
  ok = status == 0 and provider != 0
  if ok then
    status = _ctrSetProperty(provider, "ChainingMode", "ChainingModeECB", 32, 0)
    ok = status == 0
  end if
  if ok then
    status = _ctrGenerateSymmetricKey(provider, keyBytes, 0, 0, nativeBytesPtr(key), len(key), 0)
    keyHandle = _getPtr(keyBytes)
    ok = status == 0 and keyHandle != 0
  end if
  if ok then
    status = _ctrEncrypt(keyHandle, nativeBytesPtr(input), len(input), 0, 0, 0, nativeBytesPtr(output), len(output), resultLength, 0)
    ok = status == 0 and _getU32(resultLength) == len(input)
  end if
  if keyHandle != 0 then _ctrDestroyKey(keyHandle) end if
  if provider != 0 then _ctrCloseAlgorithmProvider(provider, 0) end if
  _zero(providerBytes)
  _zero(keyBytes)
  _zero(resultLength)
  if not ok then _zero(output) end if
  return ok
end function
#else
#if TARGET_OS == "minux"
/// MinUX has no AES backend; every block encryption fails.
/// @internal
function _encryptBlocks(key, input, output)
  return false
end function
#else
/// Encrypt whole blocks through OpenSSL AES-ECB with padding disabled.
/// Handles are always released again.
/// @internal
function _encryptBlocks(key, input, output)
  keyLength = len(key)
  cipher = 0
  if keyLength == 16 then cipher = _ctrAes128Ecb() end if
  if keyLength == 24 then cipher = _ctrAes192Ecb() end if
  if keyLength == 32 then cipher = _ctrAes256Ecb() end if
  if cipher == 0 then return false end if
  context = _ctrCtxNew()
  if context == 0 then return false end if
  outputLength = bytes(4, 0)
  finalLength = bytes(4, 0)
  tail = bytes(16, 0)
  ok = _ctrEncryptInit(context, cipher, 0, 0, 0) == 1
  if ok then ok = _ctrSetPadding(context, 0) == 1 end if
  if ok then ok = _ctrEncryptInit(context, 0, 0, nativeBytesPtr(key), 0) == 1 end if
  if ok then ok = _ctrEncryptUpdate(context, nativeBytesPtr(output), outputLength, nativeBytesPtr(input), len(input)) == 1 end if
  if ok then ok = _getU32(outputLength) == len(input) end if
  if ok then ok = _ctrEncryptFinal(context, nativeBytesPtr(tail), finalLength) == 1 end if
  if ok then ok = _getU32(finalLength) == 0 end if
  _ctrCtxFree(context)
  _zero(outputLength)
  _zero(finalLength)
  _zero(tail)
  if not ok then _zero(output) end if
  return ok
end function
#endif
#endif

/// Build the CTR counter blocks for a payload of the given length.
/// The result holds ceil(length/16) consecutive 16-byte blocks: the
/// initial counter, then the 128-bit big-endian successor of every block,
/// wrapping modulo 2^128.
/// @internal
function _counterBlocks(counter, length)
  total = 0
  while total < length
    total = total + 16
  end while
  buffer = bytes(total, 0)
  current = bytes(16, 0)
  if total > 0 then
    copyBytes(buffer, 0, counter, 0, 16)
    copyBytes(current, 0, counter, 0, 16)
  end if
  index = 1
  while index * 16 < total
    carry = 1
    position = 15
    while carry > 0
      value = current[position] + carry
      current[position] = value & 0xFF
      carry = value >> 8
      if position == 0 then carry = 0 end if
      position = position - 1
    end while
    copyBytes(buffer, index * 16, current, 0, 16)
    index = index + 1
  end while
  _zero(current)
  return buffer
end function

/// XOR data with the keystream and write the result into output.
/// @internal
function _xorInto(data, keystream, output, length)
  if length > 0 then
    for i = 0 to length - 1
      output[i] = data[i] ^ keystream[i]
    end for
  end if
end function

/// Run one AES-CTR transformation: encrypt the counter blocks with ECB to
/// obtain the keystream, then XOR it into the payload. Returns true on
/// success; output is wiped when the backend fails.
/// @internal
function _transform(key, counter, input, output)
  blocks = _counterBlocks(counter, len(input))
  keystream = bytes(len(blocks), 0)
  ok = _encryptBlocks(key, blocks, keystream)
  if ok then _xorInto(input, keystream, output, len(input)) end if
  _zero(blocks)
  _zero(keystream)
  if not ok then _zero(output) end if
  return ok
end function

/// Validate AES-CTR key, counter and data arguments.
/// @internal
function _validate(key, counter, data)
  if typeof(key) != "bytes" then return false end if
  keyLength = len(key)
  if keyLength != 16 and keyLength != 24 and keyLength != 32 then return false end if
  if typeof(counter) != "bytes" or len(counter) != 16 then return false end if
  if typeof(data) != "bytes" then return false end if
  return true
end function

/// Encrypt data with AES-CTR using a 16-byte initial counter block.
/// The counter is treated as a big-endian 128-bit value and incremented
/// for every 16-byte block, wrapping modulo 2^128. This mode provides
/// confidentiality only, not authentication.
/// @param key AES key of 16, 24 or 32 bytes.
/// @param counter 16-byte initial counter block.
/// @param plaintext Data to encrypt; any length.
function seal(key, counter, plaintext)
  if not _supported() then return _aesCtrError("CTR unsupported") end if
  if not _validate(key, counter, plaintext) then return _aesCtrError("Invalid AES-CTR arguments") end if
  if len(plaintext) > 0x7FFFFFF0 then return _aesCtrError("AES-CTR input is too large") end if
  output = bytes(len(plaintext), 0)
  if len(plaintext) > 0 then
    if not _transform(key, counter, plaintext, output) then
      return _aesCtrError("AES-CTR encryption failed")
    end if
  end if
  return output
end function

/// Decrypt data with AES-CTR; identical to seal because CTR is symmetric.
/// @param key AES key of 16, 24 or 32 bytes.
/// @param counter 16-byte initial counter block.
/// @param ciphertext Data to decrypt; any length.
function open(key, counter, ciphertext)
  if not _supported() then return _aesCtrError("CTR unsupported") end if
  if not _validate(key, counter, ciphertext) then return _aesCtrError("Invalid AES-CTR arguments") end if
  if len(ciphertext) > 0x7FFFFFF0 then return _aesCtrError("AES-CTR input is too large") end if
  output = bytes(len(ciphertext), 0)
  if len(ciphertext) > 0 then
    if not _transform(key, counter, ciphertext, output) then
      return _aesCtrError("AES-CTR decryption failed")
    end if
  end if
  return output
end function
