// SPDX-License-Identifier: Apache-2.0
//! Darwin crypto provider using public CommonCrypto and Security interfaces.
package std.crypto._macos
import std._macos_security as cf

// CommonCrypto's public headers: CommonDigest.h, CommonHMAC.h,
// CommonKeyDerivation.h, CommonCryptor.h. No SPI/corecrypto dependency.
extern function _sha256(input as bytes, length as u32, output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "CC_SHA256" returns ptr
extern function _sha384(input as bytes, length as u32, output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "CC_SHA384" returns ptr
extern function _hmac(algorithm as u32, key as bytes, keyLength as u64, input as bytes, inputLength as u64, output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "CCHmac" returns void
extern function _pbkdf2(algorithm as u32, password as bytes, passwordLength as u64, salt as bytes, saltLength as u64, prf as u32, iterations as u32, output as bytes, outputLength as u64) from "/usr/lib/libSystem.B.dylib" symbol "CCKeyDerivationPBKDF" returns i32
extern function _random(randomSource as ptr, count as u64, output as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecRandomCopyBytes" returns i32
extern function _cryptorCreate(operation as u32, algorithm as u32, options as u32, key as bytes, keyLength as u64, iv as ptr, result as bytes) from "/usr/lib/libSystem.B.dylib" symbol "CCCryptorCreate" returns i32
extern function _cryptorUpdate(context as ptr, input as bytes, inputLength as u64, output as bytes, capacity as u64, actual as bytes) from "/usr/lib/libSystem.B.dylib" symbol "CCCryptorUpdate" returns i32
extern function _cryptorRelease(context as ptr) from "/usr/lib/libSystem.B.dylib" symbol "CCCryptorRelease" returns i32
extern function _keyCreate(data as ptr, attributes as ptr, errorOut as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecKeyCreateWithData" returns ptr
extern function _keyVerify(key as ptr, algorithm as ptr, digest as ptr, signature as ptr, errorOut as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecKeyVerifySignature" returns bool

function _zero(value)
  if typeof(value) == "bytes" and len(value) > 0 then fillBytes(value, 0, len(value), 0) end if
end function

function hash(algorithm, key, input, output)
  if algorithm != "SHA256" and algorithm != "SHA384" then return false end if
  expected = 32
  if algorithm == "SHA384" then expected = 48 end if
  if len(output) != expected then return false end if
  if typeof(key) == "bytes" then
    kind = 2
    if algorithm == "SHA384" then kind = 3 end if
    _hmac(kind, key, len(key), input, len(input), output)
    return true
  end if
  result = 0
  if algorithm == "SHA256" then result = _sha256(input, len(input), output) else result = _sha384(input, len(input), output) end if
  if result == 0 then _zero(output) end if
  return result != 0
end function

function random(output)
  if len(output) == 0 then return true end if
  ok = _random(0, len(output), output) == 0
  if not ok then _zero(output) end if
  return ok
end function

function pbkdf2(algorithm, password, salt, iterations, output)
  kind = 0
  if algorithm == "SHA256" then kind = 3 end if
  if algorithm == "SHA384" then kind = 4 end if
  if kind == 0 then return false end if
  if len(output) == 0 then return true end if
  ok = _pbkdf2(2, password, len(password), salt, len(salt), kind, iterations, output, len(output)) == 0
  if not ok then _zero(output) end if
  return ok
end function

function hkdf(algorithm, digestLength, inputKeyMaterial, salt, info, output)
  effectiveSalt = salt
  if len(salt) == 0 then effectiveSalt = bytes(digestLength, 0) end if
  key = bytes(digestLength, 0)
  if not hash(algorithm, effectiveSalt, inputKeyMaterial, key) then return false end if
  previous = bytes(0)
  position = 0
  counter = 1
  ok = true
  while position < len(output) and ok
    blockInput = bytes(len(previous) + len(info) + 1, 0)
    if len(previous) > 0 then copyBytes(blockInput, 0, previous, 0, len(previous)) end if
    if len(info) > 0 then copyBytes(blockInput, len(previous), info, 0, len(info)) end if
    blockInput[len(blockInput) - 1] = counter
    block = bytes(digestLength, 0)
    ok = hash(algorithm, key, blockInput, block)
    _zero(blockInput)
    _zero(previous)
    previous = block
    if ok then
      amount = len(output) - position
      if amount > digestLength then amount = digestLength end if
      copyBytes(output, position, block, 0, amount)
      position = position + amount
      counter = counter + 1
    end if
  end while
  _zero(previous)
  _zero(key)
  if len(salt) == 0 then _zero(effectiveSalt) end if
  if not ok then _zero(output) end if
  return ok
end function

// Use only the public AES ECB primitive. GCM's CTR and GHASH construction is
// implemented below according to NIST SP 800-38D, including non-96-bit IVs.
function _aesNew(key)
  result = bytes(8, 0)
  if _cryptorCreate(0, 0, 2, key, len(key), 0, result) != 0 then return 0 end if
  return cf.readPtr(nativeBytesPtr(result))
end function

function _aesBlock(context, input)
  output = bytes(16, 0)
  actual = bytes(8, 0)
  if _cryptorUpdate(context, input, 16, output, 16, actual) != 0 or cf.readU64(actual, 0) != 16 then _zero(output); return end if
  return output
end function

function _aesClose(context)
  _cryptorRelease(context)
end function

function _gMultiply(left, right)
  result = bytes(16, 0)
  shifted = slice(right, 0, 16)
  for bit = 0 to 127
    mask = -((left[bit div 8] >> (7 - (bit % 8))) & 1)
    for i = 0 to 15
      result[i] = result[i] ^ (shifted[i] & mask)
    end for
    reduce = -(shifted[15] & 1) & 0xE1
    carry = 0
    for i = 0 to 15
      nextCarry = (shifted[i] & 1) << 7
      shifted[i] = (shifted[i] >> 1) | carry
      carry = nextCarry
    end for
    shifted[0] = shifted[0] ^ reduce
  end for
  _zero(shifted)
  return result
end function

function _gHash(state, key, input, length)
  position = 0
  while position < length
    amount = length - position
    if amount > 16 then amount = 16 end if
    i = 0
    while i < amount
      state[i] = state[i] ^ input[position + i]
      i = i + 1
    end while
    nextState = _gMultiply(state, key)
    _zero(state)
    state = nextState
    position = position + amount
  end while
  return state
end function

function _putBig64(output, offset, value)
  for i = 0 to 7
    output[offset + 7 - i] = (value >> (8 * i)) & 255
  end for
end function

function _gInitial(key, nonce)
  if len(nonce) == 12 then return nonce + bytes(3, 0) + bytes(1, 1) end if
  state = _gHash(bytes(16, 0), key, nonce, len(nonce))
  lengths = bytes(16, 0)
  _putBig64(lengths, 8, len(nonce) * 8)
  result = _gHash(state, key, lengths, 16)
  _zero(lengths)
  return result
end function

function _gTag(key, initialMask, aad, ciphertext, length)
  state = _gHash(bytes(16, 0), key, aad, len(aad))
  state = _gHash(state, key, ciphertext, length)
  lengths = bytes(16, 0)
  _putBig64(lengths, 0, len(aad) * 8)
  _putBig64(lengths, 8, length * 8)
  state = _gHash(state, key, lengths, 16)
  for i = 0 to 15
    state[i] = state[i] ^ initialMask[i]
  end for
  _zero(lengths)
  return state
end function

function aesGcm(encrypting, key, nonce, aad, input, output, tagLength)
  context = _aesNew(key)
  if context == 0 then return false end if
  zero = bytes(16, 0)
  authKey = _aesBlock(context, zero)
  if typeof(authKey) != "bytes" then _aesClose(context); return false end if
  counter = _gInitial(authKey, nonce)
  initialMask = _aesBlock(context, counter)
  if typeof(initialMask) != "bytes" then _zero(authKey); _zero(counter); _aesClose(context); return false end if
  length = len(input)
  if not encrypting then length = length - tagLength end if
  ok = true
  // Authenticate before decrypting. Unauthenticated plaintext never escapes.
  if not encrypting then
    tag = _gTag(authKey, initialMask, aad, input, length)
    difference = 0
    for i = 0 to tagLength - 1
      difference = difference | (tag[i] ^ input[length + i])
    end for
    ok = difference == 0
    _zero(tag)
  end if
  position = 0
  while ok and position < length
    carry = 1
    for i = 15 to 12
      nextByte = counter[i] + carry
      counter[i] = nextByte & 255
      carry = nextByte >> 8
    end for
    stream = _aesBlock(context, counter)
    if typeof(stream) != "bytes" then ok = false; break end if
    amount = length - position
    if amount > 16 then amount = 16 end if
    i = 0
    while i < amount
      output[position + i] = input[position + i] ^ stream[i]
      i = i + 1
    end while
    _zero(stream)
    position = position + amount
  end while
  if ok and encrypting then
    tag = _gTag(authKey, initialMask, aad, output, length)
    copyBytes(output, length, tag, 0, tagLength)
    _zero(tag)
  end if
  _zero(counter)
  _zero(initialMask)
  _zero(authKey)
  _aesClose(context)
  if not ok then _zero(output) end if
  return ok
end function

// Convert a fixed IEEE-P1363 r||s signature to the ASN.1 DER sequence expected
// by SecKeyVerifySignature's public ECDSA SHA-256 digest algorithm.
function _derInteger(raw, offset)
  first = offset
  while first < offset + 31 and raw[first] == 0
    first = first + 1
  end while
  payload = slice(raw, first, offset + 32 - first)
  if (payload[0] & 128) != 0 then payload = bytes(1, 0) + payload end if
  return bytes(1, 2) + bytes(1, len(payload)) + payload
end function

function _derSignature(raw)
  payload = _derInteger(raw, 0) + _derInteger(raw, 32)
  return bytes(1, 0x30) + bytes(1, len(payload)) + payload
end function

function ecdsaP256Verify(publicKey, digest, signature)
  keyType = cf.securityConstant("kSecAttrKeyType")
  ecType = cf.securityConstant("kSecAttrKeyTypeECSECPrimeRandom")
  keyClass = cf.securityConstant("kSecAttrKeyClass")
  publicClass = cf.securityConstant("kSecAttrKeyClassPublic")
  algorithm = cf.securityConstant("kSecKeyAlgorithmECDSASignatureDigestX962SHA256")
  if keyType == 0 or ecType == 0 or keyClass == 0 or publicClass == 0 or algorithm == 0 then return false end if
  attributes = cf.dictionary([keyType, keyClass], [ecType, publicClass])
  if attributes == 0 then return false end if
  keyData = cf.data(bytes(1, 4) + publicKey)
  if keyData == 0 then cf.release(attributes); return false end if
  errorOut = bytes(8, 0)
  key = _keyCreate(keyData, attributes, errorOut)
  cf.release(keyData)
  cf.release(attributes)
  errorValue = cf.readPtr(nativeBytesPtr(errorOut))
  if errorValue != 0 then cf.release(errorValue) end if
  if key == 0 then return false end if
  digestData = cf.data(digest)
  signatureData = cf.data(_derSignature(signature))
  if digestData == 0 or signatureData == 0 then
    if digestData != 0 then cf.release(digestData) end if
    if signatureData != 0 then cf.release(signatureData) end if
    cf.release(key)
    return false
  end if
  fillBytes(errorOut, 0, 8, 0)
  ok = _keyVerify(key, algorithm, digestData, signatureData, errorOut)
  cf.release(digestData)
  cf.release(signatureData)
  cf.release(key)
  errorValue = cf.readPtr(nativeBytesPtr(errorOut))
  if errorValue != 0 then cf.release(errorValue) end if
  return ok
end function

// RFC 7748 X25519, radix-2^16 field elements. Every multiplication accumulator
// remains below 2^45, within MiniLang's signed 61-bit integer range. The ladder
// uses a fixed 255 iterations and mask-based swaps; no secret-indexed tables.
// This is not a constant-time guarantee for the compiler/runtime, allocator,
// GC or underlying hardware. Managed buffers are wiped on ordinary completion;
// register/stack copies and abnormal termination are outside that guarantee.
function _field(value)
  result = array(16)
  for i = 0 to 15
    result[i] = 0
  end for
  result[0] = value
  return result
end function

function _fieldZero(value)
  for i = 0 to 15
    value[i] = 0
  end for
end function

function _fieldCopy(value)
  result = array(16)
  copyArray(result, 0, value, 0, 16)
  return result
end function

function _fieldCarry(value)
  for i = 0 to 15
    adjusted = value[i] + 65536
    carry = adjusted >> 16
    value[i] = adjusted - (carry << 16)
    if i < 15 then value[i + 1] = value[i + 1] + carry - 1 else value[0] = value[0] + 38 * (carry - 1) end if
  end for
end function

function _fieldSwap(left, right, bit)
  mask = -bit
  for i = 0 to 15
    difference = mask & (left[i] ^ right[i])
    left[i] = left[i] ^ difference
    right[i] = right[i] ^ difference
  end for
end function

function _fieldAdd(left, right)
  output = array(16)
  for i = 0 to 15
    output[i] = left[i] + right[i]
  end for
  return output
end function

function _fieldSubtract(left, right)
  output = array(16)
  for i = 0 to 15
    output[i] = left[i] - right[i]
  end for
  return output
end function

function _fieldMultiply(left, right)
  product = array(31)
  for i = 0 to 30
    product[i] = 0
  end for
  for i = 0 to 15
    for j = 0 to 15
      product[i + j] = product[i + j] + left[i] * right[j]
    end for
  end for
  for i = 0 to 14
    product[i] = product[i] + 38 * product[i + 16]
  end for
  result = array(16)
  for i = 0 to 15
    result[i] = product[i]
  end for
  _fieldCarry(result)
  _fieldCarry(result)
  for i = 0 to 30
    product[i] = 0
  end for
  return result
end function

function _fieldInverse(value)
  result = _fieldCopy(value)
  // Public fixed exponent p-2 = 2^255-21.
  for bit = 253 to 0
    squared = _fieldMultiply(result, result)
    _fieldZero(result)
    result = squared
    if bit != 2 and bit != 4 then
      multiplied = _fieldMultiply(result, value)
      _fieldZero(result)
      result = multiplied
    end if
  end for
  return result
end function

function _fieldPack(value, output)
  normalized = _fieldCopy(value)
  _fieldCarry(normalized)
  _fieldCarry(normalized)
  _fieldCarry(normalized)
  difference = array(16)
  for pass = 0 to 1
    difference[0] = normalized[0] - 65517
    for i = 1 to 14
      difference[i] = normalized[i] - 65535 - ((difference[i - 1] >> 16) & 1)
      difference[i - 1] = difference[i - 1] & 65535
    end for
    difference[15] = normalized[15] - 32767 - ((difference[14] >> 16) & 1)
    borrow = (difference[15] >> 16) & 1
    difference[14] = difference[14] & 65535
    _fieldSwap(normalized, difference, 1 - borrow)
  end for
  for i = 0 to 15
    output[2 * i] = normalized[i] & 255
    output[2 * i + 1] = (normalized[i] >> 8) & 255
    normalized[i] = 0
    difference[i] = 0
  end for
end function

function x25519(privateKey, publicKey, output)
  if len(privateKey) != 32 or len(publicKey) != 32 or len(output) != 32 then return false end if
  scalar = slice(privateKey, 0, 32)
  scalar[0] = scalar[0] & 248
  scalar[31] = (scalar[31] & 127) | 64
  x1 = array(16)
  for i = 0 to 15
    x1[i] = publicKey[2 * i] | (publicKey[2 * i + 1] << 8)
  end for
  x1[15] = x1[15] & 32767
  x2 = _field(1)
  z2 = _field(0)
  x3 = _fieldCopy(x1)
  z3 = _field(1)
  a24 = _field(121665)
  swap = 0
  for position = 254 to 0
    bit = (scalar[position div 8] >> (position % 8)) & 1
    swap = swap ^ bit
    _fieldSwap(x2, x3, swap)
    _fieldSwap(z2, z3, swap)
    swap = bit
    a = _fieldAdd(x2, z2)
    aa = _fieldMultiply(a, a)
    b = _fieldSubtract(x2, z2)
    bb = _fieldMultiply(b, b)
    e = _fieldSubtract(aa, bb)
    c = _fieldAdd(x3, z3)
    d = _fieldSubtract(x3, z3)
    da = _fieldMultiply(d, a)
    cb = _fieldMultiply(c, b)
    sum = _fieldAdd(da, cb)
    difference = _fieldSubtract(da, cb)
    nextX3 = _fieldMultiply(sum, sum)
    squaredDifference = _fieldMultiply(difference, difference)
    nextZ3 = _fieldMultiply(x1, squaredDifference)
    nextX2 = _fieldMultiply(aa, bb)
    scaledE = _fieldMultiply(a24, e)
    sumE = _fieldAdd(aa, scaledE)
    nextZ2 = _fieldMultiply(e, sumE)
    _fieldZero(x2)
    _fieldZero(z2)
    _fieldZero(x3)
    _fieldZero(z3)
    x2 = nextX2
    z2 = nextZ2
    x3 = nextX3
    z3 = nextZ3
    // Wipe every superseded field buffer while it is still reachable.
    _fieldZero(a)
    _fieldZero(aa)
    _fieldZero(b)
    _fieldZero(bb)
    _fieldZero(e)
    _fieldZero(c)
    _fieldZero(d)
    _fieldZero(da)
    _fieldZero(cb)
    _fieldZero(sum)
    _fieldZero(difference)
    _fieldZero(squaredDifference)
    _fieldZero(scaledE)
    _fieldZero(sumE)
  end for
  _fieldSwap(x2, x3, swap)
  _fieldSwap(z2, z3, swap)
  inverse = _fieldInverse(z2)
  result = _fieldMultiply(x2, inverse)
  _fieldZero(inverse)
  _fieldPack(result, output)
  _zero(scalar)
  nonzero = 0
  for i = 0 to 31
    nonzero = nonzero | output[i]
  end for
  for i = 0 to 15
    x1[i] = 0
    x2[i] = 0
    x3[i] = 0
    z2[i] = 0
    z3[i] = 0
    result[i] = 0
  end for
  return nonzero != 0
end function

function x25519Public(privateKey, output)
  base = bytes(32, 0)
  base[0] = 9
  return x25519(privateKey, base, output)
end function
