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

//! Provides the std crypto chacha20poly1305 package.

package std.crypto.chacha20poly1305

// Portable RFC 8439 ChaCha20-Poly1305 AEAD implemented entirely in
// MiniLang so the package works on every target, including MinUX.
// Arithmetic stays inside 61-bit integers: ChaCha20 words are masked to
// 32 bits after every operation and Poly1305 uses five 26-bit limbs.
// seal returns ciphertext||tag; open verifies the tag before any
// plaintext byte is produced and reports error(282) on mismatch.

/// Track the chacha20poly1305 argument err value used by this standard-library module.
const CHACHA20POLY1305_ERR = 281
/// Track the chacha20poly1305 auth err value used by this standard-library module.
const CHACHA20POLY1305_AUTH_ERR = 282
/// Track the 32-bit mask used for ChaCha20 word arithmetic.
const M32 = 0xFFFFFFFF
/// Track the 26-bit mask used for Poly1305 limbs.
const M26 = 0x3FFFFFF

/// Read a little-endian 32-bit word from a byte buffer.
/// @internal
function _le32(b, off)
  return b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)
end function

/// Rotate a 32-bit word left by n bits.
/// @internal
function _rotl32(x, n)
  return ((x << n) | (x >> (32 - n))) & M32
end function

/// ChaCha20 quarter round on state indices a, b, c, d; returns the state.
/// @internal
function _qr(w, a, b, c, d)
  x = (w[a] + w[b]) & M32
  w[a] = x
  w[d] = _rotl32(w[d] ^ x, 16)
  x = (w[c] + w[d]) & M32
  w[c] = x
  w[b] = _rotl32(w[b] ^ x, 12)
  x = (w[a] + w[b]) & M32
  w[a] = x
  w[d] = _rotl32(w[d] ^ x, 8)
  x = (w[c] + w[d]) & M32
  w[c] = x
  w[b] = _rotl32(w[b] ^ x, 7)
  return w
end function

/// Compute one ChaCha20 block (64 bytes) for a 32-byte key, a 32-bit
/// counter and three little-endian nonce words.
/// @internal
function _chachaBlock(key, counter, n0, n1, n2, output)
  w = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
  w = w + [_le32(key, 0), _le32(key, 4), _le32(key, 8), _le32(key, 12)]
  w = w + [_le32(key, 16), _le32(key, 20), _le32(key, 24), _le32(key, 28)]
  w = w + [counter & M32, n0, n1, n2]
  work = [w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15]]
  for round = 1 to 10
    work = _qr(work, 0, 4, 8, 12)
    work = _qr(work, 1, 5, 9, 13)
    work = _qr(work, 2, 6, 10, 14)
    work = _qr(work, 3, 7, 11, 15)
    work = _qr(work, 0, 5, 10, 15)
    work = _qr(work, 1, 6, 11, 12)
    work = _qr(work, 2, 7, 8, 13)
    work = _qr(work, 3, 4, 9, 14)
  end for
  for i = 0 to 15
    v = (work[i] + w[i]) & M32
    output[i * 4] = v & 0xFF
    output[i * 4 + 1] = (v >> 8) & 0xFF
    output[i * 4 + 2] = (v >> 16) & 0xFF
    output[i * 4 + 3] = (v >> 24) & 0xFF
  end for
end function

/// Derive the 32-byte Poly1305 one-time key (ChaCha20 block 0, first half).
/// @internal
function _oneTimeKey(key, n0, n1, n2)
  block = bytes(64, 0)
  _chachaBlock(key, 0, n0, n1, n2, block)
  otk = slice(block, 0, 32)
  fillBytes(block, 0, 64, 0)
  return otk
end function

/// XOR data with the ChaCha20 keystream starting at the given block
/// counter and write the result into output.
/// @internal
function _chachaXor(key, n0, n1, n2, counter, data, output)
  length = len(data)
  block = bytes(64, 0)
  pos = 0
  ctr = counter
  while pos < length
    _chachaBlock(key, ctr, n0, n1, n2, block)
    chunk = length - pos
    if chunk > 64 then chunk = 64 end if
    for j = 0 to chunk - 1
      output[pos + j] = data[pos + j] ^ block[j]
    end for
    pos = pos + chunk
    ctr = ctr + 1
  end while
  fillBytes(block, 0, 64, 0)
end function

/// Carry-propagate five 26-bit Poly1305 limbs, folding the limb-4
/// overflow back as 5 (2^130 = 5 mod p) and re-carrying once.
/// @internal
function _polyCarry(h0, h1, h2, h3, h4)
  c = h0 >> 26
  h0 = h0 & M26
  h1 = h1 + c
  c = h1 >> 26
  h1 = h1 & M26
  h2 = h2 + c
  c = h2 >> 26
  h2 = h2 & M26
  h3 = h3 + c
  c = h3 >> 26
  h3 = h3 & M26
  h4 = h4 + c
  hi = h4 >> 26
  h4 = h4 & M26
  h0 = h0 + 5 * hi
  c = h0 >> 26
  h0 = h0 & M26
  h1 = h1 + c
  c = h1 >> 26
  h1 = h1 & M26
  h2 = h2 + c
  c = h2 >> 26
  h2 = h2 & M26
  h3 = h3 + c
  c = h3 >> 26
  h3 = h3 & M26
  h4 = h4 + c
  return [h0, h1, h2, h3, h4]
end function

/// Poly1305 one-time authenticator over data with a 32-byte key.
/// Returns the 16-byte tag. Uses five 26-bit limbs; r is clamped from
/// key[0..15] and s is added from key[16..31] per RFC 8439.
/// @internal
function _poly1305(key, data)
  t0 = _le32(key, 0) & 0x0FFFFFFF
  t1 = _le32(key, 4) & 0x0FFFFFFC
  t2 = _le32(key, 8) & 0x0FFFFFFC
  t3 = _le32(key, 12) & 0x0FFFFFFC
  r0 = t0 & M26
  r1 = ((t0 >> 26) | (t1 << 6)) & M26
  r2 = ((t1 >> 20) | (t2 << 12)) & M26
  r3 = ((t2 >> 14) | (t3 << 18)) & M26
  r4 = t3 >> 8
  s0 = _le32(key, 16)
  s1 = _le32(key, 20)
  s2 = _le32(key, 24)
  s3 = _le32(key, 28)

  h0 = 0
  h1 = 0
  h2 = 0
  h3 = 0
  h4 = 0
  length = len(data)
  pos = 0
  while pos < length
    chunk = length - pos
    if chunk > 16 then chunk = 16 end if
    blockBuf = bytes(16, 0)
    copyBytes(blockBuf, 0, data, pos, chunk)
    if chunk < 16 then blockBuf[chunk] = 1 end if
    b0 = _le32(blockBuf, 0)
    b1 = _le32(blockBuf, 4)
    b2 = _le32(blockBuf, 8)
    b3 = _le32(blockBuf, 12)
    a0 = b0 & M26
    a1 = ((b0 >> 26) | (b1 << 6)) & M26
    a2 = ((b1 >> 20) | (b2 << 12)) & M26
    a3 = ((b2 >> 14) | (b3 << 18)) & M26
    a4 = (b3 >> 8) | (1 << 24)
    h = _polyCarry(h0 + a0, h1 + a1, h2 + a2, h3 + a3, h4 + a4)
    h0 = h[0]
    h1 = h[1]
    h2 = h[2]
    h3 = h[3]
    h4 = h[4]
    d0 = h0 * r0 + 5 * (h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1)
    d1 = h0 * r1 + h1 * r0 + 5 * (h2 * r4 + h3 * r3 + h4 * r2)
    d2 = h0 * r2 + h1 * r1 + h2 * r0 + 5 * (h3 * r4 + h4 * r3)
    d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + 5 * (h4 * r4)
    d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0
    h = _polyCarry(d0, d1, d2, d3, d4)
    h0 = h[0]
    h1 = h[1]
    h2 = h[2]
    h3 = h[3]
    h4 = h[4]
    pos = pos + chunk
  end while

  // Fold any limb-4 remainder (2^130 = 5 mod p) until h4 < 2^26.
  while h4 > M26
    h4 = h4 - 0x4000000
    h = _polyCarry(h0 + 5, h1, h2, h3, h4)
    h0 = h[0]
    h1 = h[1]
    h2 = h[2]
    h3 = h[3]
    h4 = h[4]
  end while

  // Conditional subtraction of p = 2^130-5: compute H + 5 with plain
  // carries. The mod-p fold inside _polyCarry would hide the carry out
  // of limb 4, so this check must not use _polyCarry. H >= p exactly
  // when the carry out of limb 4 fires; then H - p = 0.
  u0 = h0 + 5
  cc = u0 >> 26
  u0 = u0 & M26
  u1 = h1 + cc
  cc = u1 >> 26
  u1 = u1 & M26
  u2 = h2 + cc
  cc = u2 >> 26
  u2 = u2 & M26
  u3 = h3 + cc
  cc = u3 >> 26
  u3 = u3 & M26
  u4 = h4 + cc
  if u4 > M26 then
    h0 = u0
    h1 = u1
    h2 = u2
    h3 = u3
    h4 = u4 & M26
  end if

  // Serialize the low 128 bits, add s, and emit the tag.
  w0 = h0 | ((h1 & 0x3F) << 26)
  w1 = (h1 >> 6) | ((h2 & 0xFFF) << 20)
  w2 = (h2 >> 12) | ((h3 & 0x3FFFF) << 14)
  w3 = (h3 >> 18) | ((h4 & 0xFFFFFF) << 8)
  t = w0 + s0
  o0 = t & M32
  c = t >> 32
  t = w1 + s1 + c
  o1 = t & M32
  c = t >> 32
  t = w2 + s2 + c
  o2 = t & M32
  c = t >> 32
  o3 = (w3 + s3 + c) & M32
  tag = bytes(16, 0)
  tag[0] = o0 & 0xFF
  tag[1] = (o0 >> 8) & 0xFF
  tag[2] = (o0 >> 16) & 0xFF
  tag[3] = (o0 >> 24) & 0xFF
  tag[4] = o1 & 0xFF
  tag[5] = (o1 >> 8) & 0xFF
  tag[6] = (o1 >> 16) & 0xFF
  tag[7] = (o1 >> 24) & 0xFF
  tag[8] = o2 & 0xFF
  tag[9] = (o2 >> 8) & 0xFF
  tag[10] = (o2 >> 16) & 0xFF
  tag[11] = (o2 >> 24) & 0xFF
  tag[12] = o3 & 0xFF
  tag[13] = (o3 >> 8) & 0xFF
  tag[14] = (o3 >> 16) & 0xFF
  tag[15] = (o3 >> 24) & 0xFF
  return tag
end function

/// Build the RFC 8439 Poly1305 MAC input: padded aad, padded ciphertext,
/// then both lengths as 64-bit little-endian integers.
/// @internal
function _macData(aad, ct)
  mac = aad
  if len(aad) % 16 != 0 then mac = mac + bytes(16 - len(aad) % 16, 0) end if
  mac = mac + ct
  if len(ct) % 16 != 0 then mac = mac + bytes(16 - len(ct) % 16, 0) end if
  lens = bytes(16, 0)
  aadLength = len(aad)
  ctLength = len(ct)
  for i = 0 to 7
    lens[i] = (aadLength >> (i * 8)) & 0xFF
    lens[i + 8] = (ctLength >> (i * 8)) & 0xFF
  end for
  return mac + lens
end function

/// Validate ChaCha20-Poly1305 key, nonce and additional-data arguments.
/// @internal
function _validate(key, nonce, aad)
  if typeof(key) != "bytes" or len(key) != 32 then return false end if
  if typeof(nonce) != "bytes" or len(nonce) != 12 then return false end if
  if typeof(aad) != "bytes" then return false end if
  return true
end function

/// Encrypt and authenticate a message with ChaCha20-Poly1305 (RFC 8439).
/// The result is the ciphertext followed by the 16-byte Poly1305 tag.
/// @param key 32-byte ChaCha20 key.
/// @param nonce 12-byte nonce.
/// @param aad Additional authenticated data; may be empty.
/// @param plaintext Data to encrypt; any length.
function seal(key, nonce, aad, plaintext)
  if not _validate(key, nonce, aad) then return error(CHACHA20POLY1305_ERR, "Invalid ChaCha20-Poly1305 arguments") end if
  if typeof(plaintext) != "bytes" then return error(CHACHA20POLY1305_ERR, "Invalid ChaCha20-Poly1305 arguments") end if
  n0 = _le32(nonce, 0)
  n1 = _le32(nonce, 4)
  n2 = _le32(nonce, 8)
  ct = bytes(len(plaintext), 0)
  if len(plaintext) > 0 then _chachaXor(key, n0, n1, n2, 1, plaintext, ct) end if
  otk = _oneTimeKey(key, n0, n1, n2)
  tag = _poly1305(otk, _macData(aad, ct))
  fillBytes(otk, 0, 32, 0)
  return ct + tag
end function

/// Verify and decrypt a ChaCha20-Poly1305 seal output. The authentication
/// tag is checked before any plaintext is produced; a mismatch returns
/// error(282, "authentication failed") and never yields plaintext.
/// @param key 32-byte ChaCha20 key.
/// @param nonce 12-byte nonce.
/// @param aad Additional authenticated data; may be empty.
/// @param ciphertext seal output: ciphertext followed by a 16-byte tag.
function open(key, nonce, aad, ciphertext)
  if not _validate(key, nonce, aad) then return error(CHACHA20POLY1305_ERR, "Invalid ChaCha20-Poly1305 arguments") end if
  if typeof(ciphertext) != "bytes" or len(ciphertext) < 16 then return error(CHACHA20POLY1305_ERR, "Invalid ChaCha20-Poly1305 arguments") end if
  ctLength = len(ciphertext) - 16
  ct = slice(ciphertext, 0, ctLength)
  receivedTag = slice(ciphertext, ctLength, 16)
  n0 = _le32(nonce, 0)
  n1 = _le32(nonce, 4)
  n2 = _le32(nonce, 8)
  otk = _oneTimeKey(key, n0, n1, n2)
  expectedTag = _poly1305(otk, _macData(aad, ct))
  fillBytes(otk, 0, 32, 0)
  diff = 0
  for i = 0 to 15
    diff = diff | (expectedTag[i] ^ receivedTag[i])
  end for
  if diff != 0 then return error(CHACHA20POLY1305_AUTH_ERR, "authentication failed") end if
  plaintext = bytes(ctLength, 0)
  if ctLength > 0 then _chachaXor(key, n0, n1, n2, 1, ct, plaintext) end if
  return plaintext
end function