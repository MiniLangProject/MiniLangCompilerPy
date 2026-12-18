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

// Tests for std.crypto.aes_ctr and std.crypto.chacha20poly1305.

import std.assert as t
import std.crypto as crypto
import std.crypto.aes_ctr as ctr
import std.crypto.chacha20poly1305 as cp

function changedCopy(value, offset)
  output = slice(value, 0, len(value))
  output[offset] = output[offset] ^ 1
  return output
end function

// ---- AES-CTR helper: one NIST SP 800-38A known-answer vector ----
function runVector(label, keyHex, counterHex, plaintextHex, ciphertextHex)
  key = fromHex(keyHex)
  counter = fromHex(counterHex)
  plaintext = fromHex(plaintextHex)
  expected = fromHex(ciphertextHex)
  sealed = try(ctr.seal(key, counter, plaintext))
  if typeof(sealed) != "bytes" then
    t.assertEq(typeof(sealed), "bytes", label + " seal")
    return false
  end if
  ok = t.assertEq(hex(sealed), ciphertextHex, label + " encrypt")
  opened = try(ctr.open(key, counter, expected))
  if typeof(opened) != "bytes" then
    t.assertEq(typeof(opened), "bytes", label + " open")
    return false
  end if
  ok = t.assertEq(hex(opened), plaintextHex, label + " decrypt") and ok
  return ok
end function

function main(args)
  failures = 0

  // ---- ChaCha20 core: RFC 8439 section 2.4.2 block vector ----
  blockKey = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  blockNonce = fromHex("000000090000004a00000000")
  block = bytes(64, 0)
  cp._chachaBlock(blockKey, 1, 0x09000000, 0x4a000000, 0, block)
  if not t.assertEq(hex(block), "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", "ChaCha20 block RFC 8439 2.4.2") then
    failures = failures + 1
  end if

  // ---- ChaCha20-Poly1305: RFC 8439 section 2.8.2 AEAD vector ----
  aeadKey = fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  aeadNonce = fromHex("070000004041424344454647")
  aeadAad = fromHex("50515253c0c1c2c3c4c5c6c7")
  aeadPt = bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
  sealed = cp.seal(aeadKey, aeadNonce, aeadAad, aeadPt)
  if typeof(sealed) != "bytes" then
    if not t.assertEq(typeof(sealed), "bytes", "ChaCha20-Poly1305 RFC 8439 2.8.2 seal") then
      failures = failures + 1
    end if
  else
    if not t.assertEq(len(sealed), 130, "ChaCha20-Poly1305 RFC 8439 2.8.2 length") then
      failures = failures + 1
    end if
    if not t.assertEq(hex(slice(sealed, 0, 4)), "d31a8d34", "ChaCha20-Poly1305 RFC 8439 2.8.2 ct prefix") then
      failures = failures + 1
    end if
    if not t.assertEq(hex(slice(sealed, 114, 16)), "1ae10b594f09e26a7e902ecbd0600691", "ChaCha20-Poly1305 RFC 8439 2.8.2 tag") then
      failures = failures + 1
    end if
  end if

  // ---- ChaCha20-Poly1305 roundtrips, tamper and invalid-argument checks ----
  rKey = crypto.secureRandom(32)
  rNonce = crypto.secureRandom(12)
  rAad = crypto.secureRandom(13)
  rPt = crypto.secureRandom(200)
  rSealed = cp.seal(rKey, rNonce, rAad, rPt)
  if not t.assertEq(cp.open(rKey, rNonce, rAad, rSealed), rPt, "ChaCha20-Poly1305 random roundtrip") then
    failures = failures + 1
  end if
  eSealed = cp.seal(rKey, rNonce, bytes(0), bytes(0))
  if not t.assertEq(len(eSealed), 16, "ChaCha20-Poly1305 empty length") then
    failures = failures + 1
  end if
  if not t.assertEq(cp.open(rKey, rNonce, bytes(0), eSealed), bytes(0), "ChaCha20-Poly1305 empty roundtrip") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.open(rKey, rNonce, rAad, changedCopy(rSealed, 0)))), "error", "ChaCha20-Poly1305 rejects ct tamper") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.open(rKey, rNonce, rAad, changedCopy(rSealed, len(rSealed) - 1)))), "error", "ChaCha20-Poly1305 rejects tag tamper") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.open(rKey, rNonce, changedCopy(rAad, 0), rSealed))), "error", "ChaCha20-Poly1305 rejects aad tamper") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.open(changedCopy(rKey, 0), rNonce, rAad, rSealed))), "error", "ChaCha20-Poly1305 rejects wrong key") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.seal(bytes(31), rNonce, rAad, rPt))), "error", "ChaCha20-Poly1305 rejects 31-byte key") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.seal(rKey, bytes(11), rAad, rPt))), "error", "ChaCha20-Poly1305 rejects 11-byte nonce") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(cp.open(rKey, rNonce, rAad, bytes(15)))), "error", "ChaCha20-Poly1305 rejects short ciphertext") then
    failures = failures + 1
  end if

  // ---- AES-CTR: NIST SP 800-38A F.5.1 CTR-AES128.Encrypt ----
  // All three vectors below share the same four plaintext blocks and the
  // same initial counter; only the key and the expected ciphertext differ.
  nistPtHex = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
  nistCtrHex = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
  if not runVector("AES-128-CTR NIST SP 800-38A F.5.1", "2b7e151628aed2a6abf7158809cf4f3c", nistCtrHex, nistPtHex, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee") then
    failures = failures + 1
  end if

  // ---- AES-CTR: NIST SP 800-38A F.5.3 CTR-AES192.Encrypt ----
  if not runVector("AES-192-CTR NIST SP 800-38A F.5.3", "8e73b0f7da0e6452c810f32b809079e562f78a5094c2ef7ad562f78a5094c2ef", nistCtrHex, nistPtHex, "3553750fd92a4ca7e7f00c7e7420b346d0181b8ec3134abf3b84fbff8c9787e00c7748717c41c532339689e8f07c3699370112ba4a7ca1f6cc2c8cf3d235b4ba") then
    failures = failures + 1
  end if

  // ---- AES-CTR: NIST SP 800-38A F.5.5 CTR-AES256.Encrypt ----
  if not runVector("AES-256-CTR NIST SP 800-38A F.5.5", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", nistCtrHex, nistPtHex, "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6") then
    failures = failures + 1
  end if

  // ---- AES-CTR: counter wrap-around at 2^128 (counter = ff..ff) ----
  // Two blocks: ff..ff and 00..00, so the keystream must not hang or crash.
  wrapKey = fromHex("2b7e151628aed2a6abf7158809cf4f3c")
  wrapCounter = fromHex("ffffffffffffffffffffffffffffffff")
  wrapPt = fromHex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
  wrapResult = try(ctr.seal(wrapKey, wrapCounter, wrapPt))
  if typeof(wrapResult) != "bytes" then
    t.assertEq(typeof(wrapResult), "bytes", "AES-CTR counter wrap seal")
    failures = failures + 1
  else
    if not t.assertEq(hex(wrapResult), "e13338e36cb71962e00d020b4cedbd86d3dae15b04bb352fa0f59febfcb4da3e", "AES-CTR counter wrap encrypt") then
      failures = failures + 1
    end if
    if not t.assertEq(try(ctr.open(wrapKey, wrapCounter, wrapResult)), wrapPt, "AES-CTR counter wrap roundtrip") then
      failures = failures + 1
    end if
  end if

  // ---- AES-CTR: argument checks ----
  aesKey = fromHex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
  aesCounter = fromHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
  aesPt = fromHex("6bc1bee22e409f96e93d7e117393172a")
  aesExpectedCt = fromHex("601ec313775789a5b7a7f504bbf3d228")
  emptySeal = try(ctr.seal(aesKey, aesCounter, bytes(0)))
  if not t.assertEq(typeof(emptySeal), "bytes", "AES-CTR empty seal") then
    failures = failures + 1
  end if
  if not t.assertEq(len(try(ctr.open(aesKey, aesCounter, bytes(0)))), 0, "AES-CTR empty open") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(ctr.seal(bytes(15), aesCounter, aesPt))), "error", "AES-CTR rejects 15-byte key") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(ctr.seal(aesKey, bytes(15), aesPt))), "error", "AES-CTR rejects 15-byte counter") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(ctr.open(bytes(17), aesCounter, aesExpectedCt))), "error", "AES-CTR rejects 17-byte key") then
    failures = failures + 1
  end if
  if not t.assertEq(typeof(try(ctr.seal(aesKey, aesCounter, "text"))), "error", "AES-CTR rejects non-bytes plaintext") then
    failures = failures + 1
  end if

  // ---- AES-CTR: unauthenticated mode, flipping ciphertext bits must change the plaintext ----
  longPt = crypto.secureRandom(64)
  longCt = try(ctr.seal(aesKey, aesCounter, longPt))
  if typeof(longCt) != "bytes" then
    t.assertEq(typeof(longCt), "bytes", "AES-CTR tamper baseline seal")
    failures = failures + 1
  else
    if not t.assertEq(typeof(try(ctr.open(aesKey, aesCounter, changedCopy(longCt, 0)))), "bytes", "AES-CTR tamper first byte is not an error") then
      failures = failures + 1
    end if
    if not t.assertNe(try(ctr.open(aesKey, aesCounter, changedCopy(longCt, 0))), longPt, "AES-CTR tampering byte 0 changes plaintext") then
      failures = failures + 1
    end if
    if not t.assertNe(try(ctr.open(aesKey, aesCounter, changedCopy(longCt, 16))), longPt, "AES-CTR tampering byte 16 changes plaintext") then
      failures = failures + 1
    end if
    if not t.assertNe(try(ctr.open(aesKey, aesCounter, changedCopy(longCt, len(longCt) - 1))), longPt, "AES-CTR tampering last byte changes plaintext") then
      failures = failures + 1
    end if
  end if

  // ---- AES-CTR: random roundtrips over the interesting length classes ----
  lengths = [0, 1, 15, 16, 17, 64, 1000]
  keySizes = [16, 24, 32]
  for i = 0 to 6
    length = lengths[i]
    key = crypto.secureRandom(keySizes[i % 3])
    counter = crypto.secureRandom(16)
    plaintext = crypto.secureRandom(length)
    sealedRandom = try(ctr.seal(key, counter, plaintext))
    if typeof(sealedRandom) != "bytes" then
      t.assertEq(typeof(sealedRandom), "bytes", "AES-CTR random seal " + str(length) + " bytes")
      failures = failures + 1
    else
      if not t.assertEq(len(sealedRandom), length, "AES-CTR random length " + str(length) + " bytes") then
        failures = failures + 1
      end if
      opened = try(ctr.open(key, counter, sealedRandom))
      if not t.assertEq(opened, plaintext, "AES-CTR random roundtrip " + str(length) + " bytes") then
        failures = failures + 1
      end if
    end if
  end for

  // ---- AES-CTR: block alignment, a 17-byte payload reuses the first block's keystream ----
  alignedPt = crypto.secureRandom(17)
  alignedSeal = try(ctr.seal(aesKey, aesCounter, alignedPt))
  prefixSeal = try(ctr.seal(aesKey, aesCounter, slice(alignedPt, 0, 16)))
  if typeof(alignedSeal) != "bytes" or typeof(prefixSeal) != "bytes" then
    t.assertEq(typeof(alignedSeal), "bytes", "AES-CTR alignment seal")
    failures = failures + 1
  else if not t.assertEq(hex(slice(alignedSeal, 0, 16)), hex(prefixSeal), "AES-CTR alignment keeps the first block independent") then
    failures = failures + 1
  end if

  if failures == 0 then
    print "[OK] std.crypto stream"
    return 0
  end if
  print "[FAIL] std.crypto stream (" + str(failures) + " failed)"
  return 1
end function
