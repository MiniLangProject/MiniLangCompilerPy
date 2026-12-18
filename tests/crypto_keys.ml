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

// Ed25519 key generation/signing vectors (RFC 8032) and RSA key generation,
// PKCS#1 v1.5 and PSS signing against a fixed key and freshly generated keys.

import std.crypto.ed25519 as ed
import std.crypto.rsa as rsa
import std.bytes as bin
import std.math.bigint as bigint

failures = 0

function check(condition, name)
  global failures
  if condition then
    print "[OK] " + name
  else
    print "[FAIL] " + name
    failures = failures + 1
  end if
end function

function main(args)
  // ---- Ed25519 RFC 8032 vectors -------------------------------------------
  seeds = [
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"]
  messages = ["", "72", "af82"]
  publics = [
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"]
  signatures = [
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"]

  for i = 0 to len(seeds) - 1
    seed = bin.fromHex(seeds[i])
    message = bin.fromHex(messages[i])
    publicKey = bin.fromHex(publics[i])
    signature = bin.fromHex(signatures[i])
    derived = ed.publicKeyFromSeed(seed)
    check(bin.toHex(derived) == publics[i], "RFC8032 " + str(i + 1) + " public key")
    produced = ed.sign(seed, message)
    check(bin.toHex(produced) == signatures[i], "RFC8032 " + str(i + 1) + " signature")
    check(ed.verify(publicKey, message, signature), "RFC8032 " + str(i + 1) + " verify")
  end for

  pair = ed.keyPair()
  check(len(pair.publicKey) == 32 and len(pair.privateKey) == 32,
        "keyPair field lengths")
  check(bin.toHex(ed.publicKeyFromSeed(pair.privateKey)) == bin.toHex(pair.publicKey),
        "keyPair public key derives from seed")
  sample = bytes("MiniLang Ed25519 signing")
  produced = ed.sign(pair.privateKey, sample)
  check(ed.verify(pair.publicKey, sample, produced), "sign/verify roundtrip")
  tampered = bin.copy(sample)
  tampered[0] = tampered[0] ^ 1
  check(not ed.verify(pair.publicKey, tampered, produced), "tampered message rejected")
  badSeed = try(ed.sign(bytes(31, 0), sample))
  check(typeof(badSeed) == "error", "short seed rejected")

  // ---- RSA PKCS#1 v1.5 against a fixed key (.NET generated) ----------------
  modulus = bin.fromHex("d132b96af727f8da80e8321f7a0ed6cb7684a4d00007af7cc2005f73c963ac12c3c151fe2c9954c10358b10d8c921f2d6eef05c2c8a52bdf54b75d14046854f2d3cf8b7b417d142cb57c2f51641a1765cb8e4db5633b5b7bfb612fe8a5f59b888fd6d686f6be7b0f6e9a24aae014f4a8f90f2c7bdd2d4408ab6ab6b5c344b246ab201fc6787484c4337be3e6905a4742d5e2feae832a26ca3705e16b74831d6e881b24d8cecfba1f1770e90c7cb2f5033261c334af178241210dae6d8da57d2bd75fdd0a70601a2896551cfbe0c018e917a070f685c71fd1ae44b45b6ba95036a57eede141712b0bcc86de4221512ec378a51e41b2a7f86cdb8ed71ffab2e989")
  exponent = bin.fromHex("010001")
  privateExponent = bin.fromHex("283ac3f371022bd6013225e96db48ad3e7bfcc5dff937ac8d819f04138fa44edfadd236268bb37d4424b7d08e8fe74a66d0de422b829234db861e6b161c39a8a73f71690a660624fd2bac5f2b5f85a8585e6a0c500073b299586f40a9e57a40857f8ed9a58bafab95600a88a7fbb27ed92afbb533a8e68e5ede900a7e59c415802a477dfc20b1535bd24d3d001c8a9acc1b816a4f66e68da0a9e5b48ed3ce65acaefdcd5cc376aeadd449beca3bea7cbb447ecb547bd441a8c37535007481f1406bcb6a7017545c637c4039caa4db68da35e8928e35f75da6ab1d273c0d6b31658d40fb6ad5c9c98cd2d27e496d06ec6fe99752af16f9721b6177050275c4f9d")
  expected = "4e34b99b388342a2b18f560c16fb5c736063ead81e50972bb7175e3512fc7a7d744874497f5bcf3851efd6ef96e03bb486394757bdd4184ef00f70b7dbc1009e0dab3d73ef7e984fd9ab684fe5c062701288fbd7df96b1919cfc44b1f363fd7176e0784a943ed52fc597da08335e0935213d798b5b8df401895d18d8929d802c58b10e98101f6404355d4351f850a5eafed2cecf435899b087ee4efbd9e6ae143985fb2cdab76e900db6e1086115d740b87d812be7a7e1ca3c260c8024e34eef85b4d65cf73e3c4c6c73a9a6fb2a67c30798f318a87f9c39fbb91b39aa2c47f5115940891d3c190194acb5227be2718f2e5aefd596f8a7fc032a6edb9c72cdac"
  message = bytes("MiniLang RSA test message")

  signature = rsa.signPkcs1(modulus, exponent, privateExponent, message)
  check(typeof(signature) == "bytes", "PKCS1 signature returned")
  check(bin.toHex(signature) == expected, "PKCS1 signature matches .NET")
  check(rsa.verifyPkcs1(modulus, exponent, message, signature), "PKCS1 verify accepts")
  check(not rsa.verifyPkcs1(modulus, exponent, bytes("MiniLang RSA test messagf"), signature),
        "PKCS1 verify rejects tampered message")

  // ---- RSA PSS -------------------------------------------------------------
  pss = rsa.signPss(modulus, exponent, privateExponent, message)
  check(typeof(pss) == "bytes" and len(pss) == len(modulus), "PSS signature length")
  check(rsa.verifyPss(modulus, exponent, message, pss), "PSS verify accepts")
  check(not rsa.verifyPss(modulus, exponent, bytes("MiniLang RSA test messagf"), pss),
        "PSS verify rejects tampered message")
  check(not rsa.verifyPss(modulus, exponent, message, pss, "SHA256", 20),
        "PSS verify rejects wrong salt length")
  check(not rsa.verifyPss(modulus, exponent, message, pss, "SHA384"),
        "PSS verify rejects wrong hash")

  badHash = try(rsa.signPkcs1(modulus, exponent, privateExponent, message, "MD5"))
  check(typeof(badHash) == "error", "unsupported hash rejected")
  shortKey = try(rsa.signPkcs1(modulus, exponent, bytes(2, 0), message))
  check(typeof(shortKey) == "error", "short private exponent rejected")

  // ---- RSA key generation --------------------------------------------------
  small = rsa.generateKeyPair(1024)
  check(typeof(small) == "struct", "1024-bit key pair returned")
  check(len(small.modulus) == 128, "1024-bit modulus length")
  check(bin.toHex(small.exponent) == "010001", "generated exponent is 65537")
  check(len(small.p) == 64 and len(small.q) == 64, "generated prime lengths")
  check(len(small.d) == 128, "generated private exponent length")
  signature = rsa.signPkcs1(small.modulus, small.exponent, small.d, message)
  check(rsa.verifyPkcs1(small.modulus, small.exponent, message, signature),
        "1024-bit PKCS1 roundtrip")
  pss = rsa.signPss(small.modulus, small.exponent, small.d, message)
  check(rsa.verifyPss(small.modulus, small.exponent, message, pss),
        "1024-bit PSS roundtrip")

  large = rsa.generateKeyPair(2048)
  check(len(large.modulus) == 256, "2048-bit modulus length")
  signature = rsa.signPkcs1(large.modulus, large.exponent, large.d, message, "SHA512")
  check(rsa.verifyPkcs1(large.modulus, large.exponent, message, signature, "SHA512"),
        "2048-bit SHA-512 PKCS1 roundtrip")
  pss = rsa.signPss(large.modulus, large.exponent, large.d, message, "SHA512", 48)
  check(rsa.verifyPss(large.modulus, large.exponent, message, pss, "SHA512", 48),
        "2048-bit SHA-512 PSS roundtrip")

  tiny = try(rsa.generateKeyPair(256))
  check(typeof(tiny) == "error", "key size below 512 bits rejected")
  odd = try(rsa.generateKeyPair(1023))
  check(typeof(odd) == "error", "non-byte-aligned key size rejected")

  if failures == 0 then
    print "OK crypto keys"
    return 0
  end if
  print "FAIL crypto keys (" + str(failures) + " check(s) failed)"
  return 1
end function
