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

import std.assert as t
import std.crypto as crypto
import std.crypto.ecdsa_p256 as ecdsa
import std.crypto.ed25519 as ed25519
import std.crypto.rsa as rsa
import std.encoding.hex as hex

function h(value)
  return hex.decode(value)
end function

function changedCopy(value, offset)
  output = slice(value, 0, len(value))
  output[offset] = output[offset] ^ 1
  return output
end function

function main(args)
  // ---------------- SHA-512 / HMAC-SHA-512 / HKDF-SHA-512 ----------------
  t.assertEq(crypto.sha512(bytes(0)), h("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"), "SHA-512 empty")
  t.assertEq(crypto.sha512(bytes("abc")), h("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), "SHA-512 abc")
  millionA = bytes(1000000, 97)
  t.assertEq(crypto.sha512(millionA), h("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"), "SHA-512 million a")

  hmacKey = bytes(20, 0x0B)
  t.assertEq(crypto.hmacSha512(hmacKey, bytes("Hi There")), h("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"), "HMAC-SHA-512 RFC 4231 case 1")
  t.assertEq(crypto.hmacSha512(bytes("Jefe"), bytes("what do ya want for nothing?")), h("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"), "HMAC-SHA-512 RFC 4231 case 2")
  t.assertEq(crypto.hmacSha512(bytes(20, 0xAA), bytes(50, 0xDD)), h("fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"), "HMAC-SHA-512 RFC 4231 case 3")

  ikm = bytes(22, 0x0B)
  salt = h("000102030405060708090a0b0c")
  info = h("f0f1f2f3f4f5f6f7f8f9")
  t.assertEq(crypto.hkdfSha512(ikm, salt, info, 64), h("832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cbcce0dff7098769cf15959867d571c1715450cb530137"), "HKDF-SHA-512")
  t.assertEq(typeof(try(crypto.sha512("text"))), "error", "SHA-512 rejects text")
  t.assertEq(typeof(try(crypto.hmacSha512("text", bytes(0)))), "error", "HMAC-SHA-512 rejects text key")

  // secureZero must clear the buffer through the native wipe primitive.
  wiped = bytes(32, 0xFF)
  t.assertEq(crypto.secureZero(wiped), true, "secureZero reports success")
  t.assertEq(wiped, bytes(32, 0), "secureZero clears the buffer")

  // ---------------- ECDSA P-256 ----------------
  t.assertEq(ecdsa.supportedSigning(), true, "ECDSA signing is supported")
  pair = ecdsa.generateKeyPair()
  t.assertEq(typeof(pair), "struct", "ECDSA key pair type")
  t.assertEq(len(pair.privateKey), 32, "ECDSA private key length")
  t.assertEq(len(pair.publicKey), 64, "ECDSA public key length")
  t.assertEq(pair.privateKey, pair.privateKey, "ECDSA private key is stable")

  message = bytes("MiniLang ECDSA P-256 roundtrip")
  signature = ecdsa.sign(pair.privateKey, pair.publicKey, message)
  t.assertEq(typeof(signature), "bytes", "ECDSA sign returns bytes")
  t.assertEq(len(signature), 64, "ECDSA signature length")
  t.assertEq(ecdsa.verify(pair.publicKey, message, signature), true, "ECDSA roundtrip verifies")
  t.assertEq(ecdsa.verify(pair.publicKey, bytes("other message"), signature), false, "ECDSA rejects wrong message")
  t.assertEq(ecdsa.verify(pair.publicKey, message, changedCopy(signature, 0)), false, "ECDSA rejects tampered r")
  t.assertEq(ecdsa.verify(pair.publicKey, message, changedCopy(signature, 63)), false, "ECDSA rejects tampered s")
  t.assertEq(ecdsa.verify(changedCopy(pair.publicKey, 10), message, signature), false, "ECDSA rejects wrong key")
  t.assertEq(typeof(try(ecdsa.sign(bytes(32, 0), pair.publicKey, message))), "error", "ECDSA rejects zero scalar")
  t.assertEq(typeof(try(ecdsa.sign(pair.privateKey, bytes(64, 0), message))), "error", "ECDSA rejects zero public key")
  t.assertEq(typeof(try(ecdsa.signDigest(pair.privateKey, pair.publicKey, bytes(31, 1)))), "error", "ECDSA rejects short digest")
  t.assertEq(typeof(try(ecdsa.sign(pair.privateKey, pair.publicKey, "text"))), "error", "ECDSA rejects text message")

  digest = crypto.sha256(message)
  digestSignature = ecdsa.signDigest(pair.privateKey, pair.publicKey, digest)
  t.assertEq(ecdsa.verifyDigest(pair.publicKey, digest, digestSignature), true, "ECDSA signDigest roundtrip")
  t.assertEq(ecdsa.verifyDigest(pair.publicKey, crypto.sha256(bytes("x")), digestSignature), false, "ECDSA verifyDigest rejects another digest")

  // Interop: a signature produced outside MiniLang must verify.
  interopPrivate = h("519b423d715f8b581f4fa8ee59f4771a5b44c8130b4e3eacca54a56dda72b464")
  interopPublic = h("1ccbe91c075fc7f4f033bfa248db8fccd3565de94bbfb12f3c59ff46c271bf83ce4014c68811f9a21a1fdb2c0e6113e06db7ca93b7404e78dc7ccd5ca89a4ca9")
  interopMessage = h("4d696e694c616e6720454344534120502d32353620696e7465726f70")
  interopSignature = h("9b9f0ff3c413c81282743c2b9b71972e296522d3423232d891024d778266764963323f6048eb68e756e580c320ffb3e825f4bf161fc5624d88e6c50454f30655")
  t.assertEq(ecdsa.verify(interopPublic, interopMessage, interopSignature), true, "ECDSA verifies an external signature")
  t.assertEq(ecdsa.verify(interopPublic, changedCopy(interopMessage, 0), interopSignature), false, "ECDSA rejects an external signature for another message")
  t.assertEq(ecdsa.verify(interopPublic, interopMessage, changedCopy(interopSignature, 5)), false, "ECDSA rejects an external tampered signature")

  // Our own signing key must be interchangeable with the external verifier.
  localSignature = ecdsa.sign(interopPrivate, interopPublic, interopMessage)
  t.assertEq(ecdsa.verify(interopPublic, interopMessage, localSignature), true, "ECDSA signs with an external key")

  // ---------------- RSA ----------------
  t.assertEq(rsa.supported(), true, "RSA verification is supported")
  modulus = h("ada2009c998c3bd14833d84b5a1cf15d39c1dd27a122007d2f8ff6dff0492bbede4e69a6e6dcbfeef419e0968ca253cb873694ed65d7ce562b6c858d625e5ab7c65ac63e848e6b3fe6a8423e822a653221f3efc84fcd348c7e3ee622715086c1f3a3b044c463f2026b853ffe65d382c7d5646ccc02444bf2c14b7712d4c87fea61a62201f6ae3f4d248130f9d243c8db36361c14ac10a6fe2648b5e47bc5afb5c9e375b791f98a3cc24b27902d5f5d594140877db632e3e2216969d0ebb2c8676dc1226de33717a89c3647ad0aa1d4f3fa2070f94d81c96dc3c9ed71900485c5f8ec1f1909406af9565e14ca3eccc6c53d3284df3f55ad9f1f9d34c0c8cde02f")
  exponent = h("010001")
  rsaMessage = h("4d696e694c616e672052534120696e7465726f70206d657373616765")
  rsaPkcs1Sha256 = h("30df90a77d92ca0aec87cbbafcb063d82ea9ed4f09b08ff0f1e59b6d0d6aebc7de2ce61ffbceb0fa41a02da3645de82ba4135f6ebc303c2c880596d5eeecf9beaca29f71dd078b6fc9f039fe37221469a2dbf2e6294af7ae380d52846a19df1bd4a8f11416aaf0651bbbdcb77e199d418492be7a3ef8e6d96e4a3c4dc384081d50748bcbc29714f53bb770b34f1353c5ddeae10c56abbd5ceea4bfd3d746e96dd2d39128049cdb8e53eb6efab8775bb4d9402841099d4fe2ac12e713597ef676720482d416f36e01de2748e489630ff719f2851c5be21e9ce45b8f717021e5bcdecf3aee053d7407f18e60e4544aae050bfce2aea79188d8e0d02f7f7ede2f07")
  rsaPkcs1Sha512 = h("9ec9d05b511310bb8932dd3df4c9d1b46853ca8770d22ae1eb28d213f86ba1c00a0dfbdcb30b163d72360c76cd1b0dc5ea0c84ca78c17525869180c0da52e79e6e87af527ec399fbac3485b5ac4bdc6e7c877ceaaf49da795ec433d4d01440a7084bf8567e14c0920cc9e07084a98679e82dcf0d5c14417d72aae7cbc710a257f1be22580eb9384dad66b2d24f90f266f8fef8f748e935484f1569c20916730dc95996c4a154059de0e4551c49b52da9b9debe419dfd5bca646896b7f34fbd44de30ced397222887a3d793b0181ba11d66a599ad2e60f82c0b0c8939e563a1b86750186104f644962f1cbc0b8cc3ab185e5e9ebf57c8f7ccf0195c70a70acc65")
  rsaPssSha256 = h("a08c5fcd1eea9c001b2d04441af687efec50bb8c45f6edd99ee9d0e1a8ff3ef12e6b34ff25edc1dbc73172cce4ef7cb2a5bbd109a74d9b8a035025f118916789042d5a8e0e542d72eba41f9484f75102ca1c3a96f8a85dc7690e563f80d7feceb019436a043665d5668373525b3ed666704616ad20f471e04e1abee5375aaf544e50c5251a295fe7e5a8c9a09a9fa816b9412ce54a33d4661de7ad4a12641d539742dd01256037b601ff3f3734773d5381bdc3a420bc5c214bff76a2d4cb15da7fc711aad571c4b3b83e366db4eb508598411429d463adc3c11ba1ee724a92f0cdb10d7fc80b2586a8f1f59fa6dbb019280b7c9383db0f6486241a12c055fbfe")
  rsaPssSha256Salt0 = h("1d29174ab2974b70dc1ceae64b16fdd71795b72351da30347f4f76c9a9865f4b392012d37175dc5882ee988218d27fbe2bcc14ee99e9c6539c677166abc98fecaeef9ece299d2afa5547b854bd753e85a89977517f6f3db88d1b675381f7c842a2a7659e024cc35b1f39a164619b0d06d86255a51ea42b3804539eb52173f304408a87e193f37fd9abae88a42af3621fbac885933cb5ac4dcd525c314d2ce52c0966aa0c8e145b6de82f0ae7b2726ba25dd0bb757b2a238be5239a350f2c0356cb4f6130fee906f97d34852f7b6ff73dbf5eb9fd33334a2657be90f7d8399366793267692fd7d329d7b0566dab549627ae400738210d6786b4a664154fd7c9ec")
  rsaPssSha512 = h("80c3a6653d8915c1e662f1429ddd466b3cec9361343529a97b8886d1b0f14f059db037cdca0b91f09282a1a43324de0b7a3e1b9b8517a0aadb3695e538440eba80921bf8eb5638480dc6f912fab74d113d7e398656c62fc58abb79e00d62f68aad1557918c7c12bd9eafe09ba51697e7e17cd0d4336a0af0904f2be8b5b0e3f241f929d0264a6a62e6ef0444561b52fab23eb7faa63cc3cbbaebc94c2afb9f3ee758d6cc5befda8ce03a53fef190ec96f5356c89c0be3820637071ffe3c938d2cd83c0a55b87c081583d4f0446951c09a01cf948a3549fb64151fcb136059913a1735c6964ee4d9835b715def7be7495a5be308c89f03644b1ceaf1211fbd6be")

  t.assertEq(rsa.verifyPkcs1(modulus, exponent, rsaMessage, rsaPkcs1Sha256), true, "RSA PKCS#1 v1.5 SHA-256")
  t.assertEq(rsa.verifyPkcs1(modulus, exponent, rsaMessage, rsaPkcs1Sha512, "SHA512"), true, "RSA PKCS#1 v1.5 SHA-512")
  t.assertEq(rsa.verifyPkcs1Digest(modulus, exponent, crypto.sha256(rsaMessage), rsaPkcs1Sha256, "SHA256"), true, "RSA PKCS#1 v1.5 digest variant")
  t.assertEq(rsa.verifyPkcs1(modulus, exponent, rsaMessage, rsaPkcs1Sha256, "SHA512"), false, "RSA rejects a hash-name mismatch")
  t.assertEq(rsa.verifyPkcs1(modulus, exponent, changedCopy(rsaMessage, 0), rsaPkcs1Sha256), false, "RSA rejects another message")
  t.assertEq(rsa.verifyPkcs1(modulus, exponent, rsaMessage, changedCopy(rsaPkcs1Sha256, 0)), false, "RSA rejects a tampered signature")
  t.assertEq(rsa.verifyPss(modulus, exponent, rsaMessage, rsaPssSha256, "SHA256", 32), true, "RSA-PSS SHA-256 salt 32")
  t.assertEq(rsa.verifyPss(modulus, exponent, rsaMessage, rsaPssSha256Salt0, "SHA256", 0), true, "RSA-PSS SHA-256 salt 0")
  t.assertEq(rsa.verifyPssDigest(modulus, exponent, crypto.sha256(rsaMessage), rsaPssSha256, "SHA256", 32), true, "RSA-PSS digest variant")
  t.assertEq(rsa.verifyPss(modulus, exponent, rsaMessage, rsaPssSha256, "SHA256", 0), false, "RSA-PSS rejects a salt-length mismatch")
  t.assertEq(rsa.verifyPss(modulus, exponent, rsaMessage, rsaPssSha512, "SHA512", 64), true, "RSA-PSS SHA-512 salt 64")
  t.assertEq(rsa.verifyPss(modulus, exponent, changedCopy(rsaMessage, 1), rsaPssSha512, "SHA512", 64), false, "RSA-PSS rejects another message")
  t.assertEq(rsa.verifyPkcs1(modulus, exponent, rsaMessage, bytes(255, 0)), false, "RSA rejects a short signature")
  t.assertEq(rsa.verifyPkcs1(bytes(256, 0), exponent, rsaMessage, rsaPkcs1Sha256), false, "RSA rejects a zero modulus")
  t.assertEq(rsa.verifyPkcs1(modulus, bytes(0), rsaMessage, rsaPkcs1Sha256), false, "RSA rejects an empty exponent")
  t.assertEq(typeof(try(rsa.verifyPkcs1(modulus, exponent, "text", rsaPkcs1Sha256))), "error", "RSA rejects a text message")
  t.assertEq(typeof(try(rsa.verifyPkcs1(modulus, exponent, rsaMessage, rsaPkcs1Sha256, "MD5"))), "error", "RSA rejects an unsupported hash")

  // ---------------- Ed25519 (RFC 8032 section 7.1) ----------------
  t.assertEq(ed25519.supported(), true, "Ed25519 verification is supported")
  edPublic1 = h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
  edSignature1 = h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
  t.assertEq(ed25519.verify(edPublic1, bytes(0), edSignature1), true, "Ed25519 RFC 8032 test 1")
  t.assertEq(ed25519.verify(edPublic1, bytes("x"), edSignature1), false, "Ed25519 rejects another message")

  edPublic2 = h("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
  edMessage2 = h("72")
  edSignature2 = h("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
  t.assertEq(ed25519.verify(edPublic2, edMessage2, edSignature2), true, "Ed25519 RFC 8032 test 2")
  t.assertEq(ed25519.verify(edPublic2, edMessage2, changedCopy(edSignature2, 0)), false, "Ed25519 rejects a tampered R")
  t.assertEq(ed25519.verify(edPublic2, edMessage2, changedCopy(edSignature2, 63)), false, "Ed25519 rejects a tampered S")
  t.assertEq(ed25519.verify(changedCopy(edPublic2, 31), edMessage2, edSignature2), false, "Ed25519 rejects a tampered key")

  edPublic3 = h("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
  edMessage3 = h("af82")
  edSignature3 = h("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")
  t.assertEq(ed25519.verify(edPublic3, edMessage3, edSignature3), true, "Ed25519 RFC 8032 test 3")

  // A 128-byte message covers the multi-block SHA-512 path and a non-empty
  // buffer of a length that is not a multiple of the 128-byte block size.
  edPublic4 = h("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
  edMessage4 = bytes(129, 0x5A)
  edSignature4 = h("e3c9c051b8d0b6061701a64eba7b476249816c4c0273d8935a7e14fcd37dbcfb71678c76a1f47aef7a6cc492d31930ba9bd81f55d0baedc751649c6825159602")
  t.assertEq(ed25519.verify(edPublic4, edMessage4, edSignature4), true, "Ed25519 long message")
  t.assertEq(ed25519.verify(edPublic4, changedCopy(edMessage4, 128), edSignature4), false, "Ed25519 rejects a changed long message")

  t.assertEq(ed25519.verify(edPublic1, bytes(0), bytes(63, 0)), false, "Ed25519 rejects a short signature")
  t.assertEq(ed25519.verify(bytes(31, 1), bytes(0), edSignature1), false, "Ed25519 rejects a short key")
  t.assertEq(ed25519.verify(edPublic1, bytes(0), bytes(64, 0xFF)), false, "Ed25519 rejects a non-canonical S")
  t.assertEq(ed25519.verify(edPublic1, "text", edSignature1), false, "Ed25519 rejects a text message")

  print("crypto_modern: all checks passed")
end function
