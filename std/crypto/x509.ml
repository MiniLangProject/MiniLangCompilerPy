// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! X.509 certificate inspection and trust, PKCS#12 RSA identities, and RSA/SHA-256 signatures.
package std.crypto.x509

#if TARGET_OS == "windows"
import std.bytes as bin
import std.crypto as crypto
import std.string as strings
import std._native_memory as memory

const X509_ASN_ENCODING = 1
const CERT_FIND_HAS_PRIVATE_KEY = 0x00150000
const CERT_STORE_PROV_MEMORY = 2
const CERT_STORE_ADD_ALWAYS = 4
const CERT_X500_NAME_STR_REVERSE = 0x02000003
const PKCS12_EPHEMERAL_CNG = 0x8200
const CRYPT_ACQUIRE_SILENT_CNG_CACHED = 0x40041
const CERT_NCRYPT_KEY_SPEC = 0xFFFFFFFF
const CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL = 0x4
const CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE = 0x100
const CERT_CHAIN_DISABLE_AIA = 0x2000
const CERT_CHAIN_OFFLINE = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE | CERT_CHAIN_DISABLE_AIA
const PAD_PKCS1 = 2
const RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1"

extern function _createCertificate(encoding as u32, der as bytes, size as u32) from "crypt32.dll" symbol "CertCreateCertificateContext" returns ptr
extern function _freeCertificate(certificate as ptr) from "crypt32.dll" symbol "CertFreeCertificateContext" returns bool
extern function _openStore(provider as ptr, encoding as u32, cryptProvider as ptr, flags as u32, parameter as ptr) from "crypt32.dll" symbol "CertOpenStore" returns ptr
extern function _closeStore(store as ptr, flags as u32) from "crypt32.dll" symbol "CertCloseStore" returns bool
extern function _addCertificate(store as ptr, certificate as ptr, disposition as u32, result as ptr) from "crypt32.dll" symbol "CertAddCertificateContextToStore" returns bool
extern function _findCertificate(store as ptr, encoding as u32, flags as u32, criteria as u32, parameter as ptr, previous as ptr) from "crypt32.dll" symbol "CertFindCertificateInStore" returns ptr
extern function _importPfx(blob as bytes, password as wstr, flags as u32) from "crypt32.dll" symbol "PFXImportCertStore" returns ptr
extern function _acquireKey(certificate as ptr, flags as u32, parameters as ptr, key as bytes, spec as bytes, callerFree as bytes) from "crypt32.dll" symbol "CryptAcquireCertificatePrivateKey" returns bool
extern function _createChainEngine(config as bytes, result as bytes) from "crypt32.dll" symbol "CertCreateCertificateChainEngine" returns bool
extern function _freeChainEngine(engine as ptr) from "crypt32.dll" symbol "CertFreeCertificateChainEngine" returns void
extern function _getChain(engine as ptr, certificate as ptr, time as ptr, store as ptr, parameters as bytes, flags as u32, reserved as ptr, output as bytes) from "crypt32.dll" symbol "CertGetCertificateChain" returns bool
extern function _freeChain(chain as ptr) from "crypt32.dll" symbol "CertFreeCertificateChain" returns void
extern function _nameToString(encoding as u32, name as ptr, format as u32, output as ptr, count as u32) from "crypt32.dll" symbol "CertNameToStrW" returns u32
extern function _importPublicKey(encoding as u32, info as ptr, flags as u32, reserved as ptr, key as bytes) from "crypt32.dll" symbol "CryptImportPublicKeyInfoEx2" returns bool
extern function _verify(key as ptr, padding as bytes, hash as bytes, hashSize as u32, signature as bytes, signatureSize as u32, flags as u32) from "bcrypt.dll" symbol "BCryptVerifySignature" returns i32
extern function _destroyPublicKey(key as ptr) from "bcrypt.dll" symbol "BCryptDestroyKey" returns i32
extern function _sign(key as ptr, padding as bytes, hash as bytes, hashSize as u32, signature as ptr, capacity as u32, length as bytes, flags as u32) from "ncrypt.dll" symbol "NCryptSignHash" returns i32
extern function _destroyPrivateKey(key as ptr) from "ncrypt.dll" symbol "NCryptFreeObject" returns i32
extern function _compareOid(oid as ptr, rsaOid as cstr) from "kernel32.dll" symbol "lstrcmpA" returns i32
extern function _wideToUtf8(codePage as u32, flags as u32, input as bytes, units as i32, result as ptr, size as i32, replacement as ptr, used as ptr) from "kernel32.dll" symbol "WideCharToMultiByte" returns i32
#endif

/// Error code for certificate, key and platform failures.
const X509_ERR = 243

/// The formatted subject and uppercase hexadecimal serial number from a DER certificate.
struct CertificateInfo
  subject
  serial
end struct

#if TARGET_OS == "windows"
/// @internal
function _openDer(der)
  if typeof(der) != "bytes" or len(der) == 0 or len(der) > 0xFFFFFFFF then return 0 end if
  return _createCertificate(X509_ASN_ENCODING, der, len(der))
end function

/// @internal
function _der(certificate)
  // CERT_CONTEXT.pbCertEncoded and cbCertEncoded on x64.
  return memory.readBytes(memory.readPointer(certificate + 8), memory.readU32(certificate + 16))
end function

/// @internal
function _subject(info)
  subject = info + 80 // CERT_INFO.Subject
  units = _nameToString(X509_ASN_ENCODING, subject, CERT_X500_NAME_STR_REVERSE, 0, 0)
  if units <= 1 then return "" end if
  wide = bytes(units * 2)
  if _nameToString(X509_ASN_ENCODING, subject, CERT_X500_NAME_STR_REVERSE, nativeBytesPtr(wide), units) != units then return "" end if
  size = _wideToUtf8(65001, 0, wide, units - 1, 0, 0, 0, 0)
  if size <= 0 then return "" end if
  utf8 = bytes(size)
  if _wideToUtf8(65001, 0, wide, units - 1, nativeBytesPtr(utf8), size, 0, 0) != size then return "" end if
  return bin.decodeUtf8(utf8)
end function

/// @internal
function _serial(info)
  // CERT_INFO.SerialNumber is a little-endian CRYPT_INTEGER_BLOB.
  size = memory.readU32(info + 8)
  raw = memory.readBytes(memory.readPointer(info + 16), size)
  networkOrder = bytes(size)
  i = 0
  while i < size
    networkOrder[i] = raw[size - 1 - i]
    i = i + 1
  end while
  return strings.toUpperAscii(bin.toHex(networkOrder))
end function

/// @internal
function _rsaPublicKeyInfo(certificate)
  // CERT_INFO.SubjectPublicKeyInfo begins with the RSA encryption algorithm OID.
  info = memory.readPointer(certificate + 24) + 96
  oid = memory.readPointer(info)
  if oid == 0 or _compareOid(oid, RSA_ENCRYPTION_OID) != 0 then return 0 end if
  return info
end function

/// @internal
function _sha256Padding()
  // BCRYPT_PKCS1_PADDING_INFO followed by its NUL-terminated UTF-16LE SHA256 name.
  padding = bin.fromHex("00000000000000005300480041003200350036000000")
  memory.putPointer(padding, 0, nativeBytesPtr(padding) + 8)
  return padding
end function
#endif

/// Inspect a DER certificate. Subject uses Windows' reversed X.500 display order.
/// Returns CertificateInfo or an error. Currently available on Windows x64.
function inspect(der)
#if TARGET_OS == "windows"
  certificate = _openDer(der)
  if certificate == 0 then return error(X509_ERR, "Invalid DER certificate") end if
  info = memory.readPointer(certificate + 24)
  result = CertificateInfo(_subject(info), _serial(info))
  _freeCertificate(certificate)
  return result
#else
  return error(X509_ERR, "X.509 inspection is unavailable on this target")
#endif
end function

/// An owned trust anchor for offline chain validation. Call close() when done.
/// Available on Windows x64.
class TrustAnchor
  private store = 0
  private engine = 0

  /// Open a trust anchor from a DER-encoded root certificate, or return an error.
  static function open(rootDer)
#if TARGET_OS == "windows"
    root = _openDer(rootDer)
    if root == 0 then return error(X509_ERR, "Invalid DER trust anchor") end if
    store = _openStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
    added = store != 0 and _addCertificate(store, root, CERT_STORE_ADD_ALWAYS, 0)
    _freeCertificate(root)
    if store == 0 then return error(X509_ERR, "Could not open certificate store") end if
    if not added then
      _closeStore(store, 0)
      return error(X509_ERR, "Could not add trust anchor to certificate store")
    end if

    // CERT_CHAIN_ENGINE_CONFIG on x64. hExclusiveRoot replaces system roots.
    config = bytes(88)
    bin.writeU32LE(config, 0, len(config))
    memory.putPointer(config, 64, store)
    result = bytes(8)
    if not _createChainEngine(config, result) then
      _closeStore(store, 0)
      return error(X509_ERR, "Could not create certificate chain engine")
    end if
    anchor = TrustAnchor()
    anchor.store = store
    anchor.engine = memory.getPointer(result, 0)
    return anchor
#else
    return error(X509_ERR, "X.509 trust validation is unavailable on this target")
#endif
  end function

  /// Check that a DER certificate has a valid chain to this anchor.
  /// Uses the current time. This offline check does not perform revocation or application-policy checks.
  function synchronized verifies(der)
#if TARGET_OS == "windows"
    if this.engine == 0 then return false end if
    certificate = _openDer(der)
    if certificate == 0 then return false end if
    // Base CERT_CHAIN_PARA through RequestedUsage, no EKU filter.
    parameters = bytes(32)
    bin.writeU32LE(parameters, 0, len(parameters))
    output = bytes(8)
    valid = false
    if _getChain(this.engine, certificate, 0, 0, parameters, CERT_CHAIN_OFFLINE, 0, output) then
      chain = memory.getPointer(output, 0)
      valid = memory.readU32(chain + 4) == 0 // CERT_CHAIN_CONTEXT.TrustStatus.dwErrorStatus
      _freeChain(chain)
    end if
    _freeCertificate(certificate)
    return valid
#else
    return false
#endif
  end function

  /// Release the chain engine and its trust store. Safe to call again.
  function synchronized close()
#if TARGET_OS == "windows"
    if this.engine != 0 then _freeChainEngine(this.engine) end if
    if this.store != 0 then _closeStore(this.store, 0) end if
    this.engine = 0
    this.store = 0
#endif
  end function
end class

/// An owned RSA identity imported with an ephemeral private key. Call close() when done.
/// Available on Windows x64.
class RsaIdentity
  private store = 0
  private certificate = 0
  private key = 0
  private releaseKey = false

  /// Import the first RSA certificate with a private key in a PKCS#12 bundle, or return an error.
  static function importPkcs12(pfx, password)
#if TARGET_OS == "windows"
    if typeof(pfx) != "bytes" or len(pfx) == 0 or len(pfx) > 0xFFFFFFFF or typeof(password) != "string" then
      return error(X509_ERR, "Expected PKCS#12 bytes and a string password")
    end if
    if bin.indexOf(bytes(password), bytes(1), 0) >= 0 then return error(X509_ERR, "PKCS#12 password contains NUL") end if
    // CRYPT_DATA_BLOB on x64.
    blob = bytes(16)
    bin.writeU32LE(blob, 0, len(pfx))
    memory.putPointer(blob, 8, nativeBytesPtr(pfx))
    store = _importPfx(blob, password, PKCS12_EPHEMERAL_CNG)
    if store == 0 then return error(X509_ERR, "Could not import PKCS#12 identity") end if
    certificate = 0
    while true
      certificate = _findCertificate(store, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, 0, certificate)
      if certificate == 0 or _rsaPublicKeyInfo(certificate) != 0 then break end if
    end while
    if certificate == 0 then
      _closeStore(store, 0)
      return error(X509_ERR, "PKCS#12 bundle has no RSA certificate with a private key")
    end if

    key = bytes(8)
    spec = bytes(4)
    callerFree = bytes(4)
    acquired = _acquireKey(certificate, CRYPT_ACQUIRE_SILENT_CNG_CACHED, 0, key, spec, callerFree)
    if not acquired or bin.readU32LE(spec, 0) != CERT_NCRYPT_KEY_SPEC then
      _freeCertificate(certificate)
      _closeStore(store, 0)
      return error(X509_ERR, "Could not acquire the RSA private key through CNG")
    end if
    identity = RsaIdentity()
    identity.store = store
    identity.certificate = certificate
    identity.key = memory.getPointer(key, 0)
    identity.releaseKey = bin.readU32LE(callerFree, 0) != 0
    return identity
#else
    return error(X509_ERR, "PKCS#12 identities are unavailable on this target")
#endif
  end function

  /// Return a copy of the certificate DER, or an error if the identity is closed.
  function synchronized certificateDer()
#if TARGET_OS == "windows"
    if this.certificate != 0 then return _der(this.certificate) end if
#endif
    return error(X509_ERR, "RSA identity is closed")
  end function

  /// Sign a byte message using RSASSA-PKCS1-v1_5 with SHA-256.
  function synchronized signPkcs1Sha256(message)
#if TARGET_OS == "windows"
    if this.key == 0 then return error(X509_ERR, "RSA identity is closed") end if
    hash = try(crypto.sha256(message))
    if typeof(hash) == "error" then return hash end if
    padding = _sha256Padding()
    written = bytes(4)
    if _sign(this.key, padding, hash, len(hash), 0, 0, written, PAD_PKCS1) != 0 then
      return error(X509_ERR, "Could not size the RSA signature")
    end if
    signature = bytes(bin.readU32LE(written, 0))
    if _sign(this.key, padding, hash, len(hash), nativeBytesPtr(signature), len(signature), written, PAD_PKCS1) != 0 or bin.readU32LE(written, 0) != len(signature) then
      return error(X509_ERR, "Could not produce the RSA signature")
    end if
    return signature
#else
    return error(X509_ERR, "RSA signing is unavailable on this target")
#endif
  end function

  /// Release the private key and certificate. Safe to call again.
  function synchronized close()
#if TARGET_OS == "windows"
    if this.key != 0 and this.releaseKey then _destroyPrivateKey(this.key) end if
    if this.certificate != 0 then _freeCertificate(this.certificate) end if
    if this.store != 0 then _closeStore(this.store, 0) end if
    this.key = 0
    this.certificate = 0
    this.store = 0
    this.releaseKey = false
#endif
  end function
end class

/// Check an RSASSA-PKCS1-v1_5/SHA-256 signature with a DER certificate's public key.
/// Call TrustAnchor.verifies separately when certificate trust is required.
function verifyPkcs1Sha256(der, message, signature)
#if TARGET_OS == "windows"
  if typeof(signature) != "bytes" or len(signature) == 0 or len(signature) > 0xFFFFFFFF then return false end if
  hash = try(crypto.sha256(message))
  if typeof(hash) == "error" then return false end if
  certificate = _openDer(der)
  if certificate == 0 then return false end if
  info = _rsaPublicKeyInfo(certificate)
  output = bytes(8)
  imported = info != 0 and _importPublicKey(X509_ASN_ENCODING, info, 0, 0, output)
  _freeCertificate(certificate)
  if not imported then return false end if
  key = memory.getPointer(output, 0)
  padding = _sha256Padding()
  valid = _verify(key, padding, hash, len(hash), signature, len(signature), PAD_PKCS1) == 0
  _destroyPublicKey(key)
  return valid
#else
  return false
#endif
end function
