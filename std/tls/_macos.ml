// SPDX-License-Identifier: Apache-2.0
//! Public SecureTransport provider for the existing socket-based std.tls API.
// TLS 1.2 only: SecureTransport cannot provide TLS 1.3. The public std defaults
// are intentionally unchanged; callers must explicitly opt into minimumVersion
// "1.2". Sockets remain owned by the caller, including every failure path.
package std.tls._macos
import std._macos_security as cf
import std.crypto._macos as crypto
import std.io.file as files
import std.process as process
import std.string as strings
import std.encoding.base64 as base64

const TLS_ERR = 267
const SSL_WOULD_BLOCK = -9803
const SSL_CLOSED_GRACEFUL = -9805
const SSL_CLOSED_ABORT = -9806
const SSL_AUTH_COMPLETED = -9841
const TLS12 = 8

extern function _create(allocator as ptr, side as i32, type as i32) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLCreateContext" returns ptr
extern function _setIO(context as ptr, readCallback as ptr, writeCallback as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetIOFuncs" returns i32
extern function _setConnection(context as ptr, connection as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetConnection" returns i32
extern function _setMinimum(context as ptr, version as i32) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetProtocolVersionMin" returns i32
extern function _setMaximum(context as ptr, version as i32) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetProtocolVersionMax" returns i32
extern function _setDomain(context as ptr, name as cstr, length as u64) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetPeerDomainName" returns i32
extern function _setOption(context as ptr, option as i32, value as bool) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetSessionOption" returns i32
extern function _handshake(context as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLHandshake" returns i32
extern function _copyTrust(context as ptr, output as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLCopyPeerTrust" returns i32
extern function _setCertificate(context as ptr, certificates as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetCertificate" returns i32
extern function _setClientAuthentication(context as ptr, mode as i32) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLSetClientSideAuthenticate" returns i32
extern function _read(context as ptr, output as bytes, length as u64, actual as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLRead" returns i32
extern function _write(context as ptr, input as ptr, length as u64, actual as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLWrite" returns i32
extern function _shutdown(context as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SSLClose" returns i32
extern function _recv(socket as i32, output as ptr, count as u64, flags as i32) from "/usr/lib/libSystem.B.dylib" symbol "recv" returns i64
extern function _send(socket as i32, input as ptr, count as u64, flags as i32) from "/usr/lib/libSystem.B.dylib" symbol "send" returns i64
extern function _errno() from "/usr/lib/libSystem.B.dylib" symbol "__error" returns ptr
extern function _setsockopt(socket as i32, level as i32, option as i32, value as bytes, length as u32) from "/usr/lib/libSystem.B.dylib" symbol "setsockopt" returns i32
extern function _policySSL(server as bool, hostname as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecPolicyCreateSSL" returns ptr
extern function _trustPolicies(trust as ptr, policies as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecTrustSetPolicies" returns i32
extern function _trustEvaluate(trust as ptr, errorOut as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecTrustEvaluateWithError" returns bool
extern function _trustCertificate(trust as ptr, index as i64) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecTrustGetCertificateAtIndex" returns ptr
extern function _trustAnchors(trust as ptr, certificates as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecTrustSetAnchorCertificates" returns i32
extern function _trustAnchorsOnly(trust as ptr, only as bool) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecTrustSetAnchorCertificatesOnly" returns i32
extern function _certificateCreate(allocator as ptr, data as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecCertificateCreateWithData" returns ptr
extern function _certificateData(certificate as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecCertificateCopyData" returns ptr
extern function _notBefore(certificate as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecCertificateCopyNotValidBeforeDate" returns ptr
extern function _notAfter(certificate as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecCertificateCopyNotValidAfterDate" returns ptr
extern function _dateValue(date as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFDateGetAbsoluteTime" returns double
extern function _currentTime() from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFAbsoluteTimeGetCurrent" returns double
extern function _importPKCS12(data as ptr, options as ptr, items as bytes) from "/System/Library/Frameworks/Security.framework/Security" symbol "SecPKCS12Import" returns i32

struct SecureTransportState
  context
  socket
  identityItems
  certificateArray
  closed
end struct

function _fail(operation, message)
  return error(TLS_ERR, "std.tls.SecureTransport." + operation + ": " + message)
end function

function _supportsVersion(version) return version == "1.2" end function

function _errnoValue()
  location = _errno()
  if location == 0 then return 0 end if
  raw = bytes(4, 0)
  cf.copyNative(nativeBytesPtr(raw), location, 4)
  return raw[0] | (raw[1] << 8) | (raw[2] << 16) | (raw[3] << 24)
end function

// SecureTransport invokes these synchronously on the calling thread. Only the
// native socket number crosses the callback boundary; no unrooted managed
// object is captured by C. Partial transfers update the size_t out parameter.
function _socketRead(connection, data, lengthPointer)
  requested = cf.readSize(lengthPointer)
  completed = 0
  while completed < requested
    actual = _recv(connection, data + completed, requested - completed, 0)
    if actual > 0 then
      completed = completed + actual
    else
      cf.writeSize(lengthPointer, completed)
      if actual == 0 then return SSL_CLOSED_ABORT end if
      code = _errnoValue()
      if code != 4 then
        if code == 35 then return SSL_WOULD_BLOCK end if
        return SSL_CLOSED_ABORT
      end if
    end if
  end while
  cf.writeSize(lengthPointer, completed)
  return 0
end function

function _socketWrite(connection, data, lengthPointer)
  requested = cf.readSize(lengthPointer)
  completed = 0
  while completed < requested
    actual = _send(connection, data + completed, requested - completed, 0)
    if actual > 0 then
      completed = completed + actual
    else
      cf.writeSize(lengthPointer, completed)
      if actual == 0 then return SSL_CLOSED_ABORT end if
      code = _errnoValue()
      if code != 4 then
        if code == 35 then return SSL_WOULD_BLOCK end if
        return SSL_CLOSED_ABORT
      end if
    end if
  end while
  cf.writeSize(lengthPointer, completed)
  return 0
end function

function _new(socket, side)
  if typeof(socket) != "int" or socket < 0 or socket > 0x7FFFFFFF then return _fail("open", "invalid socket") end if
  noSignal = bytes(4, 0)
  noSignal[0] = 1
  if _setsockopt(socket, 0xFFFF, 0x1022, noSignal, 4) != 0 then return _fail("open", "SO_NOSIGPIPE failed") end if
  context = _create(0, side, 0)
  if context == 0 then return _fail("open", "SSLCreateContext failed") end if
  readCallback = nativeCallback(_socketRead, "c:ptr,ptr,ptr->i32")
  writeCallback = nativeCallback(_socketWrite, "c:ptr,ptr,ptr->i32")
  if _setIO(context, readCallback, writeCallback) != 0 or _setConnection(context, socket) != 0 or _setMinimum(context, TLS12) != 0 or _setMaximum(context, TLS12) != 0 then
    cf.release(context)
    return _fail("open", "TLS 1.2 transport configuration failed")
  end if
  return SecureTransportState(context, socket, 0, 0, false)
end function

function _releaseCertificates(certificates)
  i = 0
  while i < len(certificates)
    cf.release(certificates[i])
    i = i + 1
  end while
end function

function _certificate(raw)
  data = cf.data(raw)
  if data == 0 then return 0 end if
  certificate = _certificateCreate(0, data)
  cf.release(data)
  return certificate
end function

function _loadAnchors(path)
  raw = files.readAllBytes(path, 16777216)
  if typeof(raw) == "error" then return raw end if
  text = decode(raw)
  if typeof(text) != "string" or strings.indexOf(text, "-----BEGIN CERTIFICATE-----", 0) < 0 then
    certificate = _certificate(raw)
    if certificate == 0 then return _fail("verify", "CA file is neither DER nor PEM certificates") end if
    return [certificate]
  end if
  certificates = array(8)
  count = 0
  position = 0
  while true
    start = strings.indexOf(text, "-----BEGIN CERTIFICATE-----", position)
    if start < 0 then break end if
    start = start + 27
    finish = strings.indexOf(text, "-----END CERTIFICATE-----", start)
    if finish < 0 then
      owned = array(count)
      if count > 0 then copyArray(owned, 0, certificates, 0, count) end if
      _releaseCertificates(owned)
      return _fail("verify", "unterminated PEM certificate")
    end if
    payload = base64.fromBase64(strings.substr(text, start, finish - start))
    certificate = 0
    if typeof(payload) == "bytes" then certificate = _certificate(payload) end if
    if certificate == 0 then
      owned = array(count)
      if count > 0 then copyArray(owned, 0, certificates, 0, count) end if
      _releaseCertificates(owned)
      return _fail("verify", "invalid PEM certificate")
    end if
    if count == len(certificates) then
      grown = array(count * 2)
      copyArray(grown, 0, certificates, 0, count)
      certificates = grown
    end if
    certificates[count] = certificate
    count = count + 1
    position = finish + 25
  end while
  result = array(count)
  if count > 0 then copyArray(result, 0, certificates, 0, count) end if
  return result
end function

function _verifyPeer(context, serverName, verifyPeer, pin, caFile)
  if not verifyPeer then return true end if
  trustOut = bytes(8, 0)
  if _copyTrust(context, trustOut) != 0 then return _fail("verify", "peer trust is unavailable") end if
  trust = cf.readPtr(nativeBytesPtr(trustOut))
  return _verifyTrust(trust, serverName, verifyPeer, pin, caFile)
end function

// Takes ownership of one retained SecTrustRef. Network.framework shares the
// same certificate/hostname/pin policy without adopting an existing socket.
function _verifyTrust(trust, serverName, verifyPeer, pin, caFile)
  if trust == 0 then return _fail("verify", "peer supplied no certificate chain") end if
  if not verifyPeer then cf.release(trust); return true end if
  hostname = cf.string(serverName)
  if hostname == 0 then cf.release(trust); return _fail("verify", "hostname allocation failed") end if
  policy = _policySSL(true, hostname)
  cf.release(hostname)
  if policy == 0 then cf.release(trust); return _fail("verify", "SSL hostname policy unavailable") end if
  ok = _trustPolicies(trust, policy) == 0
  cf.release(policy)
  anchors = []
  anchorArray = 0
  if ok and typeof(pin) == "bytes" then
    // A pin is its own trust anchor, matching the other native std providers.
    leaf = _trustCertificate(trust, 0)
    ok = leaf != 0
    if ok then
      data = _certificateData(leaf)
      ok = data != 0
      if ok then
        raw = cf.dataBytes(data)
        cf.release(data)
        digest = bytes(32, 0)
        ok = typeof(raw) == "bytes"
        if ok then ok = crypto.hash("SHA256", void, raw, digest) and bytesConstantTimeEquals(digest, pin) end if
        crypto._zero(digest)
      end if
    end if
    if ok then
      // Explicit validity checks prevent treating an expired pinned leaf as
      // an eternally valid CA anchor. These public getters require macOS15+.
      ok = cf.lookupSymbol(cf.SECURITY, "SecCertificateCopyNotValidBeforeDate") != 0 and cf.lookupSymbol(cf.SECURITY, "SecCertificateCopyNotValidAfterDate") != 0
      if ok then
        before = _notBefore(leaf)
        after = _notAfter(leaf)
        ok = before != 0 and after != 0
        if ok then now = _currentTime(); ok = now >= _dateValue(before) and now <= _dateValue(after) end if
        if before != 0 then cf.release(before) end if
        if after != 0 then cf.release(after) end if
      end if
    end if
    if ok then
      anchorArray = cf.array([leaf])
      ok = anchorArray != 0
      if ok then ok = _trustAnchors(trust, anchorArray) == 0 and _trustAnchorsOnly(trust, true) == 0 end if
    end if
  else if ok and typeof(caFile) == "string" then
    anchors = try(_loadAnchors(caFile))
    if typeof(anchors) == "error" then cf.release(trust); return anchors end if
    anchorArray = cf.array(anchors)
    ok = anchorArray != 0
    if ok then ok = _trustAnchors(trust, anchorArray) == 0 and _trustAnchorsOnly(trust, true) == 0 end if
  end if
  if ok then
    errorOut = bytes(8, 0)
    ok = _trustEvaluate(trust, errorOut)
    errorValue = cf.readPtr(nativeBytesPtr(errorOut))
    if errorValue != 0 then cf.release(errorValue) end if
  end if
  if anchorArray != 0 then cf.release(anchorArray) end if
  _releaseCertificates(anchors)
  cf.release(trust)
  if not ok then return _fail("verify", "certificate chain, hostname, validity, usage or SHA-256 pin verification failed (pinning requires macOS 15+)") end if
  return true
end function

function openClient(socket, options)
  if not _supportsVersion(options.minimumVersion) then return _fail("connect", "SecureTransport supports TLS 1.2 only; requested TLS 1.3 cannot be provided") end if
  state = _new(socket, 1)
  if typeof(state) == "error" then return state end if
  if _setDomain(state.context, options.serverName, len(bytes(options.serverName))) != 0 or _setOption(state.context, 0, true) != 0 then closeStream(state); return _fail("connect", "SNI or server-auth configuration failed") end if
  status = _handshake(state.context)
  if status == SSL_AUTH_COMPLETED then
    verified = try(_verifyPeer(state.context, options.serverName, options.verifyPeer, options.sha256Pin, options.caFile))
    if typeof(verified) == "error" then closeStream(state); return verified end if
    status = _handshake(state.context)
  end if
  if status != 0 then closeStream(state); return _fail("connect", "handshake failed, OSStatus " + status) end if
  // Also verify resumed sessions; never assume that the auth-break occurred.
  verified = try(_verifyPeer(state.context, options.serverName, options.verifyPeer, options.sha256Pin, options.caFile))
  if typeof(verified) == "error" then closeStream(state); return verified end if
  return state
end function

function _serverIdentity(reference, passwordReference)
  if not strings.startsWith(reference, "pfx:") then return _fail("accept", "macOS server identity must be pfx:/path; PEM keychain import is not implicit") end if
  memoryOnly = cf.securityConstant("kSecImportToMemoryOnly")
  truth = cf.cfConstant("kCFBooleanTrue")
  passwordKey = cf.securityConstant("kSecImportExportPassphrase")
  identityKey = cf.securityConstant("kSecImportItemIdentity")
  chainKey = cf.securityConstant("kSecImportItemCertChain")
  if memoryOnly == 0 or truth == 0 or passwordKey == 0 or identityKey == 0 or chainKey == 0 then return _fail("accept", "memory-only PKCS12 import requires macOS 15 or later") end if
  password = ""
  environmentName = "MINILANG_TLS_PFX_PASSWORD"
  if typeof(passwordReference) == "string" and len(passwordReference) > 0 then
    if not strings.startsWith(passwordReference, "env:") then return _fail("accept", "PFX privateKeyReference must be env:NAME") end if
    environmentName = strings.substr(passwordReference, 4, len(passwordReference) - 4)
  end if
  value = process.environment(environmentName)
  if typeof(value) == "error" then return value end if
  if typeof(value) == "string" then password = value end if
  path = strings.substr(reference, 4, len(reference) - 4)
  raw = files.readAllBytes(path, 16777216)
  if typeof(raw) == "error" then return raw end if
  passwordValue = cf.string(password)
  data = cf.data(raw)
  crypto._zero(raw)
  if passwordValue == 0 or data == 0 then
    if passwordValue != 0 then cf.release(passwordValue) end if
    if data != 0 then cf.release(data) end if
    return _fail("accept", "identity allocation failed")
  end if
  options = cf.dictionary([passwordKey, memoryOnly], [passwordValue, truth])
  itemsOut = bytes(8, 0)
  status = -1
  if options != 0 then status = _importPKCS12(data, options, itemsOut); cf.release(options) end if
  cf.release(passwordValue)
  cf.release(data)
  items = cf.readPtr(nativeBytesPtr(itemsOut))
  if status != 0 or items == 0 then
    if items != 0 then cf.release(items) end if
    return _fail("accept", "PKCS12 import failed, OSStatus " + status)
  end if
  if cf.arrayCount(items) != 1 then cf.release(items); return _fail("accept", "PKCS12 must contain exactly one identity") end if
  item = cf.arrayValue(items, 0)
  identity = cf.dictionaryValue(item, identityKey)
  chain = cf.dictionaryValue(item, chainKey)
  if identity == 0 then cf.release(items); return _fail("accept", "PKCS12 contains no identity") end if
  count = 0
  if chain != 0 then count = cf.arrayCount(chain) end if
  extra = count - 1
  if extra < 0 then extra = 0 end if
  certificates = array(extra + 1)
  certificates[0] = identity
  i = 1
  while i < count
    certificates[i] = cf.arrayValue(chain, i)
    i = i + 1
  end while
  certificateArray = cf.array(certificates)
  if certificateArray == 0 then cf.release(items); return _fail("accept", "certificate chain allocation failed") end if
  return [items, certificateArray]
end function

function openServer(socket, options)
  if not _supportsVersion(options.minimumVersion) then return _fail("accept", "SecureTransport supports TLS 1.2 only; requested TLS 1.3 cannot be provided") end if
  identity = _serverIdentity(options.certificateReference, options.privateKeyReference)
  if typeof(identity) == "error" then return identity end if
  state = try(_new(socket, 0))
  if typeof(state) == "error" then cf.release(identity[1]); cf.release(identity[0]); return state end if
  state.identityItems = identity[0]
  state.certificateArray = identity[1]
  if _setCertificate(state.context, state.certificateArray) != 0 then closeStream(state); return _fail("accept", "server certificate configuration failed") end if
  if options.requireClientCertificate and _setClientAuthentication(state.context, 1) != 0 then closeStream(state); return _fail("accept", "client authentication configuration failed") end if
  status = _handshake(state.context)
  // Server-side certificate verification remains enabled: SecureTransport
  // validates client authentication against the system trust store.
  if status != 0 then closeStream(state); return _fail("accept", "handshake failed, OSStatus " + status) end if
  return state
end function

function sendBytes(state, data)
  if typeof(data) != "bytes" then return _fail("send", "payload must be bytes") end if
  return sendRange(state, data, 0, len(data))
end function

function sendRange(state, data, offset, length)
  if state is not SecureTransportState or state.closed then return _fail("send", "session is closed or invalid") end if
  if typeof(data) != "bytes" or typeof(offset) != "int" or typeof(length) != "int" or offset < 0 or length < 0 or offset > len(data) or length > len(data) - offset then return _fail("send", "invalid payload range") end if
  if length == 0 then return 0 end if
  count = bytes(8, 0)
  status = _write(state.context, nativeBytesPtr(data) + offset, length, count)
  actual = cf.readU64(count, 0)
  if status == 0 or (status == SSL_WOULD_BLOCK and actual > 0) then return actual end if
  return _fail("send", "SSLWrite failed, OSStatus " + status)
end function

function receiveBytes(state, maximumBytes)
  if state is not SecureTransportState or state.closed then return _fail("receive", "session is closed or invalid") end if
  if typeof(maximumBytes) != "int" or maximumBytes < 0 or maximumBytes > 0x7FFFFFFF then return _fail("receive", "invalid receive length") end if
  if maximumBytes == 0 then return bytes(0) end if
  output = bytes(maximumBytes, 0)
  count = bytes(8, 0)
  status = _read(state.context, output, maximumBytes, count)
  actual = cf.readU64(count, 0)
  if actual > maximumBytes then return _fail("receive", "invalid native byte count") end if
  if status == 0 or status == SSL_WOULD_BLOCK or status == SSL_CLOSED_GRACEFUL then
    if actual > 0 then return slice(output, 0, actual) end if
    if status == SSL_WOULD_BLOCK then return void end if
    return bytes(0)
  end if
  crypto._zero(output)
  return _fail("receive", "SSLRead failed, OSStatus " + status)
end function

function shutdownStream(state)
  if state is not SecureTransportState or state.closed then return true end if
  status = _shutdown(state.context)
  if status == 0 or status == SSL_CLOSED_GRACEFUL then return true end if
  return _fail("shutdown", "SSLClose failed, OSStatus " + status)
end function

function closeStream(state)
  if state is not SecureTransportState then return _fail("close", "session is invalid") end if
  if state.closed then return true end if
  cf.release(state.context)
  if state.certificateArray != 0 then cf.release(state.certificateArray) end if
  if state.identityItems != 0 then cf.release(state.identityItems) end if
  state.context = 0
  state.certificateArray = 0
  state.identityItems = 0
  state.closed = true
  return true
end function

function providerName() return "Apple SecureTransport (TLS 1.2)" end function
