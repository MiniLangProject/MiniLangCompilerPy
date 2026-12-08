// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 transport backed by public Network.framework and Security APIs.
// Network.framework owns its connections. It cannot adopt an existing BSD
// socket: std.tls.connect(socket, ...) retains its separate SecureTransport
// contract. This module never reconnects a caller's socket behind their back.
package std.tls._macos_network

import std._macos_blocks as blocks
import std._macos_security as cf
import std.tls._macos as legacy

const TLS_ERR = 267
const C_MUTEX = 8
const C_KIND = 72
const C_QUEUE = 80
const C_HANDLE = 88
const C_STATE_SEM = 96
const C_EVENT_SEM = 104
const C_STATE = 112
const C_ERROR = 120
const C_CLOSED = 128
const C_BUSY = 136
const C_TIMEOUT = 144
const C_HOST = 152
const C_CA = 160
const C_PIN = 168
const C_VERIFY = 176
const C_MINIMUM = 184
const C_IDENTITY = 192
const C_IDENTITY_ITEMS = 200
const C_CERTIFICATES = 208
const C_HEAD = 216
const C_TAIL = 224
const C_PENDING = 232
const C_DATA = 240
const C_DONE = 248
const C_EOF = 256
const CONTEXT_SIZE = 272
const KIND_CONNECTION = 1
const KIND_LISTENER = 2
const KIND_OPERATION = 3
const BUSY_SEND = 1
const BUSY_RECEIVE = 2
const BUSY_ACCEPT = 4
const MAX_PENDING_CONNECTIONS = 128

extern function _allocate(count as u64, size as u64) from "/usr/lib/libSystem.B.dylib" symbol "calloc" returns ptr
extern function _free(address as ptr) from "/usr/lib/libSystem.B.dylib" symbol "free" returns void
extern function _strlen(value as ptr) from "/usr/lib/libSystem.B.dylib" symbol "strlen" returns u64
extern function _mutexInit(mutex as ptr, attributes as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_init" returns i32
extern function _mutexDestroy(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_destroy" returns i32
extern function _lock(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_lock" returns i32
extern function _unlock(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_unlock" returns i32
extern function _queueCreate(label as cstr, attributes as ptr) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_queue_create" returns ptr
extern function _semaphoreCreate(value as i64) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_semaphore_create" returns ptr
extern function _semaphoreSignal(semaphore as ptr) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_semaphore_signal" returns i64
extern function _semaphoreWait(semaphore as ptr, deadline as u64) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_semaphore_wait" returns i64
extern function _deadline(when as u64, nanoseconds as i64) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_time" returns u64
extern function _dispatchRetain(object as ptr) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_retain" returns void
extern function _dispatchRelease(object as ptr) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_release" returns void
extern function _dataCreate(data as ptr, count as u64, queue as ptr, destructor as ptr) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_data_create" returns ptr
extern function _dataMap(data as ptr, address as bytes, count as bytes) from "/usr/lib/libSystem.B.dylib" symbol "dispatch_data_create_map" returns ptr

extern function _nwRetain(object as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_retain" returns ptr
extern function _nwRelease(object as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_release" returns void
extern function _parameters(tls as ptr, tcp as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_parameters_create_secure_tcp" returns ptr
extern function _endpoint(host as cstr, port as cstr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_endpoint_create_host" returns ptr
extern function _connection(endpoint as ptr, parameters as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_create" returns ptr
extern function _connectionQueue(connection as ptr, queue as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_set_queue" returns void
extern function _connectionStateHandler(connection as ptr, block as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_set_state_changed_handler" returns void
extern function _connectionStart(connection as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_start" returns void
extern function _connectionCancel(connection as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_cancel" returns void
extern function _connectionSend(connection as ptr, data as ptr, context as ptr, complete as bool, callback as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_send" returns void
extern function _connectionReceive(connection as ptr, minimum as u32, maximum as u32, callback as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_connection_receive" returns void
extern function _contentContext(name as cstr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_content_context_create" returns ptr
extern function _contentFinal(context as ptr, isFinal as bool) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_content_context_set_is_final" returns void
extern function _listener(port as cstr, parameters as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_create_with_port" returns ptr
extern function _listenerQueue(listener as ptr, queue as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_set_queue" returns void
extern function _listenerStateHandler(listener as ptr, block as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_set_state_changed_handler" returns void
extern function _listenerConnectionHandler(listener as ptr, block as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_set_new_connection_handler" returns void
extern function _listenerStart(listener as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_start" returns void
extern function _listenerCancel(listener as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_cancel" returns void
extern function _listenerPort(listener as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_listener_get_port" returns u16
extern function _errorCode(value as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_error_get_error_code" returns i32
extern function _tlsOptions(protocol as ptr) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_tls_copy_sec_protocol_options" returns ptr
extern function _tcpNoDelay(protocol as ptr, enabled as bool) from "/System/Library/Frameworks/Network.framework/Network" symbol "nw_tcp_options_set_no_delay" returns void

extern function _secRelease(value as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_release" returns void
extern function _minimum(options as ptr, version as u16) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_protocol_options_set_min_tls_protocol_version" returns void
extern function _serverName(options as ptr, name as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_protocol_options_set_tls_server_name" returns void
extern function _verifyBlock(options as ptr, block as ptr, queue as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_protocol_options_set_verify_block" returns void
extern function _peerRequired(options as ptr, required as bool) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_protocol_options_set_peer_authentication_required" returns void
extern function _setIdentity(options as ptr, identity as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_protocol_options_set_local_identity" returns void
extern function _identityCreate(identity as ptr, certificates as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_identity_create_with_certificates" returns ptr
extern function _copyTrust(trust as ptr) from "/System/Library/Frameworks/Security.framework/Security" symbol "sec_trust_copy_ref" returns ptr

struct NetworkConnection
  context
  closed
end struct

struct NetworkListener
  context
  closed
end struct

function _fail(operation, message)
  return error(TLS_ERR, "std.tls.Network." + operation + ": " + message)
end function

function _validTimeout(value)
  return typeof(value) == "int" and value >= 0 and value <= 2147483647
end function

function _copyText(value)
  raw = bytes(value)
  for each byte in raw
    if byte == 0 then return 0 end if
  end for
  address = _allocate(1, len(raw) + 1)
  if address != 0 and len(raw) > 0 then cf.copyNative(address, nativeBytesPtr(raw), len(raw)) end if
  return address
end function

function _text(address)
  if address == 0 then return void end if
  count = _strlen(address)
  raw = bytes(count, 0)
  if count > 0 then cf.copyNative(nativeBytesPtr(raw), address, count) end if
  return decode(raw)
end function

function _retainContext(context)
  _lock(context + C_MUTEX)
  cf.writeSize(context, cf.readSize(context) + 1)
  _unlock(context + C_MUTEX)
end function

function _releaseContext(context)
  _lock(context + C_MUTEX)
  remaining = cf.readSize(context) - 1
  cf.writeSize(context, remaining)
  _unlock(context + C_MUTEX)
  if remaining != 0 then return end if
  for index = 0 to 1
    offset = C_STATE_SEM + index * 8
    value = nativePointerRead(context + offset)
    if value != 0 then _dispatchRelease(value) end if
  end for
  value = nativePointerRead(context + C_QUEUE)
  if value != 0 then _dispatchRelease(value) end if
  value = nativePointerRead(context + C_DATA)
  if value != 0 then _dispatchRelease(value) end if
  for index = 0 to 2
    offset = C_HOST + index * 8
    value = nativePointerRead(context + offset)
    if value != 0 then _free(value) end if
  end for
  value = nativePointerRead(context + C_IDENTITY)
  if value != 0 then _secRelease(value) end if
  value = nativePointerRead(context + C_CERTIFICATES)
  if value != 0 then cf.release(value) end if
  value = nativePointerRead(context + C_IDENTITY_ITEMS)
  if value != 0 then cf.release(value) end if
  _mutexDestroy(context + C_MUTEX)
  _free(context)
end function

function _newContext(kind, timeout)
  context = _allocate(1, CONTEXT_SIZE)
  if context == 0 then return 0 end if
  if _mutexInit(context + C_MUTEX, 0) != 0 then _free(context); return 0 end if
  cf.writeSize(context, 1)
  cf.writeSize(context + C_KIND, kind)
  cf.writeSize(context + C_TIMEOUT, timeout)
  stateSemaphore = _semaphoreCreate(0)
  eventSemaphore = _semaphoreCreate(0)
  nativePointerWrite(context + C_STATE_SEM, stateSemaphore)
  nativePointerWrite(context + C_EVENT_SEM, eventSemaphore)
  queue = 0
  if kind != KIND_OPERATION then queue = _queueCreate("MiniLang.TLS", 0); nativePointerWrite(context + C_QUEUE, queue) end if
  if stateSemaphore == 0 or eventSemaphore == 0 or (kind != KIND_OPERATION and queue == 0) then _releaseContext(context); return 0 end if
  return context
end function

function _block(context, invoke, signature)
  return blocks.create(invoke, context, nativeCallback(_retainContext, "c:ptr->void"), nativeCallback(_releaseContext, "c:ptr->void"), signature)
end function

function _wait(semaphore, timeout)
  return _semaphoreWait(semaphore, _deadline(0, timeout * 1000000)) == 0
end function

function _setError(context, value)
  _lock(context + C_MUTEX)
  cf.writeSize(context + C_ERROR, value)
  _unlock(context + C_MUTEX)
end function

function _nativeError(value)
  code = _errorCode(value)
  if code == 0 then return 1 end if
  return code
end function

function _verify(block, metadata, trustWrapper, completion)
  context = blocks.context(block)
  accepted = cf.readSize(context + C_VERIFY) == 0
  if not accepted then
    trust = _copyTrust(trustWrapper)
    if trust != 0 then
      pin = void
      pinAddress = nativePointerRead(context + C_PIN)
      if pinAddress != 0 then pin = bytes(32, 0); cf.copyNative(nativeBytesPtr(pin), pinAddress, 32) end if
      result = try(legacy._verifyTrust(trust, _text(nativePointerRead(context + C_HOST)), true, pin, _text(nativePointerRead(context + C_CA))))
      accepted = typeof(result) != "error" and result == true
    end if
  end if
  blocks.completeVerification(completion, accepted)
end function

function _configureTLS(block, protocol)
  context = blocks.context(block)
  options = _tlsOptions(protocol)
  if options == 0 then _setError(context, 1); return end if
  _minimum(options, cf.readSize(context + C_MINIMUM))
  identity = nativePointerRead(context + C_IDENTITY)
  if identity != 0 then
    _setIdentity(options, identity)
    _peerRequired(options, cf.readSize(context + C_VERIFY) != 0)
  else
    _serverName(options, nativePointerRead(context + C_HOST))
    _peerRequired(options, true)
    if cf.readSize(context + C_VERIFY) == 0 or nativePointerRead(context + C_PIN) != 0 or nativePointerRead(context + C_CA) != 0 then
      verify = _block(context, nativeCallback(_verify, "c:ptr,ptr,ptr,ptr->void"), "v32@?0@8@16@?24")
      if verify == 0 then
        _setError(context, 1)
      else
        _verifyBlock(options, verify, nativePointerRead(context + C_QUEUE))
        blocks.release(verify)
      end if
    end if
  end if
  _secRelease(options)
end function

function _configureTCP(block, protocol)
  _tcpNoDelay(protocol, true)
end function

function _makeParameters(context)
  tls = _block(context, nativeCallback(_configureTLS, "c:ptr,ptr->void"), "v16@?0@8")
  tcp = _block(context, nativeCallback(_configureTCP, "c:ptr,ptr->void"), "v16@?0@8")
  if tls == 0 or tcp == 0 then
    if tls != 0 then blocks.release(tls) end if
    if tcp != 0 then blocks.release(tcp) end if
    return 0
  end if
  parameters = _parameters(tls, tcp)
  blocks.release(tcp)
  blocks.release(tls)
  if cf.readSize(context + C_ERROR) != 0 and parameters != 0 then _nwRelease(parameters); return 0 end if
  return parameters
end function

function _connectionChanged(block, state, nativeError)
  context = blocks.context(block)
  _lock(context + C_MUTEX)
  cf.writeSize(context + C_STATE, state)
  if nativeError != 0 then cf.writeSize(context + C_ERROR, _nativeError(nativeError)) end if
  _unlock(context + C_MUTEX)
  if state == 3 or state == 4 or state == 5 then _semaphoreSignal(nativePointerRead(context + C_STATE_SEM)) end if
end function

function _listenerChanged(block, state, nativeError)
  context = blocks.context(block)
  _lock(context + C_MUTEX)
  cf.writeSize(context + C_STATE, state)
  if nativeError != 0 then cf.writeSize(context + C_ERROR, _nativeError(nativeError)) end if
  _unlock(context + C_MUTEX)
  if state == 2 or state == 3 or state == 4 then _semaphoreSignal(nativePointerRead(context + C_STATE_SEM)) end if
  if state == 3 or state == 4 then _semaphoreSignal(nativePointerRead(context + C_EVENT_SEM)) end if
end function

function _incoming(block, connection)
  context = blocks.context(block)
  node = _allocate(1, 16)
  if node == 0 then _connectionCancel(connection); return end if
  _nwRetain(connection)
  nativePointerWrite(node + 8, connection)
  _lock(context + C_MUTEX)
  if cf.readSize(context + C_CLOSED) != 0 or cf.readSize(context + C_PENDING) >= MAX_PENDING_CONNECTIONS then
    _unlock(context + C_MUTEX)
    _connectionCancel(connection)
    _nwRelease(connection)
    _free(node)
    return
  end if
  tail = nativePointerRead(context + C_TAIL)
  if tail == 0 then nativePointerWrite(context + C_HEAD, node) else nativePointerWrite(tail, node) end if
  nativePointerWrite(context + C_TAIL, node)
  cf.writeSize(context + C_PENDING, cf.readSize(context + C_PENDING) + 1)
  _unlock(context + C_MUTEX)
  _semaphoreSignal(nativePointerRead(context + C_EVENT_SEM))
end function

// All managed-state leases and close operations share this short lock. The
// lock is never held while waiting for an async callback. Every lease retains
// both context and Network object, so close/cancel can race safely with I/O.
function synchronized _access(state, operation)
  if state is not NetworkConnection and state is not NetworkListener then return _fail("operation", "connection or listener is invalid") end if
  if state.closed then
    if operation == 0 then return true end if
    return _fail("operation", "connection or listener is closed")
  end if
  context = state.context
  if operation == 0 then
    state.closed = true
    state.context = 0
    _closeContext(context)
    return true
  end if
  _lock(context + C_MUTEX)
  busy = cf.readSize(context + C_BUSY)
  if (busy & operation) != 0 then _unlock(context + C_MUTEX); return _fail("operation", "operation already in progress") end if
  handle = nativePointerRead(context + C_HANDLE)
  if handle == 0 or cf.readSize(context + C_CLOSED) != 0 then _unlock(context + C_MUTEX); return _fail("operation", "connection or listener is closed") end if
  cf.writeSize(context + C_BUSY, busy | operation)
  cf.writeSize(context, cf.readSize(context) + 1)
  _nwRetain(handle)
  _unlock(context + C_MUTEX)
  return [context, handle]
end function

function _end(lease, operation)
  context = lease[0]
  _lock(context + C_MUTEX)
  cf.writeSize(context + C_BUSY, cf.readSize(context + C_BUSY) & (~operation))
  _unlock(context + C_MUTEX)
  _nwRelease(lease[1])
  _releaseContext(context)
end function

function _closeContext(context)
  _lock(context + C_MUTEX)
  cf.writeSize(context + C_CLOSED, 1)
  handle = nativePointerRead(context + C_HANDLE)
  nativePointerWrite(context + C_HANDLE, 0)
  head = nativePointerRead(context + C_HEAD)
  nativePointerWrite(context + C_HEAD, 0)
  nativePointerWrite(context + C_TAIL, 0)
  cf.writeSize(context + C_PENDING, 0)
  _unlock(context + C_MUTEX)
  _semaphoreSignal(nativePointerRead(context + C_STATE_SEM))
  _semaphoreSignal(nativePointerRead(context + C_EVENT_SEM))
  if handle != 0 then
    if cf.readSize(context + C_KIND) == KIND_LISTENER then
      _listenerCancel(handle)
      _listenerConnectionHandler(handle, 0)
      _listenerStateHandler(handle, 0)
    else
      _connectionCancel(handle)
      _connectionStateHandler(handle, 0)
    end if
    _nwRelease(handle)
  end if
  while head != 0
    following = nativePointerRead(head)
    connection = nativePointerRead(head + 8)
    _connectionCancel(connection)
    _nwRelease(connection)
    _free(head)
    head = following
  end while
  _releaseContext(context)
end function

function _startConnection(context, connection)
  nativePointerWrite(context + C_HANDLE, connection)
  callback = _block(context, nativeCallback(_connectionChanged, "c:ptr,i32,ptr->void"), "v24@?0i8@16")
  if callback == 0 then _closeContext(context); return _fail("connect", "state callback allocation failed") end if
  _connectionQueue(connection, nativePointerRead(context + C_QUEUE))
  _connectionStateHandler(connection, callback)
  blocks.release(callback)
  _connectionStart(connection)
  completed = _wait(nativePointerRead(context + C_STATE_SEM), cf.readSize(context + C_TIMEOUT))
  _lock(context + C_MUTEX)
  ready = cf.readSize(context + C_STATE) == 3
  status = cf.readSize(context + C_ERROR)
  _unlock(context + C_MUTEX)
  if not completed or not ready then
    _closeContext(context)
    if not completed then return _fail("connect", "TLS connection timed out") end if
    return _fail("connect", "TLS connection failed, native error " + status)
  end if
  return NetworkConnection(context, false)
end function

function dial(host, port, options, timeout)
  if typeof(host) != "string" or len(host) == 0 or typeof(port) != "int" or port < 1 or port > 65535 or not _validTimeout(timeout) then return _fail("dial", "invalid host, port or timeout") end if
  for each byte in bytes(host)
    if byte == 0 then return _fail("dial", "host must not contain NUL") end if
  end for
  context = _newContext(KIND_CONNECTION, timeout)
  if context == 0 then return _fail("dial", "native context allocation failed") end if
  nativePointerWrite(context + C_HOST, _copyText(options.serverName))
  if typeof(options.caFile) == "string" then nativePointerWrite(context + C_CA, _copyText(options.caFile)) end if
  if typeof(options.sha256Pin) == "bytes" then
    pin = _allocate(1, 32)
    if pin != 0 then cf.copyNative(pin, nativeBytesPtr(options.sha256Pin), 32) end if
    nativePointerWrite(context + C_PIN, pin)
  end if
  if nativePointerRead(context + C_HOST) == 0 or (typeof(options.caFile) == "string" and nativePointerRead(context + C_CA) == 0) or (typeof(options.sha256Pin) == "bytes" and nativePointerRead(context + C_PIN) == 0) then
    _releaseContext(context)
    return _fail("dial", "TLS options allocation failed")
  end if
  if options.verifyPeer then cf.writeSize(context + C_VERIFY, 1) end if
  minimum = 0x0304
  if options.minimumVersion == "1.2" then minimum = 0x0303 end if
  cf.writeSize(context + C_MINIMUM, minimum)
  parameters = _makeParameters(context)
  endpoint = _endpoint(host, "" + port)
  connection = 0
  if parameters != 0 and endpoint != 0 then connection = _connection(endpoint, parameters) end if
  if endpoint != 0 then _nwRelease(endpoint) end if
  if parameters != 0 then _nwRelease(parameters) end if
  if connection == 0 then _releaseContext(context); return _fail("dial", "Network connection configuration failed") end if
  return _startConnection(context, connection)
end function

function _networkIdentity(certificates)
  count = cf.arrayCount(certificates)
  if count < 1 then return 0 end if
  chainValues = array(count - 1)
  i = 1
  while i < count
    chainValues[i - 1] = cf.arrayValue(certificates, i)
    i = i + 1
  end while
  // sec_identity_create_with_certificates retains the array, not its entries.
  // Accepted connections can outlive the listener/import items, so the array
  // must itself retain the CF certificates through kCFTypeArrayCallBacks.
  chain = cf.retainingArray(chainValues)
  nativeIdentity = 0
  if chain != 0 then nativeIdentity = _identityCreate(cf.arrayValue(certificates, 0), chain); cf.release(chain) end if
  return nativeIdentity
end function

function listen(port, options, timeout)
  if typeof(port) != "int" or port < 0 or port > 65535 or not _validTimeout(timeout) then return _fail("listen", "invalid port or timeout") end if
  identity = legacy._serverIdentity(options.certificateReference, options.privateKeyReference)
  if typeof(identity) == "error" then return identity end if
  context = _newContext(KIND_LISTENER, timeout)
  if context == 0 then cf.release(identity[1]); cf.release(identity[0]); return _fail("listen", "native context allocation failed") end if
  nativePointerWrite(context + C_IDENTITY_ITEMS, identity[0])
  nativePointerWrite(context + C_CERTIFICATES, identity[1])
  nativeIdentity = _networkIdentity(identity[1])
  nativePointerWrite(context + C_IDENTITY, nativeIdentity)
  if nativeIdentity == 0 then _releaseContext(context); return _fail("listen", "TLS identity creation failed") end if
  if options.requireClientCertificate then cf.writeSize(context + C_VERIFY, 1) end if
  minimum = 0x0304
  if options.minimumVersion == "1.2" then minimum = 0x0303 end if
  cf.writeSize(context + C_MINIMUM, minimum)
  parameters = _makeParameters(context)
  listener = 0
  if parameters != 0 then listener = _listener("" + port, parameters); _nwRelease(parameters) end if
  if listener == 0 then _releaseContext(context); return _fail("listen", "Network listener configuration failed") end if
  return _startListener(context, listener, timeout)
end function

function _startListener(context, listener, timeout)
  nativePointerWrite(context + C_HANDLE, listener)
  stateCallback = _block(context, nativeCallback(_listenerChanged, "c:ptr,i32,ptr->void"), "v24@?0i8@16")
  incomingCallback = _block(context, nativeCallback(_incoming, "c:ptr,ptr->void"), "v16@?0@8")
  if stateCallback == 0 or incomingCallback == 0 then
    if stateCallback != 0 then blocks.release(stateCallback) end if
    if incomingCallback != 0 then blocks.release(incomingCallback) end if
    _closeContext(context)
    return _fail("listen", "listener callbacks allocation failed")
  end if
  _listenerQueue(listener, nativePointerRead(context + C_QUEUE))
  _listenerStateHandler(listener, stateCallback)
  _listenerConnectionHandler(listener, incomingCallback)
  blocks.release(stateCallback)
  blocks.release(incomingCallback)
  _listenerStart(listener)
  completed = _wait(nativePointerRead(context + C_STATE_SEM), timeout)
  _lock(context + C_MUTEX)
  ready = cf.readSize(context + C_STATE) == 2
  status = cf.readSize(context + C_ERROR)
  _unlock(context + C_MUTEX)
  if not completed or not ready then
    _closeContext(context)
    if not completed then return _fail("listen", "listener start timed out") end if
    return _fail("listen", "listener failed, native error " + status)
  end if
  return NetworkListener(context, false)
end function

function accept(listener, timeout)
  if listener is not NetworkListener or not _validTimeout(timeout) then return _fail("accept", "invalid listener or timeout") end if
  lease = _access(listener, BUSY_ACCEPT)
  if typeof(lease) == "error" then return lease end if
  context = lease[0]
  completed = _wait(nativePointerRead(context + C_EVENT_SEM), timeout)
  _lock(context + C_MUTEX)
  head = nativePointerRead(context + C_HEAD)
  connection = 0
  // A new connection can arrive between the timed wait and this lock. Leave
  // its node AND semaphore token for the next accept when this wait timed out.
  if completed and head != 0 and cf.readSize(context + C_CLOSED) == 0 then
    following = nativePointerRead(head)
    nativePointerWrite(context + C_HEAD, following)
    if following == 0 then nativePointerWrite(context + C_TAIL, 0) end if
    cf.writeSize(context + C_PENDING, cf.readSize(context + C_PENDING) - 1)
    connection = nativePointerRead(head + 8)
    _free(head)
  end if
  _unlock(context + C_MUTEX)
  _end(lease, BUSY_ACCEPT)
  if not completed then return _fail("accept", "accept timed out") end if
  if connection == 0 then return _fail("accept", "listener was cancelled or failed") end if
  connectionContext = _newContext(KIND_CONNECTION, timeout)
  if connectionContext == 0 then _connectionCancel(connection); _nwRelease(connection); return _fail("accept", "native context allocation failed") end if
  return _startConnection(connectionContext, connection)
end function

function port(listener)
  if listener is not NetworkListener then return _fail("port", "invalid listener") end if
  lease = _access(listener, 8)
  if typeof(lease) == "error" then return lease end if
  value = _listenerPort(lease[1])
  _end(lease, 8)
  return value
end function

function _sent(block, nativeError)
  context = blocks.context(block)
  _lock(context + C_MUTEX)
  if nativeError != 0 then cf.writeSize(context + C_ERROR, _nativeError(nativeError)) end if
  cf.writeSize(context + C_DONE, 1)
  _unlock(context + C_MUTEX)
  _semaphoreSignal(nativePointerRead(context + C_EVENT_SEM))
end function

function _received(block, data, contentContext, complete, nativeError)
  context = blocks.context(block)
  _lock(context + C_MUTEX)
  if data != 0 then _dispatchRetain(data); nativePointerWrite(context + C_DATA, data) end if
  if nativeError != 0 then cf.writeSize(context + C_ERROR, _nativeError(nativeError)) end if
  if complete then cf.writeSize(context + C_EOF, 1) end if
  cf.writeSize(context + C_DONE, 1)
  _unlock(context + C_MUTEX)
  _semaphoreSignal(nativePointerRead(context + C_EVENT_SEM))
end function

function _send(state, data, offset, count, isFinal)
  lease = _access(state, BUSY_SEND)
  if typeof(lease) == "error" then return lease end if
  timeout = cf.readSize(lease[0] + C_TIMEOUT)
  operation = _newContext(KIND_OPERATION, timeout)
  block = 0
  if operation != 0 then block = _block(operation, nativeCallback(_sent, "c:ptr,ptr->void"), "v16@?0@8") end if
  nativeData = 0
  if count > 0 then nativeData = _dataCreate(nativeBytesPtr(data) + offset, count, 0, 0) end if
  content = _contentContext("MiniLang.TLS.send")
  if operation == 0 or block == 0 or content == 0 or (count > 0 and nativeData == 0) then
    if nativeData != 0 then _dispatchRelease(nativeData) end if
    if content != 0 then _nwRelease(content) end if
    if block != 0 then blocks.release(block) end if
    if operation != 0 then _releaseContext(operation) end if
    _end(lease, BUSY_SEND)
    return _fail("send", "native send allocation failed")
  end if
  if isFinal then _contentFinal(content, true) end if
  _connectionSend(lease[1], nativeData, content, true, block)
  blocks.release(block)
  if nativeData != 0 then _dispatchRelease(nativeData) end if
  _nwRelease(content)
  completed = _wait(nativePointerRead(operation + C_EVENT_SEM), timeout)
  _lock(operation + C_MUTEX)
  status = cf.readSize(operation + C_ERROR)
  done = cf.readSize(operation + C_DONE) != 0
  _unlock(operation + C_MUTEX)
  if not completed then _connectionCancel(lease[1]) end if
  _releaseContext(operation)
  _end(lease, BUSY_SEND)
  if not completed then return _fail("send", "TLS send timed out; connection cancelled") end if
  if not done or status != 0 then return _fail("send", "TLS send failed, native error " + status) end if
  return count
end function

function sendRange(state, data, offset, count)
  if state is not NetworkConnection then return _fail("send", "invalid connection") end if
  if typeof(data) != "bytes" or typeof(offset) != "int" or typeof(count) != "int" or offset < 0 or count < 0 or offset > len(data) or count > len(data) - offset then return _fail("send", "invalid byte range") end if
  if count == 0 then return 0 end if
  return _send(state, data, offset, count, false)
end function

function sendBytes(state, data)
  if typeof(data) != "bytes" then return _fail("send", "payload must be bytes") end if
  return sendRange(state, data, 0, len(data))
end function

function receiveBytes(state, maximum)
  if state is not NetworkConnection or typeof(maximum) != "int" or maximum < 0 or maximum > 0x7FFFFFFF then return _fail("receive", "invalid connection or byte count") end if
  if maximum == 0 then return bytes(0) end if
  lease = _access(state, BUSY_RECEIVE)
  if typeof(lease) == "error" then return lease end if
  _lock(lease[0] + C_MUTEX)
  eof = cf.readSize(lease[0] + C_EOF) != 0
  _unlock(lease[0] + C_MUTEX)
  if eof then _end(lease, BUSY_RECEIVE); return bytes(0) end if
  timeout = cf.readSize(lease[0] + C_TIMEOUT)
  operation = _newContext(KIND_OPERATION, timeout)
  block = 0
  if operation != 0 then block = _block(operation, nativeCallback(_received, "c:ptr,ptr,ptr,bool,ptr->void"), "v40@?0@8@16B24@32") end if
  if operation == 0 or block == 0 then
    if operation != 0 then _releaseContext(operation) end if
    _end(lease, BUSY_RECEIVE)
    return _fail("receive", "native receive allocation failed")
  end if
  _connectionReceive(lease[1], 1, maximum, block)
  blocks.release(block)
  completed = _wait(nativePointerRead(operation + C_EVENT_SEM), timeout)
  _lock(operation + C_MUTEX)
  status = cf.readSize(operation + C_ERROR)
  data = nativePointerRead(operation + C_DATA)
  eof = cf.readSize(operation + C_EOF) != 0
  done = cf.readSize(operation + C_DONE) != 0
  _unlock(operation + C_MUTEX)
  result = void
  if not completed then
    _connectionCancel(lease[1])
    result = try(_fail("receive", "TLS receive timed out; connection cancelled"))
  else if not done or status != 0 then
    result = try(_fail("receive", "TLS receive failed, native error " + status))
  else if data != 0 then
    pointerOut = bytes(8, 0)
    countOut = bytes(8, 0)
    mapped = _dataMap(data, pointerOut, countOut)
    if mapped == 0 then
      result = try(_fail("receive", "received data mapping failed"))
    else
      count = cf.readU64(countOut, 0)
      if count < 0 or count > maximum or (count == 0 and not eof) then
        result = try(_fail("receive", "invalid native receive size"))
      else
        result = bytes(count, 0)
        if count > 0 then cf.copyNative(nativeBytesPtr(result), nativePointerRead(nativeBytesPtr(pointerOut)), count) end if
      end if
      _dispatchRelease(mapped)
    end if
  else if eof then
    result = bytes(0)
  else
    result = try(_fail("receive", "native receive completed without data, EOF or error"))
  end if
  if eof and completed and status == 0 then
    _lock(lease[0] + C_MUTEX)
    cf.writeSize(lease[0] + C_EOF, 1)
    _unlock(lease[0] + C_MUTEX)
  end if
  _releaseContext(operation)
  _end(lease, BUSY_RECEIVE)
  return result
end function

function shutdownStream(state)
  if state is not NetworkConnection then return _fail("shutdown", "invalid connection") end if
  result = _send(state, bytes(0), 0, 0, true)
  if typeof(result) == "error" then return result end if
  return true
end function

function closeStream(state)
  if state is not NetworkConnection and state is not NetworkListener then return _fail("close", "invalid connection or listener") end if
  if state.closed then return true end if
  return _access(state, 0)
end function

function providerName() return "Apple Network.framework (TLS 1.3)" end function

function openClient(socket, options)
  return _fail("connect", "Network.framework owns its transport; use std.tls.dial instead of adopting an existing socket")
end function

function openServer(socket, options)
  return _fail("accept", "Network.framework owns its transport; use std.tls.listen instead of adopting an existing socket")
end function
