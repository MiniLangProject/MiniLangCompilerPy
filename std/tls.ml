/*
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

// Provider-neutral TLS transport contract.  Native providers (for example
// Schannel or OpenSSL) plug into this module without leaking provider handles
// into application code.
//! Provides the std tls package.

package std.tls
#if TARGET_OS == "windows"
import std.tls._schannel as tlsProvider
#else
#if TARGET_OS == "minux"
import std.tls._minux as tlsProvider
#elif TARGET_OS == "macos"
import std.tls._macos as tlsProvider
import std.tls._macos_network as network
#else
import std.tls._openssl as tlsProvider
#endif
#endif

/// Track the tls err value used by this standard-library module.
const TLS_ERR = 267

/// Represents client options.
struct ClientOptions
  /// Server name associated with `ClientOptions`.
  serverName
  /// Verify peer associated with `ClientOptions`.
  verifyPeer
  /// Sha256 pin associated with `ClientOptions`.
  sha256Pin
  /// Minimum version associated with `ClientOptions`.
  minimumVersion
  /// Ca file associated with `ClientOptions`.
  caFile
end struct

/// A TLS listener that owns its native transport. Network.framework manages
/// connections directly instead of adopting caller-owned BSD socket handles.
struct Listener
  state
  closed

  function accept(timeoutMilliseconds = 30000)
    return std.tls.acceptConnection(this, timeoutMilliseconds)
  end function

  function port()
    return std.tls.listenerPort(this)
  end function

  function close()
    return std.tls.closeListener(this)
  end function

  function isClosed()
    return this.closed
  end function
end struct

/// Represents server options.
struct ServerOptions
  /// Certificate reference associated with `ServerOptions`.
  certificateReference
  /// Private key reference associated with `ServerOptions`.
  privateKeyReference
  /// Minimum version associated with `ServerOptions`.
  minimumVersion
  /// Require client certificate associated with `ServerOptions`.
  requireClientCertificate
end struct

/// Represents provider.
struct Provider
  /// Name associated with `Provider`.
  name
  /// Open client associated with `Provider`.
  openClient
  /// Open server associated with `Provider`.
  openServer
  /// Send callback; treat its input bytes as read-only and return the consumed count.
  sendBytes
  /// Receive bytes associated with `Provider`.
  receiveBytes
  /// Shutdown stream associated with `Provider`.
  shutdownStream
  /// Close stream associated with `Provider`.
  closeStream
  /// Optional ranged send callback: (state, bytes, offset, count) -> consumed count.
  sendRange
end struct

/// Represents stream.
struct Stream
  /// Provider associated with `Stream`.
  provider
  /// State associated with `Stream`.
  state
  /// Server side associated with `Stream`.
  serverSide
  /// Closed associated with `Stream`.
  closed

  /// Send all bytes, including partially accepted provider writes.
  /// @param data Bytes to send.
  function sendAll(data)
    return std.tls.sendAll(this, data)
  end function

  /// Receive up to the requested number of bytes.
  /// @param maximumBytes Maximum payload size.
  function receive(maximumBytes)
    return std.tls.receive(this, maximumBytes)
  end function

  /// Send a TLS shutdown notification when supported by the provider.
  function shutdown()
    return std.tls.shutdown(this)
  end function

  /// Release TLS state. Connections created by dial/listen also close their
  /// owned transport; connect/accept on a borrowed socket leave it open.
  function close()
    return std.tls.close(this)
  end function

  /// Report whether this TLS state has been closed.
  function isClosed()
    return this.closed
  end function
end struct

/// Provide the error operation for this standard-library module.
/// @internal
function _error(message)
  return error(TLS_ERR, message)
end function

/// Provide the client options operation for this standard-library module.
/// @param serverName Value supplied for `serverName`.
function clientOptions(serverName)
  return ClientOptions(serverName, true, void, "1.3", void)
end function

/// Provide the pinned client options operation for this standard-library module.
/// @param serverName Value supplied for `serverName`.
/// @param sha256Pin Value supplied for `sha256Pin`.
function pinnedClientOptions(serverName, sha256Pin)
  return ClientOptions(serverName, true, sha256Pin, "1.3", void)
end function

/// Provide the server options operation for this standard-library module.
/// @param certificateReference Value supplied for `certificateReference`.
/// @param privateKeyReference Value supplied for `privateKeyReference`.
function serverOptions(certificateReference, privateKeyReference)
  return ServerOptions(certificateReference, privateKeyReference, "1.3", false)
end function

/// Provide the validate client options operation for this standard-library module.
/// @param options Value supplied for `options`.
function validateClientOptions(options)
  if options is not ClientOptions then return _error("client options are invalid") end if
  if typeof(options.serverName) != "string" or len(options.serverName) == 0 then return _error("server name must be non-empty") end if
  if typeof(options.verifyPeer) != "bool" then return _error("verifyPeer must be bool") end if
  if typeof(options.sha256Pin) != "void" and (typeof(options.sha256Pin) != "bytes" or len(options.sha256Pin) != 32) then return _error("SHA-256 pin must contain 32 bytes") end if
  if typeof(options.sha256Pin) == "bytes" and not options.verifyPeer then return _error("SHA-256 pinning requires peer verification") end if
  if options.minimumVersion != "1.2" and options.minimumVersion != "1.3" then return _error("minimum TLS version must be 1.2 or 1.3") end if
  if typeof(options.caFile) != "void" and typeof(options.caFile) != "string" then return _error("caFile must be string or void") end if
  return true
end function

/// Provide the validate server options operation for this standard-library module.
/// @param options Value supplied for `options`.
function validateServerOptions(options)
  if options is not ServerOptions then return _error("server options are invalid") end if
  if typeof(options.certificateReference) != "string" or len(options.certificateReference) == 0 then return _error("certificate reference must be non-empty") end if
  if typeof(options.privateKeyReference) != "void" and typeof(options.privateKeyReference) != "string" then return _error("private-key reference must be string or void") end if
  if options.minimumVersion != "1.2" and options.minimumVersion != "1.3" then return _error("minimum TLS version must be 1.2 or 1.3") end if
  if typeof(options.requireClientCertificate) != "bool" then return _error("requireClientCertificate must be bool") end if
  return true
end function

/// Provide the provider operation for this standard-library module.
/// @param name Name of the requested item.
/// @param openClient Value supplied for `openClient`.
/// @param openServer Value supplied for `openServer`.
/// @param sendBytes Value supplied for `sendBytes`.
/// @param receiveBytes Value supplied for `receiveBytes`.
/// @param shutdownStream Value supplied for `shutdownStream`.
/// @param closeStream Value supplied for `closeStream`.
function provider(name, openClient, openServer, sendBytes, receiveBytes, shutdownStream, closeStream)
  if typeof(name) != "string" or len(name) == 0 then return _error("provider name must be non-empty") end if
  callbacks = [openClient, openServer, sendBytes, receiveBytes, shutdownStream, closeStream]
  for each callback in callbacks
    if typeof(callback) != "function" then return _error("provider callbacks must be functions") end if
  end for
  return Provider(name, openClient, openServer, sendBytes, receiveBytes, shutdownStream, closeStream, void)
end function

/// Create a provider that can retry short sends without copying the remaining bytes.
/// @param name Provider name.
/// @param openClient Callback that opens a client connection.
/// @param openServer Callback that opens a server connection.
/// @param sendBytes Callback that sends bytes.
/// @param receiveBytes Callback that receives bytes.
/// @param shutdownStream Callback that shuts down a stream.
/// @param closeStream Callback that closes a stream.
/// @param sendRange Callback that sends a byte range without copying it.
function providerWithRange(name, openClient, openServer, sendBytes, receiveBytes, shutdownStream, closeStream, sendRange)
  active = provider(name, openClient, openServer, sendBytes, receiveBytes, shutdownStream, closeStream)
  if typeof(active) == "error" then return active end if
  if typeof(sendRange) != "function" then return _error("ranged send callback must be a function") end if
  active.sendRange = sendRange
  return active
end function

/// Return the target-native provider: Schannel, OpenSSL, MinUX or macOS SecureTransport.
/// SecureTransport requires explicit TLS 1.2; TLS 1.3 requests fail without downgrade.
function nativeProvider()
  return Provider(tlsProvider.providerName(), tlsProvider.openClient, tlsProvider.openServer, tlsProvider.sendBytes, tlsProvider.receiveBytes, tlsProvider.shutdownStream, tlsProvider.closeStream, tlsProvider.sendRange)
end function

/// Provide the native provider name operation for this standard-library module.
function nativeProviderName()
  return tlsProvider.providerName()
end function

/// Establish an owned TLS connection. On macOS this uses Network.framework
/// and supports the default TLS 1.3 minimum. The returned Stream owns its TCP
/// transport: close() also cancels that connection. Timeout applies to the
/// initial connection and each subsequent send/receive operation.
function dial(host, port, options, timeoutMilliseconds = 30000)
  valid = validateClientOptions(options)
  if typeof(valid) == "error" then return valid end if
#if TARGET_OS == "macos"
  state = network.dial(host, port, options, timeoutMilliseconds)
  if typeof(state) == "error" then return state end if
  active = Provider(network.providerName(), network.openClient, network.openServer, network.sendBytes, network.receiveBytes, network.shutdownStream, network.closeStream, network.sendRange)
  return Stream(active, state, false, false)
#else
  return _error("owned TLS dial is currently available on macOS; use connect with an existing socket on this target")
#endif
end function

/// Listen for owned TLS connections. Port zero requests an available port;
/// listener.port() reports the assigned value. The macOS identity format is
/// pfx:/path with an optional env:NAME password reference (macOS 15+).
function listen(port, options, timeoutMilliseconds = 30000)
  valid = validateServerOptions(options)
  if typeof(valid) == "error" then return valid end if
#if TARGET_OS == "macos"
  state = network.listen(port, options, timeoutMilliseconds)
  if typeof(state) == "error" then return state end if
  return Listener(state, false)
#else
  return _error("owned TLS listeners are currently available on macOS; use acceptServer with an existing socket on this target")
#endif
end function

/// Accept one connection and complete its TLS handshake. An accept timeout
/// leaves the listener open. Closing a listener cancels its pending accept.
function acceptConnection(listener, timeoutMilliseconds = 30000)
  if listener is not Listener or listener.closed then return _error("TLS listener is closed or invalid") end if
#if TARGET_OS == "macos"
  state = network.accept(listener.state, timeoutMilliseconds)
  if typeof(state) == "error" then return state end if
  active = Provider(network.providerName(), network.openClient, network.openServer, network.sendBytes, network.receiveBytes, network.shutdownStream, network.closeStream, network.sendRange)
  return Stream(active, state, true, false)
#else
  return _error("owned TLS listeners are unavailable on this target")
#endif
end function

function listenerPort(listener)
  if listener is not Listener or listener.closed then return _error("TLS listener is closed or invalid") end if
#if TARGET_OS == "macos"
  return network.port(listener.state)
#else
  return _error("owned TLS listeners are unavailable on this target")
#endif
end function

function closeListener(listener)
  if listener is not Listener then return _error("TLS listener is invalid") end if
  if listener.closed then return true end if
#if TARGET_OS == "macos"
  result = network.closeStream(listener.state)
  if typeof(result) == "error" then return result end if
  listener.closed = true
  return true
#else
  return _error("owned TLS listeners are unavailable on this target")
#endif
end function

/// Provide the connect client operation for this standard-library module.
/// @param activeProvider Value supplied for `activeProvider`.
/// @param socket Value supplied for `socket`.
/// @param options Value supplied for `options`.
function connectClient(activeProvider, socket, options)
  if activeProvider is not Provider then return _error("TLS provider is invalid") end if
  valid = validateClientOptions(options)
  if typeof(valid) == "error" then return valid end if
  state = activeProvider.openClient(socket, options)
  if typeof(state) == "error" then return state end if
  return Stream(activeProvider, state, false, false)
end function

/// Provide the accept server operation for this standard-library module.
/// @param activeProvider Value supplied for `activeProvider`.
/// @param socket Value supplied for `socket`.
/// @param options Value supplied for `options`.
function acceptServer(activeProvider, socket, options)
  if activeProvider is not Provider then return _error("TLS provider is invalid") end if
  valid = validateServerOptions(options)
  if typeof(valid) == "error" then return valid end if
  state = activeProvider.openServer(socket, options)
  if typeof(state) == "error" then return state end if
  return Stream(activeProvider, state, true, false)
end function

/// Establish a native TLS client stream over an already-connected std.net socket.
/// @param socket Value supplied for `socket`.
/// @param options Value supplied for `options`.
function connect(socket, options)
  return connectClient(nativeProvider(), socket, options)
end function

/// Accept a native TLS server stream over an already-accepted std.net socket.
/// @param socket Value supplied for `socket`.
/// @param options Value supplied for `options`.
function accept(socket, options = void)
  if socket is Listener then
    timeout = options
    if typeof(timeout) == "void" then timeout = 30000 end if
    return acceptConnection(socket, timeout)
  end if
  return acceptServer(nativeProvider(), socket, options)
end function

/// Reports whether is stream.
/// @param value Value to process.
function isStream(value)
  return value is Stream
end function

/// Send all bytes through the provider, retrying a partially consumed tail.
/// The provider receives the caller's original buffer on the first attempt
/// and must not mutate it.
/// @param stream Value supplied for `stream`.
/// @param data Data to process.
function sendAll(stream, data)
  if stream is not Stream or stream.closed then return _error("TLS stream is closed or invalid") end if
  if typeof(data) != "bytes" then return _error("TLS payload must be bytes") end if
  total = 0
  while total < len(data)
    remaining = len(data) - total
    written = void
    if typeof(stream.provider.sendRange) == "function" then
      written = try(stream.provider.sendRange(stream.state, data, total, remaining))
    else
      // Preserve the existing callback contract for older custom providers.
      payload = data
      if total != 0 then payload = slice(data, total, remaining) end if
      written = try(stream.provider.sendBytes(stream.state, payload))
    end if
    if typeof(written) == "error" then return written end if
    if typeof(written) != "int" or written <= 0 or written > remaining then
      return _error("TLS provider returned an invalid send count")
    end if
    total = total + written
  end while
  return total
end function

/// Provide the receive operation for this standard-library module.
/// @param stream Value supplied for `stream`.
/// @param maximumBytes Value supplied for `maximumBytes`.
function receive(stream, maximumBytes)
  if stream is not Stream or stream.closed then return _error("TLS stream is closed or invalid") end if
  if typeof(maximumBytes) != "int" or maximumBytes < 0 then return _error("maximum receive size is invalid") end if
  result = try(stream.provider.receiveBytes(stream.state, maximumBytes))
  if typeof(result) == "error" then return result end if
  if typeof(result) != "bytes" or len(result) > maximumBytes then return _error("TLS provider returned invalid receive data") end if
  return result
end function

/// Provide the shutdown operation for this standard-library module.
/// @param stream Value supplied for `stream`.
function shutdown(stream)
  if stream is not Stream or stream.closed then return true end if
  return stream.provider.shutdownStream(stream.state)
end function

/// Releases or resets close.
/// @param stream Value supplied for `stream`.
function close(stream)
  if stream is not Stream then return _error("TLS stream is invalid") end if
  if stream.closed then return true end if
  result = stream.provider.closeStream(stream.state)
  if typeof(result) == "error" then return result end if
  stream.closed = true
  return true
end function
