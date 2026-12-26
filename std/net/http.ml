// SPDX-License-Identifier: Apache-2.0
//! A single-request HTTP/1.1 client with streamed response bodies.
package std.net.http

import std.bytes as by
import std.ds.list as lists
import std.net as net
import std.net.url as urls
import std.string as strings
import std.string_builder as builders
import std.tls as tls

/// HTTP protocol or client argument error.
const HTTP_ERR = 2741
/// Maximum bytes in the header or trailer section.
/// @internal
const HEADER_LIMIT = 65536
/// Maximum bytes in one status, header or chunk-size line.
/// @internal
const LINE_LIMIT = 8192
/// Size of each receive buffer.
/// @internal
const RECEIVE_SIZE = 16384

/// Connection plus bytes already received from the underlying transport.
/// @internal
struct Transport
  /// Owned socket.
  socket
  /// TLS stream or void for a plain socket.
  stream
  /// Latest buffered bytes.
  pending
  /// Offset of the next unread byte.
  offset
end struct

/// Status and headers of one HTTP response, with an owned body stream.
struct Response
  /// Numeric HTTP status code.
  status
  /// Header pairs with lowercase names in wire order.
  headers
  /// Socket and input buffer.
  transport
  /// Response body framing.
  mode
  /// Bytes remaining in the current body or chunk.
  remaining
  /// Whether chunk data must be followed by a CRLF.
  chunkEnding
  /// Whether the connection has been released.
  closed

  /// Return the first value for a case-insensitive header name, or void.
  /// @param name Header field name.
  function header(name)
    if typeof(name) != "string" then return end if
    name = strings.toLowerAscii(name)
    for each field in this.headers
      if field[0] == name then return field[1] end if
    end for
  end function

  /// Read at most the requested body bytes. Empty bytes indicate EOF.
  /// @param maximumBytes Positive upper bound on the next chunk.
  function read(maximumBytes)
    if this.closed then return _error("response is closed") end if
    if typeof(maximumBytes) != "int" or maximumBytes < 1 then return _error("invalid body read size") end if
    if maximumBytes > RECEIVE_SIZE then maximumBytes = RECEIVE_SIZE end if
    result = try(_readBody(this, maximumBytes))
    if typeof(result) == "error" then
      ignored = try(this.close())
    end if
    return result
  end function

  /// Read the remaining body with an explicit byte limit.
  /// @param maximumBytes Hard limit on the combined output.
  function readAll(maximumBytes)
    if typeof(maximumBytes) != "int" or maximumBytes < 0 or maximumBytes > 0x7FFFFFFF then return _error("invalid body limit") end if
    parts = lists.List.new()
    total = 0
    while true
      part = try(this.read(maximumBytes - total + 1))
      if typeof(part) == "error" then return part end if
      if len(part) == 0 then break end if
      if len(part) > maximumBytes - total then
        ignored = try(this.close())
        return _error("body exceeds configured limit")
      end if
      total = total + len(part)
      parts.add(part)
    end while
    if parts.len() == 1 then return parts.get(0) end if
    output = bytes(total, 0)
    offset = 0
    for each part in parts.toArray()
      copyBytes(output, offset, part, 0, len(part))
      offset = offset + len(part)
    end for
    return output
  end function

  /// Release the response and its connection. Repeated calls are harmless.
  function close()
    if this.closed then return true end if
    this.closed = true
    return _closeTransport(this.transport)
  end function
end struct

/// Create a consistent HTTP error.
/// @internal
function _error(message) return error(HTTP_ERR, message) end function

/// Release TLS state before releasing the underlying socket.
/// @internal
function _closeTransport(transport)
  if typeof(transport.stream) != "void" then
    ignored = try(tls.close(transport.stream))
  end if
  return net.close(transport.socket)
end function

/// Read one block from TCP or the TLS stream.
/// @internal
function _receive(transport)
  if typeof(transport.stream) != "void" then return tls.receive(transport.stream, RECEIVE_SIZE) end if
  return net.tcpRecv(transport.socket, RECEIVE_SIZE)
end function

/// Write bytes to TCP or the TLS stream.
/// @internal
function _send(transport, data)
  if typeof(transport.stream) != "void" then return tls.sendAll(transport.stream, data) end if
  return net.tcpSendAll(transport.socket, data)
end function

/// Read one bounded CRLF-terminated protocol line without consuming the next.
/// @internal
function _line(transport, maximum)
  delimiter = bytes([13, 10])
  while true
    used = len(transport.pending) - transport.offset
    lineEnd = -1
    if used > 0 then lineEnd = by.indexOf(transport.pending, delimiter, transport.offset) end if
    if lineEnd >= transport.offset then
      length = lineEnd - transport.offset
      if length > maximum then return _error("HTTP line exceeds configured limit") end if
      result = decode(slice(transport.pending, transport.offset, length))
      transport.offset = lineEnd + 2
      return result
    end if
    if used > maximum + 1 then return _error("HTTP line exceeds configured limit") end if
    data = try(_receive(transport))
    if typeof(data) == "error" then return data end if
    if len(data) == 0 then return _error("unexpected EOF in HTTP line") end if
    if used > 0 then data = by.concat(slice(transport.pending, transport.offset, used), data) end if
    transport.pending = data
    transport.offset = 0
  end while
end function

/// Validate a protocol token such as a method or header name.
/// @internal
function _token(value)
  if typeof(value) != "string" or value == "" then return false end if
  for index = 0 to len(value) - 1
    char = value[index]
    if not strings.isAlnumAscii(char) and not strings.contains("!#$%&'*+-.^_`|~", char) then return false end if
  end for
  return true
end function

/// Reject embedded controls outside the horizontal tab permitted in fields.
/// @internal
function _fieldValue(value)
  if typeof(value) != "string" then return false end if
  for each char in bytes(value)
    if (char < 32 and char != 9) or char == 127 then return false end if
  end for
  return true
end function

/// Parse bounded headers, retaining repeated fields in wire order.
/// @internal
function _fields(transport)
  fields = lists.List.new()
  consumed = 0
  while true
    line = try(_line(transport, LINE_LIMIT))
    if typeof(line) == "error" then return line end if
    consumed = consumed + len(line) + 2
    if consumed > HEADER_LIMIT then return _error("HTTP fields exceed configured limit") end if
    if line == "" then return fields.toArray() end if
    colon = stringIndexOf(line, ":", 0)
    if colon < 1 then return _error("invalid HTTP header") end if
    name = stringSlice(line, 0, colon)
    value = stringSlice(line, colon + 1, len(line) - colon - 1)
    if not _token(name) or not _fieldValue(value) then return _error("invalid HTTP header") end if
    fields.add([strings.toLowerAscii(name), strings.trim(value)])
  end while
end function

/// Parse a final response head and determine its framing.
/// @internal
function _response(transport, method)
  status = 0
  headers = []
  for attempt = 1 to 9
    line = try(_line(transport, LINE_LIMIT))
    if typeof(line) == "error" then return line end if
    if (not stringStartsWith(line, "HTTP/1.1 ") and not stringStartsWith(line, "HTTP/1.0 ")) or len(line) < 12 or not _fieldValue(line) then
      return _error("invalid HTTP status line")
    end if
    status = urls._uint(stringSlice(line, 9, 3), 10, 599)
    if typeof(status) != "int" or status < 100 or (len(line) > 12 and line[12] != " ") then return _error("invalid HTTP status code") end if
    if status == 101 then return _error("HTTP upgrades are unsupported") end if
    headers = try(_fields(transport))
    if typeof(headers) == "error" then return headers end if
    if status >= 200 then break end if
  end for
  if status < 200 then return _error("too many interim HTTP responses") end if
  if method == "HEAD" or status == 204 or status == 304 then
    return Response(status, headers, transport, "empty", 0, false, false)
  end if
  length = void
  chunked = false
  for each field in headers
    if field[0] == "content-length" then
      value = urls._uint(field[1], 10, 0x7FFFFFFF)
      if typeof(value) != "int" or (typeof(length) == "int" and length != value) then return _error("invalid HTTP Content-Length") end if
      length = value
    else if field[0] == "transfer-encoding" then
      if chunked or strings.toLowerAscii(field[1]) != "chunked" then return _error("unsupported HTTP Transfer-Encoding") end if
      chunked = true
    end if
  end for
  if chunked and typeof(length) == "int" then return _error("ambiguous HTTP body framing") end if
  if chunked then return Response(status, headers, transport, "chunked", 0, false, false) end if
  if typeof(length) == "int" then return Response(status, headers, transport, "fixed", length, false, false) end if
  return Response(status, headers, transport, "eof", 0, false, false)
end function

/// Take some buffered body bytes, reading another block when necessary.
/// @internal
function _take(transport, maximum)
  if transport.offset == len(transport.pending) then
    data = try(_receive(transport))
    if typeof(data) == "error" then return data end if
    transport.pending = data
    transport.offset = 0
  end if
  available = len(transport.pending) - transport.offset
  amount = maximum
  if amount > available then amount = available end if
  if transport.offset == 0 and amount == len(transport.pending) then
    transport.offset = amount
    return transport.pending
  end if
  data = slice(transport.pending, transport.offset, amount)
  transport.offset = transport.offset + amount
  return data
end function

/// Advance chunked body framing at a chunk boundary.
/// @internal
function _nextChunk(response)
  if response.chunkEnding then
    terminator = try(_line(response.transport, 0))
    if typeof(terminator) == "error" then return terminator end if
  end if
  line = try(_line(response.transport, LINE_LIMIT))
  if typeof(line) == "error" then return line end if
  if not _fieldValue(line) then return _error("invalid HTTP chunk extension") end if
  semicolon = stringIndexOf(line, ";", 0)
  if semicolon >= 0 then line = stringSlice(line, 0, semicolon) end if
  size = urls._uint(strings.trim(line), 16, 0x7FFFFFFF)
  if typeof(size) != "int" then return _error("invalid HTTP chunk size") end if
  if size == 0 then
    trailers = try(_fields(response.transport))
    if typeof(trailers) == "error" then return trailers end if
    response.mode = "empty"
  else
    response.remaining = size
    response.chunkEnding = true
  end if
  return true
end function

/// Read the next portion of the body according to its framing.
/// @internal
function _readBody(response, maximum)
  if response.mode == "chunked" and response.remaining == 0 then
    next = try(_nextChunk(response))
    if typeof(next) == "error" then return next end if
  end if
  if response.mode == "empty" or (response.mode == "fixed" and response.remaining == 0) then return bytes(0, 0) end if
  if response.mode != "eof" and maximum > response.remaining then maximum = response.remaining end if
  data = try(_take(response.transport, maximum))
  if typeof(data) == "error" then return data end if
  if response.mode == "eof" then
    if len(data) == 0 then response.mode = "empty" end if
  else
    if len(data) == 0 then return _error("truncated HTTP response body") end if
    response.remaining = response.remaining - len(data)
  end if
  return data
end function

/// Build request headers while protecting the client's framing fields.
/// @internal
function _requestHead(method, address, headers, body)
  if not _token(method) or method == "CONNECT" or typeof(headers) != "array" then return _error("invalid HTTP request") end if
  result = builders.StringBuilder.new()
  result.appendString(method + " " + address.target + " HTTP/1.1\r\nHost: " + address.authority + "\r\nConnection: close\r\n")
  if typeof(body) == "bytes" then result.appendString("Content-Length: " + len(body) + "\r\n") end if
  for each pair in headers
    if typeof(pair) != "array" or len(pair) != 2 or not _token(pair[0]) or not _fieldValue(pair[1]) then return _error("invalid HTTP request header") end if
    name = strings.toLowerAscii(pair[0])
    if name == "host" or name == "connection" or name == "content-length" or name == "transfer-encoding" or name == "upgrade" then
      return _error("request header is owned by the HTTP client: " + name)
    end if
    if len(pair[0]) + len(pair[1]) + 4 > LINE_LIMIT or result.len() + len(pair[0]) + len(pair[1]) + 6 > HEADER_LIMIT then return _error("request headers exceed configured limit") end if
    result.appendString(pair[0] + ": " + pair[1] + "\r\n")
  end for
  if result.len() + 2 > HEADER_LIMIT then return _error("request headers exceed configured limit") end if
  result.appendString("\r\n")
  return bytes(result.toString())
end function

/// Open an HTTP or HTTPS request and return its streamed response.
/// HTTPS uses the native TLS provider with standard certificate and name validation.
/// @param method HTTP method token, such as GET or POST.
/// @param address Absolute HTTP or HTTPS URL.
/// @param headers Optional pairs of request header names and values.
/// @param body Optional request bytes or UTF-8 string.
/// @param timeoutMilliseconds Timeout for connect and individual socket operations.
function open(method, address, headers = [], body = void, timeoutMilliseconds = 10000)
  if typeof(body) == "string" then body = bytes(body) end if
  if typeof(body) != "void" and typeof(body) != "bytes" then return _error("expected HTTP request bytes or string") end if
  url = try(urls.parse(address))
  if typeof(url) == "error" then return url end if
  head = try(_requestHead(method, url, headers, body))
  if typeof(head) == "error" then return head end if
  socket = try(net.tcpConnectHost(url.host, url.port, timeoutMilliseconds))
  if typeof(socket) == "error" then return socket end if
  transport = Transport(socket, void, bytes(0, 0), 0)
  result = try(_exchange(transport, method, url, head, body, timeoutMilliseconds))
  if typeof(result) == "error" then
    ignored = try(_closeTransport(transport))
  end if
  return result
end function

/// Configure the transport and exchange the request and response heads.
/// @internal
function _exchange(transport, method, url, head, body, milliseconds)
  status = try(net.setReceiveTimeout(transport.socket, milliseconds))
  if status != true then return status end if
  status = try(net.setSendTimeout(transport.socket, milliseconds))
  if status != true then return status end if
  if url.scheme == "https" then
    stream = try(tls.connect(transport.socket, tls.clientOptions(url.host)))
    if typeof(stream) == "error" then return stream end if
    transport.stream = stream
  end if
  status = try(_send(transport, head))
  if typeof(status) == "error" then return status end if
  if typeof(body) == "bytes" and len(body) > 0 then
    status = try(_send(transport, body))
    if typeof(status) == "error" then return status end if
  end if
  return _response(transport, method)
end function
