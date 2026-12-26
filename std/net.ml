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

//! Provides the std net package.

package std.net

import std.bytes as octets
import std.string as strings
import std.time as time
#if TARGET_OS != "minux"
import std.net._ipv4 as lookup
#endif
import std.net._ipv6 as lookup6

/// Track the max portable socket timeout ms value used by this standard-library module.
const MAX_PORTABLE_SOCKET_TIMEOUT_MS = 2147483647
/// Largest per-call count accepted by both native socket ABIs.
/// @internal
const MAX_SOCKET_IO_COUNT = 0x7FFFFFFF

/// Track the net err value used by this standard-library module.
const NET_ERR = 200

/// Construct a consistent networking argument or socket error.
/// @internal
function _netErr(msg)
  return error(NET_ERR, msg)
end function

// ------------------------------------------------------------
// std.net (native WinSock on Windows, BSD sockets on Linux and macOS)
//
// Design goals:
// - Minimal, dependency-free TCP/UDP helpers.
// - IPv4 TCP and UDP with blocking socket operations by default.
// - IPv6 text parsing/formatting (RFC 5952), generic host resolution and
//   socket readiness polling on top of the IPv4 helpers below.
//
// Notes:
// - Always call init() once before using sockets (helpers do this for you).
// - Socket handles are exposed as MiniLang integers on both native ABIs.
// ------------------------------------------------------------

/// Portable socket constants plus the few target-specific option values.
const AF_INET = 2
/// Track the sock stream value used by this standard-library module.
const SOCK_STREAM = 1
/// Track the sock dgram value used by this standard-library module.
const SOCK_DGRAM = 2

/// Track the ipproto tcp value used by this standard-library module.
const IPPROTO_TCP = 6
/// Track the ipproto udp value used by this standard-library module.
const IPPROTO_UDP = 17

/// Track the invalid socket value used by this standard-library module.
const INVALID_SOCKET = -1
/// Track the socket error value used by this standard-library module.
const SOCKET_ERROR = -1

#if TARGET_OS == "windows"
/// Track the sol socket value used by this standard-library module.
const SOL_SOCKET = 0xFFFF
/// Track the so reuseaddr value used by this standard-library module.
const SO_REUSEADDR = 0x0004
/// Track the so exclusiveaddruse value used by this standard-library module.
const SO_EXCLUSIVEADDRUSE = -5
/// Track the so keepalive value used by this standard-library module.
const SO_KEEPALIVE = 0x0008
/// Track the so sndtimeo value used by this standard-library module.
const SO_SNDTIMEO = 0x1005
/// Track the so rcvtimeo value used by this standard-library module.
const SO_RCVTIMEO = 0x1006
#else
/// Track the sol socket value used by this standard-library module.
#if TARGET_OS == "macos"
const SOL_SOCKET = 0xFFFF
#else
const SOL_SOCKET = 1
#endif
/// Track the so reuseaddr value used by this standard-library module.
#if TARGET_OS == "macos"
const SO_REUSEADDR = 0x0004
#else
const SO_REUSEADDR = 2
#endif
/// Track the so keepalive value used by this standard-library module.
#if TARGET_OS == "macos"
const SO_KEEPALIVE = 0x0008
#else
const SO_KEEPALIVE = 9
#endif
/// Track the so sndtimeo value used by this standard-library module.
#if TARGET_OS == "macos"
const SO_SNDTIMEO = 0x1005
#else
const SO_SNDTIMEO = 21
#endif
/// Track the so rcvtimeo value used by this standard-library module.
#if TARGET_OS == "macos"
const SO_RCVTIMEO = 0x1006
#else
const SO_RCVTIMEO = 20
#endif
#endif
/// Track the tcp nodelay value used by this standard-library module.
const TCP_NODELAY = 1

/// Track the sd receive value used by this standard-library module.
const SD_RECEIVE = 0
/// Track the sd send value used by this standard-library module.
const SD_SEND = 1
/// Track the sd both value used by this standard-library module.
const SD_BOTH = 2

/// MAKEWORD(2,2).
const WSA_VERSION_2_2 = 0x0202

/// Sockaddr_in size.
const SOCKADDR_IN_SIZE = 16

// ---------------------------
// Platform socket externs. Public helpers below deliberately keep one API.
// ---------------------------

#if TARGET_OS == "windows"
/// Provide the wsastartup operation for this standard-library module.
/// @internal
extern function WSAStartup(version as int, wsaData as bytes) from "ws2_32.dll" returns int
/// Provide the wsacleanup operation for this standard-library module.
/// @internal
extern function WSACleanup() from "ws2_32.dll" returns int
/// Provide the wsaget last error operation for this standard-library module.
/// @internal
extern function WSAGetLastError() from "ws2_32.dll" returns int

/// Provide the socket operation for this standard-library module.
/// @internal
extern function socket(af as int, type as int, protocol as int) from "ws2_32.dll" returns ptr
/// Releases or resets closesocket.
/// @internal
extern function closesocket(s as ptr) from "ws2_32.dll" returns int

/// Provide the connect operation for this standard-library module.
/// @internal
extern function connect(s as ptr, addr as bytes, addrlen as int) from "ws2_32.dll" returns int
/// Provide the bind operation for this standard-library module.
/// @internal
extern function bind(s as ptr, addr as bytes, addrlen as int) from "ws2_32.dll" returns int
/// Provide the listen operation for this standard-library module.
/// @internal
extern function listen(s as ptr, backlog as int) from "ws2_32.dll" returns int
/// Provide the accept operation for this standard-library module.
/// @internal
extern function accept(s as ptr, addr as bytes, addrlen as bytes) from "ws2_32.dll" returns ptr
/// Provide the accept no address operation for this standard-library module.
/// @internal
extern function acceptNoAddress(s as ptr, addr as ptr, addrlen as ptr) from "ws2_32.dll" symbol "accept" returns ptr

/// Provide the send operation for this standard-library module.
/// @internal
extern function send(s as ptr, buf as bytes, len as int, flags as int) from "ws2_32.dll" returns int
/// Send a checked interior byte-buffer range without allocating a slice.
/// @internal
extern function _sendPointer(s as ptr, buf as ptr, len as int, flags as int) from "ws2_32.dll" symbol "send" returns int
/// Provide the recv operation for this standard-library module.
/// @internal
extern function recv(s as ptr, buf as bytes, len as int, flags as int) from "ws2_32.dll" returns int
/// Receive into a checked interior byte-buffer range.
/// @internal
extern function _recvPointer(s as ptr, buf as ptr, len as int, flags as int) from "ws2_32.dll" symbol "recv" returns int

/// Provide the sendto operation for this standard-library module.
/// @internal
extern function sendto(s as ptr, buf as bytes, len as int, flags as int, addr as bytes, addrlen as int) from "ws2_32.dll" returns i32
/// Provide the recvfrom operation for this standard-library module.
/// @internal
extern function recvfrom(s as ptr, buf as bytes, len as int, flags as int, addr as bytes, addrlen as bytes) from "ws2_32.dll" returns i32
/// Receive a datagram into a checked interior byte-buffer range.
/// @internal
extern function _recvfromPointer(s as ptr, buf as ptr, len as int, flags as int, addr as bytes, addrlen as bytes) from "ws2_32.dll" symbol "recvfrom" returns i32

/// Provide the shutdown operation for this standard-library module.
/// @internal
extern function shutdown(s as ptr, how as int) from "ws2_32.dll" returns int

/// Updates setsockopt.
/// @internal
extern function setsockopt(s as ptr, level as int, optname as int, optval as bytes, optlen as int) from "ws2_32.dll" returns int
/// Returns getsockopt.
/// @internal
extern function getsockopt(s as ptr, level as int, optname as int, optval as bytes, optlen as bytes) from "ws2_32.dll" returns int

/// Inet_addr parses dotted IPv4; returns address in network byte order (INADDR_NONE=0xFFFFFFFF on error).
/// @internal
extern function inet_addr(addr as cstr) from "ws2_32.dll" returns u32

/// Put a Windows socket into blocking or nonblocking mode.
/// @internal
/// @param s Native socket handle.
/// @param command ioctlsocket command code.
/// @param value Four-byte mode buffer.
/// @returns Zero on success.
extern function _socketMode(s as ptr, command as u32, value as bytes) from "ws2_32.dll" symbol "ioctlsocket" returns i32
/// Read the local socket address on Windows.
/// @internal
/// @param s Native socket handle.
/// @param address Writable sockaddr buffer.
/// @param addressSize Writable sockaddr length buffer.
/// @returns Zero on success.
extern function _getSocketName(s as ptr, address as bytes, addressSize as bytes) from "ws2_32.dll" symbol "getsockname" returns i32
/// Issue a Windows socket control code (WSAIoctl).
/// @internal
/// @param s Native socket handle.
/// @param code Control code.
/// @param input Input buffer.
/// @param inputSize Input byte count.
/// @param output Optional output buffer.
/// @param outputSize Output capacity.
/// @param written Writable transferred byte count.
/// @param overlapped Optional overlapped pointer.
/// @param completion Optional completion routine.
/// @returns Zero on success.
extern function _socketIoctl(s as ptr, code as u32, input as bytes, inputSize as u32, output as ptr, outputSize as u32, written as bytes, overlapped as ptr, completion as ptr) from "ws2_32.dll" symbol "WSAIoctl" returns i32
#else
/// Provide the socket operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function socket(af as int, type as int, protocol as int) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function _darwinsocket(af as int, type as int, protocol as int) from "/usr/lib/libSystem.B.dylib" symbol "socket" returns i32
function socket(af, type, protocol)
  handle = _darwinsocket(af, type, protocol)
  if handle < 0 then return handle end if
  option = bytes(4, 0)
  option[0] = 1
  if setsockopt(handle, SOL_SOCKET, 0x1022, option, 4) != 0 then closesocket(handle); return -1 end if
  return handle
end function
#else
extern function socket(af as int, type as int, protocol as int) from "libc.so.6" returns i32
#endif
#endif
/// Releases or resets closesocket.
/// @internal
#if TARGET_OS == "minux"
extern function closesocket(s as int) from "libc.so.1" symbol "close" returns i32
#else
#if TARGET_OS == "macos"
extern function closesocket(s as int) from "/usr/lib/libSystem.B.dylib" symbol "close" returns i32
#else
extern function closesocket(s as int) from "libc.so.6" symbol "close" returns i32
#endif
#endif
/// Provide the connect operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function connect(s as int, addr as bytes, addrlen as u32) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function connect(s as int, addr as bytes, addrlen as u32) from "/usr/lib/libSystem.B.dylib" returns i32
/// Read the result of a pending TCP connection.
/// @internal
extern function getsockopt(s as int, level as int, optname as int, optval as bytes, optlen as bytes) from "/usr/lib/libSystem.B.dylib" returns i32
#else
extern function connect(s as int, addr as bytes, addrlen as u32) from "libc.so.6" returns i32
/// Read the result of a pending TCP connection.
/// @internal
extern function getsockopt(s as int, level as int, optname as int, optval as bytes, optlen as bytes) from "libc.so.6" returns i32
#endif
#endif
/// Provide the bind operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function bind(s as int, addr as bytes, addrlen as u32) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function bind(s as int, addr as bytes, addrlen as u32) from "/usr/lib/libSystem.B.dylib" returns i32
#else
extern function bind(s as int, addr as bytes, addrlen as u32) from "libc.so.6" returns i32
#endif
#endif
/// Provide the listen operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function listen(s as int, backlog as int) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function listen(s as int, backlog as int) from "/usr/lib/libSystem.B.dylib" returns i32
#else
extern function listen(s as int, backlog as int) from "libc.so.6" returns i32
#endif
#endif
/// Provide the accept operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function accept(s as int, addr as bytes, addrlen as bytes) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function _darwinaccept(s as int, addr as bytes, addrlen as bytes) from "/usr/lib/libSystem.B.dylib" symbol "accept" returns i32
function accept(s, addr, addrlen)
  handle = _darwinaccept(s, addr, addrlen)
  if handle < 0 then return handle end if
  option = bytes(4, 0)
  option[0] = 1
  if setsockopt(handle, SOL_SOCKET, 0x1022, option, 4) != 0 then closesocket(handle); return -1 end if
  return handle
end function
#else
extern function accept(s as int, addr as bytes, addrlen as bytes) from "libc.so.6" returns i32
#endif
#endif
/// Provide the accept no address operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function acceptNoAddress(s as int, addr as ptr, addrlen as ptr) from "libc.so.1" symbol "accept" returns i32
#else
#if TARGET_OS == "macos"
extern function _darwinacceptNoAddress(s as int, addr as ptr, addrlen as ptr) from "/usr/lib/libSystem.B.dylib" symbol "accept" returns i32
function acceptNoAddress(s, addr, addrlen)
  handle = _darwinacceptNoAddress(s, addr, addrlen)
  if handle < 0 then return handle end if
  option = bytes(4, 0)
  option[0] = 1
  if setsockopt(handle, SOL_SOCKET, 0x1022, option, 4) != 0 then closesocket(handle); return -1 end if
  return handle
end function
#else
extern function acceptNoAddress(s as int, addr as ptr, addrlen as ptr) from "libc.so.6" symbol "accept" returns i32
#endif
#endif
/// Provide the send operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function send(s as int, buf as bytes, len as u64, flags as int) from "libc.so.1" returns i64
#else
#if TARGET_OS == "macos"
extern function send(s as int, buf as bytes, len as u64, flags as int) from "/usr/lib/libSystem.B.dylib" returns i64
#else
extern function send(s as int, buf as bytes, len as u64, flags as int) from "libc.so.6" returns i64
#endif
#endif
/// Send a checked interior byte-buffer range without allocating a slice.
/// @internal
#if TARGET_OS == "minux"
extern function _sendPointer(s as int, buf as ptr, len as u64, flags as int) from "libc.so.1" symbol "send" returns i64
#else
#if TARGET_OS == "macos"
extern function _sendPointer(s as int, buf as ptr, len as u64, flags as int) from "/usr/lib/libSystem.B.dylib" symbol "send" returns i64
#else
extern function _sendPointer(s as int, buf as ptr, len as u64, flags as int) from "libc.so.6" symbol "send" returns i64
#endif
#endif
/// Provide the recv operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function recv(s as int, buf as bytes, len as u64, flags as int) from "libc.so.1" returns i64
#else
#if TARGET_OS == "macos"
extern function recv(s as int, buf as bytes, len as u64, flags as int) from "/usr/lib/libSystem.B.dylib" returns i64
#else
extern function recv(s as int, buf as bytes, len as u64, flags as int) from "libc.so.6" returns i64
#endif
#endif
/// Receive into a checked interior byte-buffer range.
/// @internal
#if TARGET_OS == "minux"
extern function _recvPointer(s as int, buf as ptr, len as u64, flags as int) from "libc.so.1" symbol "recv" returns i64
#else
#if TARGET_OS == "macos"
extern function _recvPointer(s as int, buf as ptr, len as u64, flags as int) from "/usr/lib/libSystem.B.dylib" symbol "recv" returns i64
#else
extern function _recvPointer(s as int, buf as ptr, len as u64, flags as int) from "libc.so.6" symbol "recv" returns i64
#endif
#endif
/// Provide the sendto operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function sendto(s as int, buf as bytes, len as u64, flags as int, addr as bytes, addrlen as u32) from "libc.so.1" returns i64
#else
#if TARGET_OS == "macos"
extern function sendto(s as int, buf as bytes, len as u64, flags as int, addr as bytes, addrlen as u32) from "/usr/lib/libSystem.B.dylib" returns i64
#else
extern function sendto(s as int, buf as bytes, len as u64, flags as int, addr as bytes, addrlen as u32) from "libc.so.6" returns i64
#endif
#endif
/// Provide the recvfrom operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function recvfrom(s as int, buf as bytes, len as u64, flags as int, addr as bytes, addrlen as bytes) from "libc.so.1" returns i64
#else
#if TARGET_OS == "macos"
extern function recvfrom(s as int, buf as bytes, len as u64, flags as int, addr as bytes, addrlen as bytes) from "/usr/lib/libSystem.B.dylib" returns i64
#else
extern function recvfrom(s as int, buf as bytes, len as u64, flags as int, addr as bytes, addrlen as bytes) from "libc.so.6" returns i64
#endif
#endif
/// Receive a datagram into a checked interior byte-buffer range.
/// @internal
#if TARGET_OS == "minux"
extern function _recvfromPointer(s as int, buf as ptr, len as u64, flags as int, addr as bytes, addrlen as bytes) from "libc.so.1" symbol "recvfrom" returns i64
#else
#if TARGET_OS == "macos"
extern function _recvfromPointer(s as int, buf as ptr, len as u64, flags as int, addr as bytes, addrlen as bytes) from "/usr/lib/libSystem.B.dylib" symbol "recvfrom" returns i64
#else
extern function _recvfromPointer(s as int, buf as ptr, len as u64, flags as int, addr as bytes, addrlen as bytes) from "libc.so.6" symbol "recvfrom" returns i64
#endif
#endif
/// Provide the shutdown operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function shutdown(s as int, how as int) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function shutdown(s as int, how as int) from "/usr/lib/libSystem.B.dylib" returns i32
#else
extern function shutdown(s as int, how as int) from "libc.so.6" returns i32
#endif
#endif
/// Updates setsockopt.
/// @internal
#if TARGET_OS == "minux"
extern function setsockopt(s as int, level as int, optname as int, optval as bytes, optlen as u32) from "libc.so.1" returns i32
#else
#if TARGET_OS == "macos"
extern function setsockopt(s as int, level as int, optname as int, optval as bytes, optlen as u32) from "/usr/lib/libSystem.B.dylib" returns i32
#else
extern function setsockopt(s as int, level as int, optname as int, optval as bytes, optlen as u32) from "libc.so.6" returns i32
#endif
#endif
/// Provide the inet addr operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function inet_addr(addr as cstr) from "libc.so.1" returns u32
#else
#if TARGET_OS == "macos"
extern function inet_addr(addr as cstr) from "/usr/lib/libSystem.B.dylib" returns u32
#else
extern function inet_addr(addr as cstr) from "libc.so.6" returns u32
#endif
#endif
/// Provide the errno location operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _errnoLocation() from "libminilang_minux.so" symbol "mlc_errno_location" returns ptr
#else
#if TARGET_OS == "macos"
extern function _errnoLocation() from "/usr/lib/libSystem.B.dylib" symbol "__error" returns ptr
#else
extern function _errnoLocation() from "libc.so.6" symbol "__errno_location" returns ptr
#endif
#endif
/// Provide the copy errno operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _copyErrno(destination as bytes, source as ptr, count as u64) from "libc.so.1" symbol "memcpy" returns ptr
#else
#if TARGET_OS == "macos"
extern function _copyErrno(destination as bytes, source as ptr, count as u64) from "/usr/lib/libSystem.B.dylib" symbol "memcpy" returns ptr
#else
extern function _copyErrno(destination as bytes, source as ptr, count as u64) from "libc.so.6" symbol "memcpy" returns ptr
#endif
#endif
#endif

// ---------------------------
// Internal state
// ---------------------------

// init() and cleanup() serialize this process-wide Winsock ownership flag on
// the same recursive monitor. Ordinary socket operations may call init()
// concurrently, but applications must not call cleanup() while sockets remain
// in use.
_wsaReady = false

/// In the native backend, extern return type `ptr` is represented as a MiniLang int (TAG_INT). Therefore socket handles appear as type "int" to MiniLang. We accept both "int" and "ptr" here to keep the API stable.
/// @internal
function _isSockHandle(x)
  t = typeof(x)
  return t == "int" or t == "ptr"
end function

/// Initializes the platform socket layer. Safe to call multiple times.
function synchronized init()
#if TARGET_OS == "windows"
  if _wsaReady == true then
    return true
  end if

  // NOTE: Imported modules require global initializers to be constexpr.
  // WSADATA is only needed during WSAStartup, so we allocate it locally.
  wsaBuf = bytes(512, 0)

  rc = WSAStartup(WSA_VERSION_2_2, wsaBuf)
  if rc != 0 then
    _wsaReady = false
    return false
  end if

  _wsaReady = true
  return true
#else
  _wsaReady = true
  return true
#endif
end function

/// Cleans up the platform socket layer.
function synchronized cleanup()
#if TARGET_OS == "windows"
  if _wsaReady == false then
    return true
  end if

  rc = WSACleanup()
  if rc != 0 then
    return false
  end if

  _wsaReady = false
  return true
#else
  _wsaReady = false
  return true
#endif
end function

/// Returns the last platform socket error code.
function lastError()
#if TARGET_OS == "windows"
  return WSAGetLastError()
#else
  location = _errnoLocation()
  if location == 0 then return 0 end if
  buffer = bytes(4, 0)
  _copyErrno(buffer, location, 4)
  return buffer[0] | (buffer[1] << 8) | (buffer[2] << 16) | (buffer[3] << 24)
#endif
end function

// ---------------------------
// sockaddr helpers (IPv4)
// ---------------------------

#if TARGET_OS == "linux"
extern function _getSocketName(s as i32, address as bytes, addressSize as bytes) from "libc.so.6" symbol "getsockname" returns i32
extern function _socketFlags(s as i32, command as i32, value as i32) from "libc.so.6" symbol "fcntl" returns i32
#endif
#if TARGET_OS == "minux"
extern function _getSocketName(s as i32, address as bytes, addressSize as bytes) from "libc.so.1" symbol "getsockname" returns i32
#endif
#if TARGET_OS == "macos"
extern function _getSocketName(s as i32, address as bytes, addressSize as bytes) from "/usr/lib/libSystem.B.dylib" symbol "getsockname" returns i32
extern function _socketFlags(s as i32, command as i32, value as i32) from "/usr/lib/libSystem.B.dylib" symbol "fcntl" returns i32
#endif

/// Parse a dotted IPv4 address into four bytes in network order.
/// @param address Dotted IPv4 text.
function parseIPv4(address)
  if typeof(address) != "string" then return _netErr("parseIPv4: expected a string") end if
  fields = strings.split(address, ".")
  if len(fields) != 4 then return _netErr("parseIPv4: expected four IPv4 octets") end if
  result = bytes(4)
  i = 0
  while i < 4
    field = bytes(fields[i])
    if len(field) == 0 then return _netErr("parseIPv4: empty IPv4 octet") end if
    value = 0
    for each digit in field
      if digit < 48 or digit > 57 then return _netErr("parseIPv4: invalid IPv4 digit") end if
      value = value * 10 + digit - 48
      if value > 255 then return _netErr("parseIPv4: IPv4 octet out of range") end if
    end for
    result[i] = value
    i = i + 1
  end while
  return result
end function

/// Format four IPv4 bytes as a dotted address.
/// @param address Four bytes in network order.
function formatIPv4(address)
  if typeof(address) != "bytes" or len(address) != 4 then return _netErr("formatIPv4: expected four IPv4 bytes") end if
  return address[0] + "." + address[1] + "." + address[2] + "." + address[3]
end function

/// Return the first IPv4 address for a host as four bytes.
/// Name resolution uses the host system resolver, and may block.
/// @param host Host name or dotted IPv4 address.
function resolveIPv4(host)
  if typeof(host) != "string" or host == "" or octets.indexOf(bytes(host), bytes(1), 0) >= 0 then
    return _netErr("resolveIPv4: invalid host")
  end if
  literal = try(parseIPv4(host))
  if typeof(literal) != "error" then return literal end if
#if TARGET_OS != "minux"
  if not init() then return _netErr("resolveIPv4: net.init failed") end if
  result = lookup.resolve(host)
  if typeof(result) == "bytes" then return result end if
#endif
  return _netErr("resolveIPv4: could not resolve IPv4 host " + host)
end function

/// A local IPv4 unicast address and the state and capabilities of its interface.
struct IPv4InterfaceAddress
  address
  isUp
  isLoopback
  supportsMulticast
end struct

/// Enumerate local IPv4 interface addresses on Windows, Linux or macOS.
function ipv4Interfaces()
#if TARGET_OS != "minux"
  interfaces = lookup.interfaces()
  if typeof(interfaces) != "array" then return _netErr("ipv4Interfaces: interface enumeration failed") end if
  i = 0
  while i < len(interfaces)
    entry = interfaces[i]
    interfaces[i] = IPv4InterfaceAddress(entry[0], entry[1], entry[2], entry[3])
    i = i + 1
  end while
  return interfaces
#else
  return _netErr("ipv4Interfaces: interface enumeration is unavailable on this target")
#endif
end function

// ---------------------------
// IPv6 and generic resolution
// ---------------------------

/// Parse IPv6 text into 16 bytes in network order.
///
/// Accepts full and compressed forms ("::", "::1", "2001:db8::1"), an
/// embedded IPv4 tail ("::ffff:192.0.2.1") and an optional zone suffix
/// ("fe80::1%3"). The zone is validated but not retained: the returned
/// bytes carry no zone information. Malformed text returns void.
/// @param text IPv6 address text.
function parseIPv6(text)
  return lookup6.parse(text)
end function

/// Format 16 IPv6 bytes using RFC 5952 rules.
///
/// Groups are lowercase without leading zeros, the longest run of zero
/// groups is compressed once with "::" (a single zero group is never
/// compressed and equal runs prefer the first one), and IPv4-mapped
/// addresses render as "::ffff:a.b.c.d". Deprecated IPv4-compatible
/// addresses keep their hexadecimal group representation. Input that is
/// not 16 bytes returns void.
/// @param address 16 IPv6 bytes in network order.
function formatIPv6(address)
  return lookup6.format(address)
end function

/// Resolve a host name or address literal to address texts.
///
/// Uses the system resolver with AF_UNSPEC and lists IPv6 texts first,
/// then IPv4 dotted texts, without duplicates. Invalid input, a resolver
/// failure or an empty answer returns void. Name resolution may block.
/// @param host Host name or literal address.
function resolve(host)
  if typeof(host) != "string" or host == "" then return end if
#if TARGET_OS != "minux"
  if not init() then return end if
  return lookup6.resolve(host, 0)
#endif
  return
end function

/// Resolve a host name or address literal to IPv6 texts only.
///
/// Uses the system resolver with AF_UNSPEC and removes duplicates. A
/// resolver failure returns void; a successful resolution without any
/// IPv6 record returns an empty list. Name resolution may block.
/// @param host Host name or literal address.
function resolveIPv6(host)
  if typeof(host) != "string" or host == "" then return end if
#if TARGET_OS != "minux"
  if not init() then return end if
  return lookup6.resolve(host, 1)
#endif
  return
end function

/// Wait until at least one listed socket is ready or the timeout expires.
///
/// Uses WSAPoll on Windows and poll(2) on Linux/macOS; MinUX reports void.
/// The result mirrors one entry per input socket as
/// [socket, readable, writable, failed]: readable reports POLLIN,
/// writable reports POLLOUT and failed folds POLLERR, POLLHUP and
/// POLLNVAL into one flag (on Windows the winsock2.h bits
/// POLLRDNORM/POLLRDBAND, POLLWRNORM and POLLERR/POLLHUP/POLLNVAL map
/// onto the same semantics). Invalid arguments or a platform error
/// return void. Sockets are polled for readability and writability only.
/// @param sockets Array of socket handles.
/// @param timeoutMilliseconds Maximum wait in milliseconds (0..2147483647); zero checks once.
function poll(sockets, timeoutMilliseconds)
  if typeof(sockets) != "array" then return end if
  if typeof(timeoutMilliseconds) != "int" or timeoutMilliseconds < 0 or timeoutMilliseconds > MAX_PORTABLE_SOCKET_TIMEOUT_MS then return end if
  i = 0
  while i < len(sockets)
    if not _isSockHandle(sockets[i]) then return end if
    i = i + 1
  end while
  return lookup6.poll(sockets, timeoutMilliseconds)
end function

/// Builds a sockaddr_in (IPv4) for connect/bind.
/// @internal
function _isValidPort(port)
  return typeof(port) == "int" and port >= 0 and port <= 65535
end function

/// Provide the sockaddr in operation for this standard-library module.
/// @internal
function _sockaddrIn(ipv4, port)
  a = bytes(SOCKADDR_IN_SIZE, 0)

  // sin_family (u16) in host order (little endian on supported x64 targets)
#if TARGET_OS == "macos"
  // Darwin sockaddr_in begins with uint8 sin_len, uint8 sin_family.
  a[0] = SOCKADDR_IN_SIZE
  a[1] = AF_INET
#else
  a[0] = AF_INET
  a[1] = 0
#endif

  // sin_port (u16) in network byte order (big endian)
  a[2] =(port >> 8) & 0xFF
  a[3] = port & 0xFF

  // sin_addr (u32) already in network order integer.
  // Store as little-endian bytes so the in-memory bytes become network order.
  a[4] = ipv4 & 0xFF
  a[5] =(ipv4 >> 8) & 0xFF
  a[6] =(ipv4 >> 16) & 0xFF
  a[7] =(ipv4 >> 24) & 0xFF

  // sin_zero[8] already zero.
  return a
end function

/// Parses a dotted IPv4 string (or "localhost") using inet_addr.
/// @internal
function _parseIPv4(host)
  if typeof(host) != "string" then
    return
  end if

  h = host
  if h == "localhost" then
    h = "127.0.0.1"
  end if

  ip = inet_addr(h)

  // inet_addr returns 0xFFFFFFFF for error and also for 255.255.255.255.
  if ip == 0xFFFFFFFF and h != "255.255.255.255" then
    return
  end if

  return ip
end function

/// Converts an IPv4 address stored in sockaddr_in bytes to dotted string.
/// @internal
function _ipv4ToStringFromSockaddr(addr)
  if typeof(addr) != "bytes" then
    return ""
  end if
  if len(addr) < 8 then
    return ""
  end if

  b0 = addr[4]
  b1 = addr[5]
  b2 = addr[6]
  b3 = addr[7]

  return b0 + "." + b1 + "." + b2 + "." + b3
end function

/// Extracts port (host order int) from sockaddr_in bytes.
/// @internal
function _portFromSockaddr(addr)
  if typeof(addr) != "bytes" then
    return 0
  end if
  if len(addr) < 4 then
    return 0
  end if

  // port is stored big-endian in bytes[2..3]
  return addr[2] * 256 + addr[3]
end function

/// Provide the put u32 operation for this standard-library module.
/// @internal
function _putU32(buffer, offset, value)
  buffer[offset] = value & 0xFF
  buffer[offset + 1] = (value >> 8) & 0xFF
  buffer[offset + 2] = (value >> 16) & 0xFF
  buffer[offset + 3] = (value >> 24) & 0xFF
end function

/// Provide the put i64 operation for this standard-library module.
/// @internal
function _putI64(buffer, offset, value)
  i = 0
  while i < 8
    buffer[offset + i] = (value >> (i * 8)) & 0xFF
    i = i + 1
  end while
end function

/// Updates set boolean option.
/// @internal
function _setBooleanOption(sock, level, option, enabled, operation)
  if not _isSockHandle(sock) or typeof(enabled) != "bool" then return _netErr(operation + ": invalid args") end if
  raw = bytes(4, 0)
  if enabled then raw[0] = 1 end if
  if setsockopt(sock, level, option, raw, len(raw)) != 0 then return _netErr(operation + ": setsockopt failed (" + lastError() + ")") end if
  return true
end function

#if TARGET_OS == "windows"
/// Returns get boolean option.
/// @internal
function _getBooleanOption(sock, level, option, operation)
  if not _isSockHandle(sock) then return _netErr(operation + ": invalid socket") end if
  raw = bytes(4, 0)
  rawLength = bytes(4, 0)
  _putU32(rawLength, 0, len(raw))
  if getsockopt(sock, level, option, raw, rawLength) != 0 then return _netErr(operation + ": getsockopt failed (" + lastError() + ")") end if
  return raw[0] != 0
end function
#endif

/// Enable or disable address reuse on an existing socket.
/// @param sock Value supplied for `sock`.
/// @param enabled Value supplied for `enabled`.
function setReuseAddress(sock, enabled)
#if TARGET_OS == "windows"
  // SO_REUSEADDR and SO_EXCLUSIVEADDRUSE are mutually exclusive on Winsock.
  // Explicit reuse therefore opts out of udpBind's exclusive default before
  // applying the caller's requested reuse state.
  if enabled == true then
    exclusive = _setBooleanOption(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, false, "setReuseAddress")
    if typeof(exclusive) == "error" then return exclusive end if
  end if
#endif
  return _setBooleanOption(sock, SOL_SOCKET, SO_REUSEADDR, enabled, "setReuseAddress")
end function

/// Provide the prepare tcp listener operation for this standard-library module.
/// @internal
function _prepareTcpListener(sock, operation)
  // Winsock's SO_REUSEADDR permits unrelated processes to bind the same port
  // and receive each other's traffic. Linux uses the option for prompt restart
  // after TIME_WAIT, while Windows listeners request exclusive ownership.
#if TARGET_OS == "windows"
  return _setBooleanOption(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, true, operation)
#else
#if TARGET_OS == "minux"
  // MinUX binds exclusively by default and currently has no SO_REUSEADDR.
  // An explicit setReuseAddress request still reports the native error.
  return true
#else
  return _setBooleanOption(sock, SOL_SOCKET, SO_REUSEADDR, true, operation)
#endif
#endif
end function

/// Provide the prepare udp bind operation for this standard-library module.
/// @internal
function _prepareUdpBind(sock)
  // Winsock also permits overlapping UDP binds unless exclusive ownership is
  // requested. An explicit setReuseAddress(true) deliberately opts out;
  // Linux keeps the previous caller-controlled UDP behavior.
#if TARGET_OS == "windows"
  reuse = _getBooleanOption(sock, SOL_SOCKET, SO_REUSEADDR, "udpBind: inspect socket")
  if typeof(reuse) == "error" then return reuse end if
  if reuse then return true end if
  return _setBooleanOption(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, true, "udpBind: configure socket")
#else
  return true
#endif
end function

/// Enable or disable TCP keepalive probes.
/// @param sock Value supplied for `sock`.
/// @param enabled Value supplied for `enabled`.
function setKeepAlive(sock, enabled)
  return _setBooleanOption(sock, SOL_SOCKET, SO_KEEPALIVE, enabled, "setKeepAlive")
end function

/// Disable or enable Nagle's algorithm for latency-sensitive protocols.
/// @param sock Value supplied for `sock`.
/// @param enabled Value supplied for `enabled`.
function setNoDelay(sock, enabled)
  return _setBooleanOption(sock, IPPROTO_TCP, TCP_NODELAY, enabled, "setNoDelay")
end function

/// Updates set timeout.
/// @internal
function _setTimeout(sock, option, milliseconds, operation)
  if not _isSockHandle(sock) or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_SOCKET_TIMEOUT_MS then return _netErr(operation + ": invalid args") end if
#if TARGET_OS == "minux"
  // Native libc maps zero to its finite service default, not to infinity.
  if milliseconds == 0 then return _netErr(operation + ": MinUX requires a finite native socket timeout") end if
#endif
#if TARGET_OS == "windows"
  raw = bytes(4, 0)
  _putU32(raw, 0, milliseconds)
#else
  raw = bytes(16, 0)
#if TARGET_OS == "macos"
  _putI64(raw, 0, milliseconds div 1000)
  _putU32(raw, 8, (milliseconds % 1000) * 1000)
#else
  _putI64(raw, 0, milliseconds / 1000)
  _putI64(raw, 8, (milliseconds % 1000) * 1000)
#endif
#endif
  if setsockopt(sock, SOL_SOCKET, option, raw, len(raw)) != 0 then return _netErr(operation + ": setsockopt failed (" + lastError() + ")") end if
  return true
end function

/// Configure the maximum blocking receive duration. Zero restores no timeout.
/// @param sock Value supplied for `sock`.
/// @param milliseconds Maximum duration in milliseconds.
function setReceiveTimeout(sock, milliseconds)
  return _setTimeout(sock, SO_RCVTIMEO, milliseconds, "setReceiveTimeout")
end function

/// Configure the maximum blocking send duration. Zero restores no timeout.
/// @param sock Value supplied for `sock`.
/// @param milliseconds Maximum duration in milliseconds.
function setSendTimeout(sock, milliseconds)
  return _setTimeout(sock, SO_SNDTIMEO, milliseconds, "setSendTimeout")
end function

// ---------------------------
// TCP
// ---------------------------

/// Creates a TCP connection to an IPv4 address (dotted) or "localhost".
/// @param host Value supplied for `host`.
/// @param port Value supplied for `port`.
function tcpConnect(host, port)
  if init() == false then
    return _netErr("net.init failed")
  end if
  if not _isValidPort(port) then
    return _netErr("tcpConnect: port must be int in range 0..65535")
  end if

  ip = _parseIPv4(host)
  if typeof(ip) == "void" then
    return _netErr("tcpConnect: invalid IPv4 host")
  end if

  s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
  if s == INVALID_SOCKET then
    return _netErr("tcpConnect: socket failed (" + lastError() + ")")
  end if

  addr = _sockaddrIn(ip, port)
  rc = connect(s, addr, len(addr))
  if rc != 0 then
    err = lastError()
    closesocket(s)
    return _netErr("tcpConnect: connect failed (" + err + ")")
  end if

  return s
end function

#if TARGET_OS != "minux"
/// Connect one address using a nonblocking socket and an explicit deadline.
/// @internal
function _connectCandidate(text, port, milliseconds)
  ipv4 = _parseIPv4(text)
  address = void
  family = AF_INET
  if typeof(ipv4) == "void" then
    ipv6 = lookup6.parse(text)
    if typeof(ipv6) != "bytes" then return _netErr("invalid TCP address") end if
#if TARGET_OS == "windows"
    family = 23
#elif TARGET_OS == "macos"
    family = 30
#else
    family = 10
#endif
    address = bytes(28, 0)
#if TARGET_OS == "macos"
    address[0] = 28
    address[1] = family
#else
    address[0] = family
#endif
    octets.writeU16BE(address, 2, port)
    copyBytes(address, 8, ipv6, 0, 16)
  else
    address = _sockaddrIn(ipv4, port)
  end if
  socketType = SOCK_STREAM
#if TARGET_OS == "linux"
  socketType = socketType | 0x80000
#endif
  handle = socket(family, socketType, IPPROTO_TCP)
  if handle == INVALID_SOCKET then return _netErr("cannot create TCP socket") end if
  configured = try(setNonBlocking(handle, true))
  if configured != true then
    closesocket(handle)
    return configured
  end if
  if connect(handle, address, len(address)) != 0 then
    code = lastError()
#if TARGET_OS == "windows"
    pending = code == 10035 or code == 10036
    errorOption = 0x1007
#elif TARGET_OS == "macos"
    pending = code == 36 or code == 4
    errorOption = 0x1007
#else
    pending = code == 115 or code == 4
    errorOption = 4
#endif
    if not pending then
      closesocket(handle)
      return _netErr("TCP connect failed (" + code + ")")
    end if
    events = poll([handle], milliseconds)
    value = bytes(4, 0)
    length = bytes([4, 0, 0, 0])
    if typeof(events) != "array" or not events[0][2] or getsockopt(handle, SOL_SOCKET, errorOption, value, length) != 0 or octets.readU32LE(value, 0) != 0 then
      closesocket(handle)
      return _netErr("TCP connection refused or timed out")
    end if
  end if
  configured = try(setNonBlocking(handle, false))
  if configured != true then
    closesocket(handle)
    return configured
  end if
  return handle
end function
#endif

/// Connect to a host name or numeric IPv4/IPv6 address and return a blocking socket.
/// System name resolution precedes the connection timeout.
/// @param host Host name or address.
/// @param port Destination TCP port.
/// @param milliseconds Timeout shared across the resolved addresses.
function tcpConnectHost(host, port, milliseconds)
  if typeof(host) != "string" or host == "" or stringIndexOf(host, decode(bytes([0])), 0) >= 0 or not _isValidPort(port) or typeof(milliseconds) != "int" or milliseconds < 1 or milliseconds > MAX_PORTABLE_SOCKET_TIMEOUT_MS then
    return _netErr("invalid TCP connection arguments")
  end if
#if TARGET_OS == "minux"
  return _netErr("timed TCP connection unavailable on this target")
#else
  if not init() then return _netErr("net.init failed") end if
  addresses = [host]
  if typeof(_parseIPv4(host)) == "void" and typeof(lookup6.parse(host)) != "bytes" then addresses = resolve(host) end if
  if typeof(addresses) != "array" or len(addresses) == 0 then return _netErr("TCP host resolution failed") end if
  start = time.ticks()
  last = void
  for each address in addresses
    remaining = milliseconds - time.elapsed(start, time.ticks())
    if remaining <= 0 then break end if
    result = try(_connectCandidate(address, port, remaining))
    if typeof(result) != "error" then return result end if
    last = result
  end for
  if typeof(last) == "error" then return last end if
  return _netErr("TCP connection timed out")
#endif
end function

/// Creates a TCP listening socket on 0.0.0.0:port.
/// @param port Value supplied for `port`.
/// @param backlog Value supplied for `backlog`.
function tcpListen(port, backlog)
  if init() == false then
    return _netErr("net.init failed")
  end if
  if not _isValidPort(port) then
    return _netErr("tcpListen: port must be int in range 0..65535")
  end if
  if typeof(backlog) != "int" then
    backlog = 16
  end if

  s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
  if s == INVALID_SOCKET then
    return _netErr("tcpListen: socket failed (" + lastError() + ")")
  end if

  configured = _prepareTcpListener(s, "tcpListen: configure listener")
  if typeof(configured) == "error" then closesocket(s); return configured end if

  addr = _sockaddrIn(0, port)
  rc = bind(s, addr, len(addr))
  if rc != 0 then
    err = lastError()
    closesocket(s)
    return _netErr("tcpListen: bind failed (" + err + ")")
  end if

  rc = listen(s, backlog)
  if rc != 0 then
    err = lastError()
    closesocket(s)
    return _netErr("tcpListen: listen failed (" + err + ")")
  end if

  return s
end function

/// Create an IPv4 listener bound to an explicit dotted address.
/// @param host Value supplied for `host`.
/// @param port Value supplied for `port`.
/// @param backlog Value supplied for `backlog`.
function tcpListenAddress(host, port, backlog)
  if init() == false then return _netErr("net.init failed") end if
  if not _isValidPort(port) then return _netErr("tcpListenAddress: port must be int in range 0..65535") end if
  if typeof(backlog) != "int" then backlog = 16 end if
  ip = _parseIPv4(host)
  if typeof(ip) == "void" then return _netErr("tcpListenAddress: invalid IPv4 host") end if
  server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
  if server == INVALID_SOCKET then return _netErr("tcpListenAddress: socket failed (" + lastError() + ")") end if
  configured = _prepareTcpListener(server, "tcpListenAddress: configure listener")
  if typeof(configured) == "error" then closesocket(server); return configured end if
  address = _sockaddrIn(ip, port)
  if bind(server, address, len(address)) != 0 then
    code = lastError()
    closesocket(server)
    return _netErr("tcpListenAddress: bind failed (" + code + ")")
  end if
  if listen(server, backlog) != 0 then
    code = lastError()
    closesocket(server)
    return _netErr("tcpListenAddress: listen failed (" + code + ")")
  end if
  return server
end function

/// Accepts a client connection on a listening socket.
/// @param serverSocket Value supplied for `serverSocket`.
function tcpAccept(serverSocket)
  if not _isSockHandle(serverSocket) then
    return _netErr("tcpAccept: serverSocket must be ptr")
  end if

  // Ignore peer address for this simple wrapper.
  c = acceptNoAddress(serverSocket, 0, 0)
  if c == INVALID_SOCKET then
    return _netErr("tcpAccept: accept failed (" + lastError() + ")")
  end if

  return c
end function

/// Accepts a client connection and returns peer info.
/// @param serverSocket Value supplied for `serverSocket`.
function tcpAcceptPeer(serverSocket)
  if not _isSockHandle(serverSocket) then
    return _netErr("tcpAcceptPeer: serverSocket must be ptr")
  end if

  addr = bytes(SOCKADDR_IN_SIZE, 0)
  addrLen = bytes(4, 0)
  // addrLen = 16 (little endian)
  addrLen[0] = SOCKADDR_IN_SIZE
  addrLen[1] = 0
  addrLen[2] = 0
  addrLen[3] = 0

  c = accept(serverSocket, addr, addrLen)
  if c == INVALID_SOCKET then
    return _netErr("tcpAcceptPeer: accept failed (" + lastError() + ")")
  end if

  ipStr = _ipv4ToStringFromSockaddr(addr)
  port = _portFromSockaddr(addr)

  return [c, ipStr, port]
end function

/// Sends all bytes on a TCP socket (loops until everything is sent).
/// @param sock Value supplied for `sock`.
/// @param data Data to process.
function tcpSendAll(sock, data)
  if not _isSockHandle(sock) then
    return _netErr("tcpSendAll: invalid socket handle")
  end if

  // Convenience: allow sending UTF-8 text directly.
  if typeof(data) == "string" then
    data = bytes(data)
  end if

  if typeof(data) != "bytes" then
    return _netErr("tcpSendAll: data must be bytes or string")
  end if

  total = 0
  n = len(data)
  if n == 0 then
    return 0
  end if

  // The source remains rooted while send() reads its checked interior range.
  while total < n
    remaining = n - total
    if remaining > MAX_SOCKET_IO_COUNT then remaining = MAX_SOCKET_IO_COUNT end if
    sent = _sendPointer(sock, nativeBytesPtr(data) + total, remaining, 0)
    if sent == SOCKET_ERROR then
      return _netErr("tcpSendAll: send failed (" + lastError() + ")")
    end if
    if sent <= 0 or sent > remaining then return _netErr("tcpSendAll: send made no progress") end if
    total = total + sent
  end while

  return total
end function

/// Receive into a caller-owned byte buffer without allocating or copying.
/// @param sock Connected TCP socket.
/// @param destination Byte buffer to fill.
/// @param destinationOffset First destination byte to overwrite.
/// @param count Maximum bytes to receive; zero returns immediately.
function tcpRecvInto(sock, destination, destinationOffset, count)
  if not _isSockHandle(sock) then return _netErr("tcpRecvInto: invalid socket handle") end if
  valid = _validReceiveRange(destination, destinationOffset, count, "tcpRecvInto")
  if typeof(valid) == "error" then return valid end if
  if count == 0 then return 0 end if
  got = _recvPointer(sock, nativeBytesPtr(destination) + destinationOffset, count, 0)
  if got == SOCKET_ERROR then return _netErr("tcpRecvInto: recv failed (" + lastError() + ")") end if
  return got
end function

/// Validate a native receive range before taking an interior pointer.
/// @internal
function _validReceiveRange(buffer, offset, count, operation)
  if typeof(buffer) != "bytes" then return _netErr(operation + ": destination must be bytes") end if
  if typeof(offset) != "int" or typeof(count) != "int" or offset < 0 or count < 0 or offset > len(buffer) or count > len(buffer) - offset or count > MAX_SOCKET_IO_COUNT then
    return _netErr(operation + ": destination range is invalid")
  end if
  return true
end function

/// Receives up to maxBytes from a TCP socket.
/// @param sock Value supplied for `sock`.
/// @param maxBytes Value supplied for `maxBytes`.
function tcpRecv(sock, maxBytes)
  if not _isSockHandle(sock) then
    return _netErr("tcpRecv: invalid socket handle")
  end if
  if typeof(maxBytes) != "int" then
    return _netErr("tcpRecv: maxBytes must be int")
  end if
  if maxBytes <= 0 then
    return bytes(0)
  end if

  if maxBytes > MAX_SOCKET_IO_COUNT then return _netErr("tcpRecv: maxBytes is too large") end if
  buf = bytes(maxBytes)
  got = recv(sock, buf, maxBytes, 0)

  if got == 0 then
    // graceful close
    return bytes(0)
  end if

  if got == SOCKET_ERROR then
    return _netErr("tcpRecv: recv failed (" + lastError() + ")")
  end if

  if got == maxBytes then return buf end if
  return slice(buf, 0, got)
end function

/// Shuts down a TCP socket (best-effort).
/// @param sock Value supplied for `sock`.
/// @param how Value supplied for `how`.
function tcpShutdown(sock, how)
  if not _isSockHandle(sock) then
    return false
  end if
  if typeof(how) != "int" then
    how = SD_BOTH
  end if

  rc = shutdown(sock, how)
  return rc == 0
end function

/// Closes a socket handle.
/// @param sock Value supplied for `sock`.
function close(sock)
  if not _isSockHandle(sock) then
    return false
  end if
  rc = closesocket(sock)
  return rc == 0
end function

// ---------------------------
// UDP
// ---------------------------

/// Opens a UDP socket.
function udpOpen()
  if init() == false then
    return _netErr("net.init failed")
  end if

  s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
  if s == INVALID_SOCKET then
    return _netErr("udpOpen: socket failed (" + lastError() + ")")
  end if

  return s
end function

/// Binds a UDP socket to 0.0.0.0:port.
/// @param sock Value supplied for `sock`.
/// @param port Value supplied for `port`.
function udpBind(sock, port)
  return _udpBind(sock, 0, port)
end function

/// Bind a UDP socket to a specific dotted IPv4 address and port (0 selects a free port).
/// @param sock Bound UDP socket handle.
/// @param host Dotted IPv4 address.
/// @param port Local port or zero.
function udpBindAddress(sock, host, port)
  address = try(parseIPv4(host))
  if typeof(address) == "error" then return address end if
  return _udpBind(sock, octets.readU32LE(address, 0), port)
end function

/// @internal
function _udpBind(sock, ipv4, port)
  if not _isSockHandle(sock) then
    return _netErr("udpBind: invalid socket handle")
  end if
  if not _isValidPort(port) then
    return _netErr("udpBind: port must be int in range 0..65535")
  end if

  configured = _prepareUdpBind(sock)
  if typeof(configured) == "error" then return configured end if

  addr = _sockaddrIn(ipv4, port)
  rc = bind(sock, addr, len(addr))
  if rc != 0 then
    return _netErr("udpBind: bind failed (" + lastError() + ")")
  end if

  return true
end function

/// Return the bound local IPv4 port of a socket, or an error.
/// @param sock Bound UDP socket handle.
function localPort(sock)
  if not _isSockHandle(sock) then return _netErr("localPort: invalid socket handle") end if
  address = bytes(SOCKADDR_IN_SIZE)
  size = bytes(4)
  _putU32(size, 0, len(address))
  if _getSocketName(sock, address, size) != 0 then return _netErr("localPort: getsockname failed (" + lastError() + ")") end if
#if TARGET_OS == "macos"
  if address[0] != SOCKADDR_IN_SIZE or address[1] != AF_INET then return _netErr("localPort: expected an IPv4 socket") end if
#else
  if address[0] != AF_INET or address[1] != 0 then return _netErr("localPort: expected an IPv4 socket") end if
#endif
  return _portFromSockaddr(address)
end function

/// Enable or disable UDP broadcast.
/// @param sock Bound UDP socket handle.
/// @param enabled True to allow broadcast datagrams.
function setBroadcast(sock, enabled)
#if TARGET_OS == "windows" or TARGET_OS == "macos"
  return _setBooleanOption(sock, SOL_SOCKET, 0x20, enabled, "setBroadcast")
#else
  return _setBooleanOption(sock, SOL_SOCKET, 6, enabled, "setBroadcast")
#endif
end function

/// Restrict packets to directly connected networks on Windows, Linux or macOS.
/// @param sock Bound UDP socket handle.
/// @param enabled True to bypass routing.
function setDontRoute(sock, enabled)
#if TARGET_OS == "windows" or TARGET_OS == "macos"
  return _setBooleanOption(sock, SOL_SOCKET, 0x10, enabled, "setDontRoute")
#else
#if TARGET_OS == "linux"
  return _setBooleanOption(sock, SOL_SOCKET, 5, enabled, "setDontRoute")
#else
  return _netErr("setDontRoute: unavailable on this target")
#endif
#endif
end function

/// Set the IPv4 packet time-to-live (1..255) on Windows, Linux or macOS.
/// @param sock Bound UDP socket handle.
/// @param ttl Requested time-to-live.
function setIPv4Ttl(sock, ttl)
  if not _isSockHandle(sock) or typeof(ttl) != "int" or ttl < 1 or ttl > 255 then
    return _netErr("setIPv4Ttl: expected a socket and TTL in range 1..255")
  end if
#if TARGET_OS == "minux"
  return _netErr("setIPv4Ttl: unavailable on this target")
#else
  raw = bytes(4)
  _putU32(raw, 0, ttl)
#if TARGET_OS == "windows" or TARGET_OS == "macos"
  option = 4 // IP_TTL
#else
  option = 2
#endif
  if setsockopt(sock, 0, option, raw, len(raw)) != 0 then return _netErr("setIPv4Ttl: setsockopt failed (" + lastError() + ")") end if
  return true
#endif
end function

/// Enable or disable nonblocking socket I/O on Windows, Linux or macOS.
/// @param sock Bound UDP socket handle.
/// @param enabled True for nonblocking mode.
function setNonBlocking(sock, enabled)
  if not _isSockHandle(sock) or typeof(enabled) != "bool" then return _netErr("setNonBlocking: invalid args") end if
#if TARGET_OS == "windows"
  raw = bytes(4)
  if enabled then raw[0] = 1 end if
  if _socketMode(sock, 0x8004667E, raw) != 0 then return _netErr("setNonBlocking: ioctlsocket failed (" + lastError() + ")") end if
  return true
#else
#if TARGET_OS == "linux"
  flags = _socketFlags(sock, 3, 0) // F_GETFL
  if flags < 0 then return _netErr("setNonBlocking: fcntl failed (" + lastError() + ")") end if
  flags = flags & ~0x800 // O_NONBLOCK
  if enabled then flags = flags | 0x800 end if
  if _socketFlags(sock, 4, flags) < 0 then return _netErr("setNonBlocking: fcntl failed (" + lastError() + ")") end if
  return true
#elif TARGET_OS == "macos"
  flags = _socketFlags(sock, 3, 0) // F_GETFL
  if flags < 0 then return _netErr("setNonBlocking: fcntl failed (" + lastError() + ")") end if
  flags = flags & ~4 // O_NONBLOCK
  if enabled then flags = flags | 4 end if
  if _socketFlags(sock, 4, flags) < 0 then return _netErr("setNonBlocking: fcntl failed (" + lastError() + ")") end if
  return true
#else
  return _netErr("setNonBlocking: unavailable on this target")
#endif
#endif
end function

/// Control whether Windows UDP receives report ICMP port-unreachable messages.
/// @param sock Bound UDP socket handle.
/// @param enabled True to report ICMP port-unreachable.
function setUdpPortUnreachableReporting(sock, enabled)
#if TARGET_OS == "windows"
  if not _isSockHandle(sock) or typeof(enabled) != "bool" then return _netErr("setUdpPortUnreachableReporting: invalid args") end if
  input = bytes(4)
  if enabled then input[0] = 1 end if
  written = bytes(4)
  // SIO_UDP_CONNRESET
  if _socketIoctl(sock, 0x9800000C, input, len(input), 0, 0, written, 0, 0) != 0 then
    return _netErr("setUdpPortUnreachableReporting: WSAIoctl failed (" + lastError() + ")")
  end if
  return true
#else
  return _netErr("setUdpPortUnreachableReporting: unavailable on this target")
#endif
end function

/// Sends a UDP datagram to an IPv4 host.
/// @param sock Value supplied for `sock`.
/// @param host Value supplied for `host`.
/// @param port Value supplied for `port`.
/// @param data Data to process.
function udpSendTo(sock, host, port, data)
  if not _isSockHandle(sock) then
    return _netErr("udpSendTo: invalid socket handle")
  end if
  if not _isValidPort(port) then
    return _netErr("udpSendTo: port must be int in range 0..65535")
  end if
  // Convenience: allow sending UTF-8 text directly.
  if typeof(data) == "string" then
    data = bytes(data)
  end if

  if typeof(data) != "bytes" then
    return _netErr("udpSendTo: data must be bytes or string")
  end if

  ip = _parseIPv4(host)
  if typeof(ip) == "void" then
    return _netErr("udpSendTo: invalid IPv4 host")
  end if

  addr = _sockaddrIn(ip, port)
  sent = sendto(sock, data, len(data), 0, addr, len(addr))
  if sent < 0 then
    return _netErr("udpSendTo: sendto failed (" + lastError() + ")")
  end if

  return sent
end function

/// Receive a UDP datagram into a caller-owned byte buffer.
/// Returns [receivedCount, peerIp, peerPort].
/// @param sock Bound UDP socket.
/// @param destination Byte buffer to fill.
/// @param destinationOffset First destination byte to overwrite.
/// @param count Maximum datagram bytes to receive.
function udpRecvFromInto(sock, destination, destinationOffset, count)
  return _udpRecvFromInto(sock, destination, destinationOffset, count, false)
end function

/// Receive from a socket configured with setNonBlocking(true).
/// Returns [receivedCount, peerIp, peerPort], void when the queue is empty, or an error.
/// @param sock Bound UDP socket handle.
/// @param destination Byte buffer to fill.
/// @param destinationOffset First destination byte to overwrite.
/// @param count Maximum datagram bytes to receive.
function udpTryRecvFromInto(sock, destination, destinationOffset, count)
  return _udpRecvFromInto(sock, destination, destinationOffset, count, true)
end function

/// @internal
function _udpRecvFromInto(sock, destination, destinationOffset, count, allowWouldBlock)
  if not _isSockHandle(sock) then return _netErr("udpRecvFromInto: invalid socket handle") end if
  valid = _validReceiveRange(destination, destinationOffset, count, "udpRecvFromInto")
  if typeof(valid) == "error" then return valid end if
  if count == 0 then return [0, "", 0] end if
  addr = bytes(SOCKADDR_IN_SIZE, 0)
  addrLen = bytes(4, 0)
  addrLen[0] = SOCKADDR_IN_SIZE
  got = _recvfromPointer(sock, nativeBytesPtr(destination) + destinationOffset, count, 0, addr, addrLen)
  if got < 0 or got > count then
    status = lastError()
#if TARGET_OS == "windows"
    if allowWouldBlock and status == 10035 then return end if
#else
    if allowWouldBlock and status == 11 then return end if
#endif
    return _netErr("udpRecvFromInto: recvfrom failed (" + status + ")")
  end if
  return [got, _ipv4ToStringFromSockaddr(addr), _portFromSockaddr(addr)]
end function

/// Receives a UDP datagram.
/// @param sock Value supplied for `sock`.
/// @param maxBytes Value supplied for `maxBytes`.
function udpRecvFrom(sock, maxBytes)
  if not _isSockHandle(sock) then
    return _netErr("udpRecvFrom: invalid socket handle")
  end if
  if typeof(maxBytes) != "int" then
    return _netErr("udpRecvFrom: maxBytes must be int")
  end if
  if maxBytes <= 0 then
    return [bytes(0), "", 0]
  end if

  if maxBytes > MAX_SOCKET_IO_COUNT then return _netErr("udpRecvFrom: maxBytes is too large") end if
  buf = bytes(maxBytes)
  addr = bytes(SOCKADDR_IN_SIZE, 0)
  addrLen = bytes(4, 0)
  addrLen[0] = SOCKADDR_IN_SIZE
  got = recvfrom(sock, buf, maxBytes, 0, addr, addrLen)
  if got < 0 or got > maxBytes then return _netErr("udpRecvFrom: recvfrom failed (" + lastError() + ")") end if
  payload = buf
  if got != maxBytes then payload = slice(buf, 0, got) end if
  return [payload, _ipv4ToStringFromSockaddr(addr), _portFromSockaddr(addr)]
end function

// The resource-owning API below delegates to the established socket helpers.
// Raw handles remain available for FFI and existing callers. A wrapper owns
// its handle; rawHandle() only lends it until close().

/// Owned TCP connection with explicit, idempotent close.
struct TcpConnection
  /// Native socket owned by this connection.
  handle
  /// Whether the socket was closed through this wrapper.
  closed

  /// Connect to an IPv4 host and take ownership of the returned socket.
  /// @param host Dotted IPv4 address or localhost.
  /// @param port Remote TCP port.
  static function connect(host, port)
    socket = try(std.net.tcpConnect(host, port))
    if typeof(socket) == "error" then return socket end if
    return TcpConnection(socket, false)
  end function

  /// Borrow the native handle for a call such as tls.connect().
  /// The caller must not close this borrowed handle separately.
  function rawHandle()
    if this.closed then return _netErr("TcpConnection is closed") end if
    return this.handle
  end function

  /// Send the complete byte buffer or return an error.
  /// @param data Bytes or UTF-8 text to send.
  function sendAll(data)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.tcpSendAll(this.handle, data)
  end function

  /// Receive at most maxBytes into a newly allocated buffer.
  /// @param maxBytes Maximum bytes to receive.
  function receive(maxBytes)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.tcpRecv(this.handle, maxBytes)
  end function

  /// Receive into a caller-owned buffer without copying.
  /// @param destination Destination byte buffer.
  /// @param destinationOffset First byte to overwrite.
  /// @param count Maximum bytes to receive.
  function receiveInto(destination, destinationOffset, count)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.tcpRecvInto(this.handle, destination, destinationOffset, count)
  end function

  /// Set the receive timeout in milliseconds.
  /// @param milliseconds Maximum wait time.
  function setReceiveTimeout(milliseconds)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.setReceiveTimeout(this.handle, milliseconds)
  end function

  /// Set the send timeout in milliseconds.
  /// @param milliseconds Maximum wait time.
  function setSendTimeout(milliseconds)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.setSendTimeout(this.handle, milliseconds)
  end function

  /// Enable or disable Nagle's algorithm bypass.
  /// @param enabled Whether TCP_NODELAY is active.
  function setNoDelay(enabled)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.setNoDelay(this.handle, enabled)
  end function

  /// Enable or disable TCP keepalive.
  /// @param enabled Whether keepalive is active.
  function setKeepAlive(enabled)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.setKeepAlive(this.handle, enabled)
  end function

  /// Shut down the selected connection direction.
  /// @param how One of SD_RECEIVE, SD_SEND or SD_BOTH.
  function shutdown(how)
    if this.closed then return _netErr("TcpConnection is closed") end if
    return std.net.tcpShutdown(this.handle, how)
  end function

  /// Close the socket once; repeat calls return true.
  function close()
    if this.closed then return true end if
    if not std.net.close(this.handle) then return _netErr("TcpConnection close failed") end if
    this.handle = INVALID_SOCKET
    this.closed = true
    return true
  end function

  /// Report the TCP connection's closed state.
  function isClosed()
    return this.closed
  end function
end struct

/// Owned TCP listener that creates owned accepted connections.
struct TcpListener
  /// Native listening socket.
  handle
  /// Whether the listening socket was closed.
  closed

  /// Listen on all IPv4 addresses.
  /// @param port Local port; zero asks the OS to choose one.
  /// @param backlog Pending connection limit.
  static function listen(port, backlog)
    socket = try(std.net.tcpListen(port, backlog))
    if typeof(socket) == "error" then return socket end if
    return TcpListener(socket, false)
  end function

  /// Listen on a specific IPv4 address.
  /// @param host Dotted local IPv4 address.
  /// @param port Local port.
  /// @param backlog Pending connection limit.
  static function listenAddress(host, port, backlog)
    socket = try(std.net.tcpListenAddress(host, port, backlog))
    if typeof(socket) == "error" then return socket end if
    return TcpListener(socket, false)
  end function

  /// Borrow the listening handle without transferring ownership.
  function rawHandle()
    if this.closed then return _netErr("TcpListener is closed") end if
    return this.handle
  end function

  /// Accept one connection and transfer ownership to its wrapper.
  function accept()
    if this.closed then return _netErr("TcpListener is closed") end if
    socket = try(std.net.tcpAccept(this.handle))
    if typeof(socket) == "error" then return socket end if
    return TcpConnection(socket, false)
  end function

  /// Return [connection, peerIp, peerPort].
  function acceptPeer()
    if this.closed then return _netErr("TcpListener is closed") end if
    peer = try(std.net.tcpAcceptPeer(this.handle))
    if typeof(peer) == "error" then return peer end if
    return [TcpConnection(peer[0], false), peer[1], peer[2]]
  end function

  /// Close the listening socket once; repeat calls return true.
  function close()
    if this.closed then return true end if
    if not std.net.close(this.handle) then return _netErr("TcpListener close failed") end if
    this.handle = INVALID_SOCKET
    this.closed = true
    return true
  end function

  /// Report the listening socket's closed state.
  function isClosed()
    return this.closed
  end function
end struct

/// Owned UDP socket for datagram sends and receives.
struct UdpSocket
  /// Native datagram socket.
  handle
  /// Whether the socket was closed.
  closed

  /// Create an unbound IPv4 datagram socket.
  static function open()
    socket = try(std.net.udpOpen())
    if typeof(socket) == "error" then return socket end if
    return UdpSocket(socket, false)
  end function

  /// Bind to all local IPv4 addresses on the selected port.
  /// @param port Local UDP port; zero asks the OS to choose one.
  function bind(port)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.udpBind(this.handle, port)
  end function

  /// Set the datagram receive timeout in milliseconds.
  /// @param milliseconds Maximum wait time.
  function setReceiveTimeout(milliseconds)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setReceiveTimeout(this.handle, milliseconds)
  end function

  /// Set the datagram send timeout in milliseconds.
  /// @param milliseconds Maximum wait time.
  function setSendTimeout(milliseconds)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setSendTimeout(this.handle, milliseconds)
  end function

  /// Send one datagram to an IPv4 peer.
  /// @param host Dotted IPv4 address or localhost.
  /// @param port Destination port.
  /// @param data Bytes or UTF-8 text to send.
  function sendTo(host, port, data)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.udpSendTo(this.handle, host, port, data)
  end function

  /// Receive [bytes, peerIp, peerPort].
  /// @param maxBytes Maximum datagram size.
  function receiveFrom(maxBytes)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.udpRecvFrom(this.handle, maxBytes)
  end function

  /// Receive into an existing buffer and return [count, peerIp, peerPort].
  /// @param destination Destination byte buffer.
  /// @param destinationOffset First byte to overwrite.
  /// @param count Maximum bytes to receive.
  function receiveFromInto(destination, destinationOffset, count)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.udpRecvFromInto(this.handle, destination, destinationOffset, count)
  end function

  /// Bind to a dotted IPv4 interface address and port.
  /// @param host Dotted IPv4 address.
  /// @param port Local port or zero.
  function bindAddress(host, port)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return udpBindAddress(this.handle, host, port)
  end function

  /// Return the bound local port.
  function localPort()
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.localPort(this.handle)
  end function

  /// Enable or disable address reuse before binding.
  /// @param enabled True to allow address reuse.
  function setReuseAddress(enabled)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setReuseAddress(this.handle, enabled)
  end function

  /// Enable or disable broadcast packets.
  /// @param enabled True to allow broadcast datagrams.
  function setBroadcast(enabled)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setBroadcast(this.handle, enabled)
  end function

  /// Restrict packets to directly connected networks.
  /// @param enabled True to bypass routing.
  function setDontRoute(enabled)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setDontRoute(this.handle, enabled)
  end function

  /// Set the IPv4 time-to-live.
  /// @param ttl Requested time-to-live.
  function setIPv4Ttl(ttl)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setIPv4Ttl(this.handle, ttl)
  end function

  /// Enable or disable nonblocking I/O.
  /// @param enabled True for nonblocking mode.
  function setNonBlocking(enabled)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return std.net.setNonBlocking(this.handle, enabled)
  end function

  /// Control whether Windows reports ICMP port-unreachable messages.
  /// @param enabled True to report ICMP port-unreachable.
  function setPortUnreachableReporting(enabled)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return setUdpPortUnreachableReporting(this.handle, enabled)
  end function

  /// Return [receivedCount, peerIp, peerPort], or void when a nonblocking socket has no datagram.
  /// @param destination Destination byte buffer.
  /// @param destinationOffset First byte to overwrite.
  /// @param count Maximum bytes to receive.
  function tryReceiveFromInto(destination, destinationOffset, count)
    if this.closed then return _netErr("UdpSocket is closed") end if
    return udpTryRecvFromInto(this.handle, destination, destinationOffset, count)
  end function

  /// Returns the native socket while it remains open.
  function rawHandle()
    if this.closed then return _netErr("UdpSocket is closed") end if
    return this.handle
  end function

  /// Close the datagram socket once; repeat calls return true.
  function close()
    if this.closed then return true end if
    if not std.net.close(this.handle) then return _netErr("UdpSocket close failed") end if
    this.handle = INVALID_SOCKET
    this.closed = true
    return true
  end function

  /// Report the datagram socket's closed state.
  function isClosed()
    return this.closed
  end function
end struct
