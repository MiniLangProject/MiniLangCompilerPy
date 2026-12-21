// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Internal IPv6 parsing, formatting, resolution and poll helpers for std.net.
package std.net._ipv6

import std.bytes as bin
import std.string as strings
import std._native_memory as memory

#if TARGET_OS == "macos"
const AF_INET6 = 30
#elif TARGET_OS == "linux"
const AF_INET6 = 10
#else
const AF_INET6 = 23
#endif
const AF_INET = 2

// addrinfo.ai_next on 64-bit Windows, Linux and macOS.
const ADDRINFO_NEXT_OFFSET = 40

#if TARGET_OS == "windows"
// These declarations must stay ABI-identical to the GetAddrInfoW and
// FreeAddrInfoW declarations in std.net._ipv4; one native symbol cannot
// carry two signatures.
/// Resolve a host name through the Windows resolver for IPv6.
/// @internal
/// @param host UTF-16 host or service text.
/// @param service Optional service pointer.
/// @param hints addrinfo hints buffer.
/// @param output Writable result pointer buffer.
/// @returns Zero on success.
extern function _getAddrInfoW(host as wstr, service as ptr, hints as bytes, output as bytes) from "ws2_32.dll" symbol "GetAddrInfoW" returns i32
/// Release a Windows addrinfo list.
/// @internal
/// @param result addrinfo list returned by _getAddrInfoW.
extern function _freeAddrInfoW(result as ptr) from "ws2_32.dll" symbol "FreeAddrInfoW" returns void
// int WSAPoll(WSAPOLLFD *fdArray, ULONG nfds, int timeout).
// WSAPOLLFD on x64: SOCKET fd (8 bytes), SHORT events, SHORT revents in a
// 16-byte slot.
/// Wait for socket readiness through WSAPoll.
/// @internal
/// @param fds WSAPOLLFD array.
/// @param count Entry count.
/// @param timeout Timeout in milliseconds, or -1 to block.
/// @returns Ready socket count or a negative error.
extern function _wsaPoll(fds as bytes, count as i32, timeout as i32) from "ws2_32.dll" symbol "WSAPoll" returns i32
const ADDRINFO_ADDRESS_OFFSET = 32
// winsock2.h event bits differ from poll(2): POLLIN is
// POLLRDNORM|POLLRDBAND (0x0300), POLLOUT is POLLWRNORM (0x0010) and
// POLLERR/POLLHUP/POLLNVAL are 0x0001/0x0002/0x0004.
const POLL_EVENTS = 0x0300 | 0x0010
const POLL_READ_MASK = 0x0300
const POLL_WRITE_MASK = 0x0010
// POLLERR | POLLHUP | POLLNVAL, folded into the single "failed" result flag.
const POLL_FAILED_MASK = 0x0007
#elif TARGET_OS == "linux"
// These declarations must stay ABI-identical to the getaddrinfo and
// freeaddrinfo declarations in std.net._ipv4.
/// Resolve a host name through the Linux resolver for IPv6.
/// @internal
/// @param host NUL-terminated host or service text.
/// @param service Optional service pointer.
/// @param hints addrinfo hints buffer.
/// @param output Writable result pointer buffer.
/// @returns Zero on success.
extern function _getAddrInfoC(host as cstr, service as ptr, hints as bytes, output as bytes) from "libc.so.6" symbol "getaddrinfo" returns i32
/// Release a Linux addrinfo list.
/// @internal
/// @param result addrinfo list returned by _getAddrInfoC.
extern function _freeAddrInfoC(result as ptr) from "libc.so.6" symbol "freeaddrinfo" returns void
// int poll(struct pollfd *fds, nfds_t nfds, int timeout).
// struct pollfd on x64: int fd, short events, short revents in an 8-byte slot.
/// Wait for socket readiness through poll(2).
/// @internal
/// @param fds pollfd array.
/// @param count Entry count.
/// @param timeout Timeout in milliseconds, or -1 to block.
/// @returns Ready socket count or a negative error.
extern function _pollCall(fds as bytes, count as u64, timeout as i32) from "libc.so.6" symbol "poll" returns i32
const ADDRINFO_ADDRESS_OFFSET = 24
// poll(2) event bits: POLLERR | POLLHUP | POLLNVAL fold into "failed".
const POLL_EVENTS = 0x0001 | 0x0004
const POLL_READ_MASK = 0x0001
const POLL_WRITE_MASK = 0x0004
const POLL_FAILED_MASK = 0x0008 | 0x0010 | 0x0020
#elif TARGET_OS == "macos"
extern function _getAddrInfoC(host as cstr, service as ptr, hints as bytes, output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "getaddrinfo" returns i32
extern function _freeAddrInfoC(result as ptr) from "/usr/lib/libSystem.B.dylib" symbol "freeaddrinfo" returns void
extern function _pollCall(fds as bytes, count as u64, timeout as i32) from "/usr/lib/libSystem.B.dylib" symbol "poll" returns i32
const ADDRINFO_ADDRESS_OFFSET = 32
const POLL_EVENTS = 0x0001 | 0x0004
const POLL_READ_MASK = 0x0001
const POLL_WRITE_MASK = 0x0004
const POLL_FAILED_MASK = 0x0008 | 0x0010 | 0x0020
#else
const ADDRINFO_ADDRESS_OFFSET = 24
#endif

/// Return the numeric value of one ASCII hex digit, or -1.
/// @internal
function _hexValue(ch)
  if ch >= 48 and ch <= 57 then return ch - 48 end if
  if ch >= 97 and ch <= 102 then return ch - 87 end if
  if ch >= 65 and ch <= 70 then return ch - 55 end if
  return -1
end function

/// Return the lowercase ASCII character for one nibble.
/// @internal
function _hexChar(digit)
  if digit < 10 then return "" + digit end if
  if digit == 10 then return "a" end if
  if digit == 11 then return "b" end if
  if digit == 12 then return "c" end if
  if digit == 13 then return "d" end if
  if digit == 14 then return "e" end if
  return "f"
end function

/// Render one 16-bit group as lowercase hexadecimal without leading zeros.
/// @internal
function _hexGroup(value)
  if value == 0 then return "0" end if
  built = ""
  while value > 0
    built = _hexChar(value & 15) + built
    value = value >> 4
  end while
  return built
end function

/// Parse one colon-separated run of hex groups. An empty run yields an
/// empty list; any malformed group yields void.
/// @internal
function _parseGroups(part)
  if part == "" then return [] end if
  items = strings.split(part, ":")
  result = []
  for each item in items
    if item == "" or len(item) > 4 then return end if
    value = 0
    for each ch in bytes(item)
      digit = _hexValue(ch)
      if digit < 0 then return end if
      value = value * 16 + digit
    end for
    result = result + [value]
  end for
  return result
end function

/// Report whether text already occurs in items.
/// @internal
function _containsText(items, text)
  for each item in items
    if item == text then return true end if
  end for
  return false
end function

/// Parse IPv6 text into 16 network-order bytes, or return void.
///
/// Accepts full and compressed forms ("::", "::1", "2001:db8::1"), an
/// embedded IPv4 tail ("::ffff:192.0.2.1") and an optional zone suffix
/// ("fe80::1%3"). The zone is validated but not retained: the returned
/// bytes carry no zone information. "::" must stand for at least one
/// zero group, and an embedded IPv4 tail is only allowed as the final
/// segment.
/// @internal
function parse(text)
  if typeof(text) != "string" or text == "" then return end if
  s = text
  pct = strings.indexOf(s, "%", 0)
  if pct >= 0 then
    zone = strings.substr(s, pct + 1, len(s) - pct - 1)
    if zone == "" or strings.indexOf(zone, "%", 0) >= 0 then return end if
    s = strings.substr(s, 0, pct)
    if s == "" then return end if
  end if

  // Split around the first and only "::", if any.
  hasDouble = false
  left = s
  right = ""
  d = strings.indexOf(s, "::", 0)
  if d >= 0 then
    if strings.indexOf(s, "::", d + 2) >= 0 then return end if
    hasDouble = true
    left = strings.substr(s, 0, d)
    right = strings.substr(s, d + 2, len(s) - d - 2)
  end if

  // An embedded IPv4 tail may only occupy the final segment.
  v4 = []
  if strings.indexOf(s, ".", 0) >= 0 then
    if hasDouble and right == "" then return end if
    scan = right
    if not hasDouble then scan = left end if
    lc = strings.lastIndexOf(scan, ":")
    tail = scan
    if lc >= 0 then
      head = strings.substr(scan, 0, lc)
      if strings.indexOf(head, ".", 0) >= 0 then return end if
      tail = strings.substr(scan, lc + 1, len(scan) - lc - 1)
      if hasDouble then right = head else left = head end if
    else
      if hasDouble then right = "" end if
    end if
    octets = strings.split(tail, ".")
    if len(octets) != 4 then return end if
    for each octet in octets
      if octet == "" or len(octet) > 3 then return end if
      value = 0
      for each ch in bytes(octet)
        if ch < 48 or ch > 57 then return end if
        value = value * 10 + ch - 48
      end for
      if value > 255 then return end if
      v4 = v4 + [value]
    end for
  end if

  leftGroups = _parseGroups(left)
  if typeof(leftGroups) == "void" then return end if
  rightGroups = []
  if hasDouble then
    rightGroups = _parseGroups(right)
    if typeof(rightGroups) == "void" then return end if
  end if

  v4Groups = 0
  if len(v4) == 4 then v4Groups = 2 end if
  groupCount = len(leftGroups) + len(rightGroups)
  if hasDouble then
    // "::" must represent at least one zero group.
    if groupCount + v4Groups >= 8 then return end if
  else
    if groupCount + v4Groups != 8 then return end if
  end if

  result = bytes(16, 0)
  i = 0
  while i < len(leftGroups)
    bin.writeU16BE(result, i * 2, leftGroups[i])
    i = i + 1
  end while
  if hasDouble then
    rightStart = 8 - len(rightGroups) - v4Groups
    i = 0
    while i < len(rightGroups)
      bin.writeU16BE(result, (rightStart + i) * 2, rightGroups[i])
      i = i + 1
    end while
  end if
  if len(v4) == 4 then
    result[12] = v4[0]
    result[13] = v4[1]
    result[14] = v4[2]
    result[15] = v4[3]
  end if
  return result
end function

/// Format 16 IPv6 bytes with RFC 5952 rules, or return void.
///
/// Groups are lowercase without leading zeros. The longest run of zero
/// groups is compressed once with "::"; a single zero group is never
/// compressed and equal-length runs prefer the first one. IPv4-mapped
/// addresses render as "::ffff:a.b.c.d". Other embedded IPv4 forms such
/// as deprecated IPv4-compatible addresses keep their hexadecimal group
/// representation.
/// @internal
function format(address)
  if typeof(address) != "bytes" or len(address) != 16 then return end if
  groups = array(8)
  i = 0
  while i < 8
    groups[i] = (address[i * 2] << 8) | address[i * 2 + 1]
    i = i + 1
  end while

  if groups[0] == 0 and groups[1] == 0 and groups[2] == 0 and groups[3] == 0 and groups[4] == 0 and groups[5] == 0xFFFF then
    return "::ffff:" + address[12] + "." + address[13] + "." + address[14] + "." + address[15]
  end if

  // Find the longest zero run; ties keep the first (leftmost) run.
  bestStart = -1
  bestLen = 0
  i = 0
  while i < 8
    if groups[i] == 0 then
      j = i
      while j < 8 and groups[j] == 0
        j = j + 1
      end while
      if j - i > bestLen then
        bestLen = j - i
        bestStart = i
      end if
      i = j
    else
      i = i + 1
    end if
  end while

  if bestLen < 2 then
    built = _hexGroup(groups[0])
    i = 1
    while i < 8
      built = built + ":" + _hexGroup(groups[i])
      i = i + 1
    end while
    return built
  end if

  built = ""
  i = 0
  while i < bestStart
    if i > 0 then built = built + ":" end if
    built = built + _hexGroup(groups[i])
    i = i + 1
  end while
  built = built + "::"
  i = bestStart + bestLen
  while i < 8
    built = built + _hexGroup(groups[i])
    if i < 7 then built = built + ":" end if
    i = i + 1
  end while
  return built
end function

/// Resolve host through the system resolver with AF_UNSPEC and return
/// address texts. Mode 0 lists IPv6 texts first and then IPv4 dotted
/// texts; mode 1 lists IPv6 texts only. Duplicates are removed. Returns
/// void when the resolver call fails or no address was returned.
/// @internal
function resolve(host, mode)
  rc = -1
  hints = bytes(48, 0)
  output = bytes(8)
#if TARGET_OS == "windows"
  rc = _getAddrInfoW(host, 0, hints, output)
#elif TARGET_OS == "linux" or TARGET_OS == "macos"
  rc = _getAddrInfoC(host, 0, hints, output)
#endif
  if rc != 0 then return end if
  first = memory.getPointer(output, 0)
  if first == 0 then return end if

  v6 = []
  v4 = []
  item = first
  while item != 0
    address = memory.readPointer(item + ADDRINFO_ADDRESS_OFFSET)
    if address != 0 then
#if TARGET_OS == "macos"
      family = memory.readBytes(address, 2)[1]
#else
      family = bin.readU16LE(memory.readBytes(address, 2), 0)
#endif
      if family == AF_INET6 then
        text = format(memory.readBytes(address + 8, 16))
        if typeof(text) == "string" and not _containsText(v6, text) then v6 = v6 + [text] end if
      else
        if family == AF_INET and mode == 0 then
          raw = memory.readBytes(address + 4, 4)
          text = raw[0] + "." + raw[1] + "." + raw[2] + "." + raw[3]
          if not _containsText(v4, text) then v4 = v4 + [text] end if
        end if
      end if
    end if
    item = memory.readPointer(item + ADDRINFO_NEXT_OFFSET)
  end while

#if TARGET_OS == "windows"
  _freeAddrInfoW(first)
#elif TARGET_OS == "linux" or TARGET_OS == "macos"
  _freeAddrInfoC(first)
#endif

  // Mode 1 reports "no IPv6 record" as an empty list; only a resolver
  // failure or a completely empty answer is the void error channel.
  if mode == 1 then return v6 end if
  if len(v6) == 0 and len(v4) == 0 then return end if
  return v6 + v4
end function

/// Wait until at least one listed socket is ready or the timeout expires.
/// Returns one [socket, readable, writable, failed] row per input socket,
/// or void on a platform error. This target without a poll(2) equivalent
/// also reports void.
/// @internal
function poll(handles, timeout)
  count = len(handles)
  if count == 0 then return [] end if
#if TARGET_OS == "windows"
  data = bytes(16 * count)
  i = 0
  while i < count
    memory.putPointer(data, i * 16, handles[i])
    bin.writeU16LE(data, i * 16 + 8, POLL_EVENTS)
    i = i + 1
  end while
  if _wsaPoll(data, count, timeout) < 0 then return end if
  result = []
  i = 0
  while i < count
    revents = data[i * 16 + 10] | (data[i * 16 + 11] << 8)
    result = result + [[handles[i], (revents & POLL_READ_MASK) != 0, (revents & POLL_WRITE_MASK) != 0, (revents & POLL_FAILED_MASK) != 0]]
    i = i + 1
  end while
  return result
#elif TARGET_OS == "linux" or TARGET_OS == "macos"
  data = bytes(8 * count)
  i = 0
  while i < count
    bin.writeU32LE(data, i * 8, handles[i])
    bin.writeU16LE(data, i * 8 + 4, POLL_EVENTS)
    i = i + 1
  end while
  if _pollCall(data, count, timeout) < 0 then return end if
  result = []
  i = 0
  while i < count
    revents = data[i * 8 + 6] | (data[i * 8 + 7] << 8)
    result = result + [[handles[i], (revents & POLL_READ_MASK) != 0, (revents & POLL_WRITE_MASK) != 0, (revents & POLL_FAILED_MASK) != 0]]
    i = i + 1
  end while
  return result
#else
  return
#endif
end function
