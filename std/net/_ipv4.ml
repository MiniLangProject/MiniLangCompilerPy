// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Internal platform lookups for std.net IPv4 helpers.
package std.net._ipv4

import std.bytes as bin
import std.ds.list as lists
import std._native_memory as memory

const AF_INET = 2

#if TARGET_OS == "windows"
/// Resolve a host name through the Windows resolver.
/// @internal
/// @param host UTF-16 host or service text.
/// @param service Optional service pointer.
/// @param hints addrinfo hints buffer.
/// @param output Writable result pointer buffer.
/// @returns Zero on success.
extern function _getAddrInfo(host as wstr, service as ptr, hints as bytes, output as bytes) from "ws2_32.dll" symbol "GetAddrInfoW" returns i32
/// Release a Windows addrinfo list.
/// @internal
/// @param result addrinfo list returned by _getAddrInfo.
extern function _freeAddrInfo(result as ptr) from "ws2_32.dll" symbol "FreeAddrInfoW" returns void
/// Enumerate Windows interface addresses.
/// @internal
/// @param family Address family filter.
/// @param flags GetAdaptersAddresses flags.
/// @param reserved Reserved pointer, must be zero.
/// @param data Writable adapter buffer.
/// @param size Writable buffer size.
/// @returns Zero on success.
extern function _getAdapters(family as u32, flags as u32, reserved as ptr, data as bytes, size as bytes) from "iphlpapi.dll" symbol "GetAdaptersAddresses" returns u32
const ADDRINFO_ADDRESS_OFFSET = 32
#elif TARGET_OS == "macos"
extern function _getAddrInfo(host as cstr, service as ptr, hints as bytes, output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "getaddrinfo" returns i32
extern function _freeAddrInfo(result as ptr) from "/usr/lib/libSystem.B.dylib" symbol "freeaddrinfo" returns void
extern function _getIfAddrs(output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "getifaddrs" returns i32
extern function _freeIfAddrs(result as ptr) from "/usr/lib/libSystem.B.dylib" symbol "freeifaddrs" returns void
const ADDRINFO_ADDRESS_OFFSET = 32
#else
/// Resolve a host name through the Linux resolver.
/// @internal
/// @param host NUL-terminated host or service text.
/// @param service Optional service pointer.
/// @param hints addrinfo hints buffer.
/// @param output Writable result pointer buffer.
/// @returns Zero on success.
extern function _getAddrInfo(host as cstr, service as ptr, hints as bytes, output as bytes) from "libc.so.6" symbol "getaddrinfo" returns i32
/// Release a Linux addrinfo list.
/// @internal
/// @param result addrinfo list returned by _getAddrInfo.
extern function _freeAddrInfo(result as ptr) from "libc.so.6" symbol "freeaddrinfo" returns void
extern function _getIfAddrs(output as bytes) from "libc.so.6" symbol "getifaddrs" returns i32
extern function _freeIfAddrs(result as ptr) from "libc.so.6" symbol "freeifaddrs" returns void
const ADDRINFO_ADDRESS_OFFSET = 24
#endif

/// @internal
function resolve(host)
  hints = bytes(48)
  bin.writeU32LE(hints, 4, AF_INET)
  output = bytes(8)
  if _getAddrInfo(host, 0, hints, output) != 0 then return end if
  first = memory.getPointer(output, 0)
  if first == 0 then return end if
  address = memory.readPointer(first + ADDRINFO_ADDRESS_OFFSET)
  result = void
  if address != 0 then result = memory.readBytes(address + 4, 4) end if
  _freeAddrInfo(first)
  return result
end function

/// @internal
function interfaces()
  result = lists.List.new()
#if TARGET_OS == "windows"
  size = bytes(4)
  data = bytes(15000)
  attempts = 0
  status = 111 // ERROR_BUFFER_OVERFLOW
  while status == 111 and attempts < 3
    bin.writeU32LE(size, 0, len(data))
    status = _getAdapters(AF_INET, 14, 0, data, size) // Skip anycast, multicast and DNS server lists.
    attempts = attempts + 1
    if status == 111 and attempts < 3 then data = bytes(bin.readU32LE(size, 0)) end if
  end while
  if status == 232 then return [] end if // ERROR_NO_DATA
  if status != 0 then return end if
  // IP_ADAPTER_ADDRESSES_LH and IP_ADAPTER_UNICAST_ADDRESS on x64.
  adapter = nativeBytesPtr(data)
  while adapter != 0
    isUp = memory.readU32(adapter + 104) == 1
    isLoopback = memory.readU32(adapter + 100) == 24
    multicast = (memory.readU32(adapter + 92) & 0x10) == 0
    item = memory.readPointer(adapter + 24)
    while item != 0
      address = memory.readPointer(item + 16)
      if address != 0 and bin.readU16LE(memory.readBytes(address, 2), 0) == AF_INET then
        result.add([memory.readBytes(address + 4, 4), isUp, isLoopback, multicast])
      end if
      item = memory.readPointer(item + 8)
    end while
    adapter = memory.readPointer(adapter + 8)
  end while
#else
  output = bytes(8)
  if _getIfAddrs(output) != 0 then return end if
  first = memory.getPointer(output, 0)
  item = first
  while item != 0
    address = memory.readPointer(item + 24)
#if TARGET_OS == "macos"
    if address != 0 and memory.readBytes(address, 2)[1] == AF_INET then
#else
    if address != 0 and bin.readU16LE(memory.readBytes(address, 2), 0) == AF_INET then
#endif
      flags = memory.readU32(item + 16)
#if TARGET_OS == "macos"
      result.add([memory.readBytes(address + 4, 4), (flags & 1) != 0, (flags & 8) != 0, (flags & 0x8000) != 0])
#else
      result.add([memory.readBytes(address + 4, 4), (flags & 1) != 0, (flags & 8) != 0, (flags & 0x1000) != 0])
#endif
    end if
    item = memory.readPointer(item)
  end while
  _freeIfAddrs(first)
#endif
  return result.toArray()
end function
