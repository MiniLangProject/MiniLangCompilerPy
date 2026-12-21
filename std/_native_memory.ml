// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
//! Internal helpers for x64 platform ABI structures.
package std._native_memory

import std.bytes as bin

// The declaration must stay ABI-identical to std.memory._copyNative: both bind
// RtlMoveMemory, and one native symbol cannot carry two signatures.
#if TARGET_OS == "windows"
/// Move raw words between native and managed storage.
/// @internal
/// @param destination Native destination address.
/// @param source Native source address or managed buffer base.
/// @param count Byte count to move.
extern function _copy(destination as ptr, source as ptr, count as u64) from "kernel32.dll" symbol "RtlMoveMemory" returns void
#else
#if TARGET_OS == "minux"
/// Move raw words between native and managed storage.
/// @internal
/// @param destination Native destination address.
/// @param source Native source address or managed buffer base.
/// @param count Byte count to move.
/// @returns The native destination address.
extern function _copy(destination as ptr, source as ptr, count as u64) from "libc.so.1" symbol "memcpy" returns ptr
#elif TARGET_OS == "macos"
extern function _copy(destination as ptr, source as ptr, count as u64) from "/usr/lib/libSystem.B.dylib" symbol "memcpy" returns ptr
#else
/// Move raw words between native and managed storage.
/// @internal
/// @param destination Native destination address.
/// @param source Native source address or managed buffer base.
/// @param count Byte count to move.
/// @returns The native destination address.
extern function _copy(destination as ptr, source as ptr, count as u64) from "libc.so.6" symbol "memcpy" returns ptr
#endif
#endif

/// Copy a native byte range into MiniLang-owned memory.
/// @internal
function readBytes(address, size)
  result = bytes(size)
  if size > 0 then _copy(nativeBytesPtr(result), address, size) end if
  return result
end function

/// Read an unsigned 32-bit member of a native structure.
/// @internal
function readU32(address)
  return bin.readU32LE(readBytes(address, 4), 0)
end function

/// Read an x64 pointer from a byte buffer.
/// @internal
function getPointer(buffer, offset)
  return bin.readU32LE(buffer, offset) | (bin.readU32LE(buffer, offset + 4) << 32)
end function

/// Read an x64 pointer member of a native structure.
/// @internal
function readPointer(address)
  return getPointer(readBytes(address, 8), 0)
end function

/// Write an x64 pointer member into a byte buffer.
/// @internal
function putPointer(buffer, offset, value)
  bin.writeU32LE(buffer, offset, value & 0xFFFFFFFF)
  bin.writeU32LE(buffer, offset + 4, (value >> 32) & 0xFFFFFFFF)
end function
