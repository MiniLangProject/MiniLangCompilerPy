// SPDX-License-Identifier: Apache-2.0
//! Internal public CoreFoundation/Security helpers for the Darwin std providers.
package std._macos_security

const SECURITY = "/System/Library/Frameworks/Security.framework/Security"
const CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

extern function _dlopen(path as cstr, mode as i32) from "/usr/lib/libSystem.B.dylib" symbol "dlopen" returns ptr
extern function _dlsym(handle as ptr, name as cstr) from "/usr/lib/libSystem.B.dylib" symbol "dlsym" returns ptr
extern function copyNative(destination as ptr, source as ptr, count as u64) from "/usr/lib/libSystem.B.dylib" symbol "memcpy" returns ptr
extern function release(value as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFRelease" returns void
extern function retain(value as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFRetain" returns ptr
extern function _stringCreate(allocator as ptr, value as cstr, encoding as u32) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFStringCreateWithCString" returns ptr
extern function _dataCreate(allocator as ptr, value as bytes, count as i64) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFDataCreate" returns ptr
extern function dataLength(value as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFDataGetLength" returns i64
extern function dataPointer(value as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFDataGetBytePtr" returns ptr
extern function _arrayCreate(allocator as ptr, values as bytes, count as i64, callbacks as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFArrayCreate" returns ptr
extern function arrayCount(value as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFArrayGetCount" returns i64
extern function arrayValue(value as ptr, index as i64) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFArrayGetValueAtIndex" returns ptr
extern function _dictionaryCreate(allocator as ptr, keys as bytes, values as bytes, count as i64, keyCallbacks as ptr, valueCallbacks as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFDictionaryCreate" returns ptr
extern function dictionaryValue(dictionary as ptr, key as ptr) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFDictionaryGetValue" returns ptr

_securityHandle = 0
_cfHandle = 0

// A source-level extern resolves functions. Framework constants are exported
// pointer variables: dlsym returns the address of that variable, then readPtr
// reads its value. This does not depend on private APIs or symbol spellings
// from the dyld shared cache. Framework handles intentionally live to exit.
function synchronized lookupSymbol(library, name)
  global _securityHandle, _cfHandle
  handle = 0
  if library == SECURITY then
    if _securityHandle == 0 then _securityHandle = _dlopen(SECURITY, 5) end if
    handle = _securityHandle
  else
    if _cfHandle == 0 then _cfHandle = _dlopen(CORE_FOUNDATION, 5) end if
    handle = _cfHandle
  end if
  if handle == 0 then return 0 end if
  return _dlsym(handle, name)
end function

function _constant(library, name)
  address = lookupSymbol(library, name)
  if address == 0 then return 0 end if
  return readPtr(address)
end function
function securityConstant(name) return _constant(SECURITY, name) end function
function cfConstant(name) return _constant(CORE_FOUNDATION, name) end function

// Full-width pointer operations preserve Objective-C tagged pointers. Native
// addresses that do not round-trip through i61 are boxed by the runtime.
function readPtr(address) return nativePointerRead(address) end function

function readU64(raw, offset)
  value = 0
  for i = 7 to 0
    value = (value << 8) | raw[offset + i]
  end for
  return value
end function

function putU64(raw, offset, value)
  for i = 0 to 7
    raw[offset + i] = (value >> (i * 8)) & 255
  end for
end function

function writePtr(address, value) return nativePointerWrite(address, value) end function

// size_t buffers remain numeric; they must not be interpreted as object refs.
function readSize(address)
  raw = bytes(8, 0)
  copyNative(nativeBytesPtr(raw), address, 8)
  return readU64(raw, 0)
end function
function writeSize(address, value)
  raw = bytes(8, 0)
  putU64(raw, 0, value)
  copyNative(address, nativeBytesPtr(raw), 8)
end function

function string(value) return _stringCreate(0, value, 0x08000100) end function
function data(value) return _dataCreate(0, value, len(value)) end function

function dataBytes(value)
  count = dataLength(value)
  if count < 0 or count > 0x7FFFFFFF then return end if
  result = bytes(count, 0)
  if count > 0 then copyNative(nativeBytesPtr(result), dataPointer(value), count) end if
  return result
end function

function _pointers(values)
  result = bytes(len(values) * 8, 0)
  i = 0
  while i < len(values)
    nativePointerWrite(nativeBytesPtr(result) + i * 8, values[i])
    i = i + 1
  end while
  return result
end function

// Arrays/dictionaries created here borrow their entries. Callers keep the CF
// objects alive through the native operation and release them individually.
function array(values) return _arrayCreate(0, _pointers(values), len(values), 0) end function

// For native objects that keep the array beyond the current call, retain each
// CF entry as well as the array itself. kCFTypeArrayCallBacks is an exported
// STRUCT: dlsym supplies its address; unlike pointer constants, do not readPtr.
function retainingArray(values)
  callbacks = lookupSymbol(CORE_FOUNDATION, "kCFTypeArrayCallBacks")
  if callbacks == 0 then return 0 end if
  return _arrayCreate(0, _pointers(values), len(values), callbacks)
end function

function dictionary(keys, values)
  if len(keys) != len(values) then return 0 end if
  return _dictionaryCreate(0, _pointers(keys), _pointers(values), len(keys), 0, 0)
end function
