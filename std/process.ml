/*
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

// Portable process metadata and environment helpers.  Mutating the current
// directory affects every thread and should therefore only happen at startup.
//! Provides the std process package.

package std.process

/// Track the process err value used by this standard-library module.
const PROCESS_ERR = 261
/// Track the max environment bytes value used by this standard-library module.
const MAX_ENVIRONMENT_BYTES = 1048576
/// Track the max path bytes value used by this standard-library module.
const MAX_PATH_BYTES = 32768

/// Provide the error operation for this standard-library module.
/// @internal
function _error(message)
  return error(PROCESS_ERR, message)
end function

#if TARGET_OS == "windows"
/// Returns get current process id.
/// @internal
extern function GetCurrentProcessId() from "kernel32.dll" returns u32
/// Returns get module file name w.
/// @internal
extern function GetModuleFileNameW(module as ptr, output as bytes, size as u32) from "kernel32.dll" returns u32
/// Returns get environment variable w.
/// @internal
extern function GetEnvironmentVariableW(name as wstr, output as bytes, size as u32) from "kernel32.dll" returns u32
/// Returns get current directory w.
/// @internal
extern function GetCurrentDirectoryW(size as u32, output as bytes) from "kernel32.dll" returns u32
/// Updates set current directory w.
/// @internal
extern function SetCurrentDirectoryW(path as wstr) from "kernel32.dll" returns bool
#else
/// Returns getpid.
/// @internal
#if TARGET_OS == "minux"
extern function _getpid() from "libc.so.1" symbol "getpid" returns i32
#else
#if TARGET_OS == "macos"
extern function _getpid() from "/usr/lib/libSystem.B.dylib" symbol "getpid" returns i32
#else
extern function _getpid() from "libc.so.6" symbol "getpid" returns i32
#endif
#endif
/// Returns readlink.
/// @internal
#if TARGET_OS == "minux"
extern function _readlink(path as cstr, output as ptr, size as u64) from "libc.so.1" symbol "readlink" returns i64
#else
#if TARGET_OS == "macos"
extern function _readlink(path as cstr, output as ptr, size as u64) from "/usr/lib/libSystem.B.dylib" symbol "readlink" returns i64
#else
extern function _readlink(path as cstr, output as ptr, size as u64) from "libc.so.6" symbol "readlink" returns i64
#endif
#endif
/// Returns getenv.
/// @internal
#if TARGET_OS == "minux"
extern function _getenv(name as cstr) from "libc.so.1" symbol "getenv" returns ptr
#else
#if TARGET_OS == "macos"
extern function _getenv(name as cstr) from "/usr/lib/libSystem.B.dylib" symbol "getenv" returns ptr
#else
extern function _getenv(name as cstr) from "libc.so.6" symbol "getenv" returns ptr
#endif
#endif
/// Provide the strlen operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _strlen(value as ptr) from "libc.so.1" symbol "strlen" returns u64
#else
#if TARGET_OS == "macos"
extern function _strlen(value as ptr) from "/usr/lib/libSystem.B.dylib" symbol "strlen" returns u64
#else
extern function _strlen(value as ptr) from "libc.so.6" symbol "strlen" returns u64
#endif
#endif
/// Provide the copy from native operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _copyFromNative(output as bytes, value as ptr, count as u64) from "libc.so.1" symbol "memcpy" returns ptr
#else
#if TARGET_OS == "macos"
extern function _copyFromNative(output as bytes, value as ptr, count as u64) from "/usr/lib/libSystem.B.dylib" symbol "memcpy" returns ptr
#else
extern function _copyFromNative(output as bytes, value as ptr, count as u64) from "libc.so.6" symbol "memcpy" returns ptr
#endif
#endif
/// Returns getcwd.
/// @internal
#if TARGET_OS == "minux"
extern function _getcwd(output as bytes, size as u64) from "libc.so.1" symbol "getcwd" returns ptr
#else
#if TARGET_OS == "macos"
extern function _getcwd(output as bytes, size as u64) from "/usr/lib/libSystem.B.dylib" symbol "getcwd" returns ptr
#else
extern function _getcwd(output as bytes, size as u64) from "libc.so.6" symbol "getcwd" returns ptr
#endif
#endif
/// Provide the chdir operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _chdir(path as cstr) from "libc.so.1" symbol "chdir" returns i32
#else
#if TARGET_OS == "macos"
extern function _chdir(path as cstr) from "/usr/lib/libSystem.B.dylib" symbol "chdir" returns i32
#else
extern function _chdir(path as cstr) from "libc.so.6" symbol "chdir" returns i32
#endif
#endif
#endif

/// Provide the id operation for this standard-library module.
function id()
#if TARGET_OS == "windows"
  return GetCurrentProcessId()
#else
  return _getpid()
#endif
end function

/// Return the absolute path of the currently running native image.
#if TARGET_OS == "minux"
extern function _minuxExecutablePath() from "__minilang_minux_runtime" symbol "minux_executable_path" returns cstr
#endif
#if TARGET_OS == "macos"
// dyld.h: uint32_t *capacity is both input capacity and required output size.
extern function _executablePath(output as bytes, capacity as bytes) from "/usr/lib/libSystem.B.dylib" symbol "_NSGetExecutablePath" returns i32
extern function _realpath(path as cstr, output as bytes) from "/usr/lib/libSystem.B.dylib" symbol "realpath" returns ptr
#endif
function executablePath()
#if TARGET_OS == "minux"
  return _minuxExecutablePath()
#else
#if TARGET_OS == "windows"
  raw = bytes(MAX_PATH_BYTES * 2, 0)
  actual = GetModuleFileNameW(0, raw, MAX_PATH_BYTES)
  if actual == 0 or actual >= MAX_PATH_BYTES then return _error("cannot read executable path") end if
  return decode16Z(raw)
#else
#if TARGET_OS == "macos"
  raw = bytes(MAX_PATH_BYTES, 0)
  capacity = bytes(4, 0)
  capacity[0] = MAX_PATH_BYTES & 255
  capacity[1] = (MAX_PATH_BYTES >> 8) & 255
  if _executablePath(raw, capacity) != 0 then return _error("cannot read executable path") end if
  resolved = bytes(MAX_PATH_BYTES, 0)
  if _realpath(decodeZ(raw), resolved) == 0 then return _error("cannot resolve executable path") end if
  return decodeZ(resolved)
#else
  raw = bytes(MAX_PATH_BYTES, 0)
  actual = _readlink("/proc/self/exe", nativeBytesPtr(raw), MAX_PATH_BYTES - 1)
  if actual <= 0 or actual >= MAX_PATH_BYTES then return _error("cannot read executable path") end if
  raw[actual] = 0
  return decodeZ(raw)
#endif
#endif
#endif
end function

/// Return an environment value, or void when the variable is absent.
/// @param name Name of the requested item.
function environment(name)
  if typeof(name) != "string" or len(name) == 0 then return _error("environment name must be non-empty") end if
#if TARGET_OS == "windows"
  required = GetEnvironmentVariableW(name, void, 0)
  if required == 0 then return end if
  if required > MAX_ENVIRONMENT_BYTES / 2 then return _error("environment value is too large") end if
  raw = bytes(required * 2, 0)
  actual = GetEnvironmentVariableW(name, raw, required)
  if actual == 0 or actual >= required then return _error("cannot read environment value") end if
  return decode16Z(raw)
#else
  value = _getenv(name)
  if value == 0 then return end if
  count = _strlen(value)
  if count > MAX_ENVIRONMENT_BYTES then return _error("environment value is too large") end if
  raw = bytes(count, 0)
  if count > 0 then _copyFromNative(raw, value, count) end if
  return decode(raw)
#endif
end function

/// Provide the current directory operation for this standard-library module.
function currentDirectory()
#if TARGET_OS == "windows"
  raw = bytes(MAX_PATH_BYTES * 2, 0)
  actual = GetCurrentDirectoryW(MAX_PATH_BYTES, raw)
  if actual == 0 or actual >= MAX_PATH_BYTES then return _error("cannot read current directory") end if
  return decode16Z(raw)
#else
  raw = bytes(MAX_PATH_BYTES, 0)
  result = _getcwd(raw, len(raw))
  if result == 0 then return _error("cannot read current directory") end if
  return decodeZ(raw)
#endif
end function

/// Updates set current directory.
/// @param path Path to operate on.
function setCurrentDirectory(path)
  if typeof(path) != "string" or len(path) == 0 then return _error("directory must be non-empty") end if
#if TARGET_OS == "windows"
  if not SetCurrentDirectoryW(path) then return _error("cannot change current directory") end if
#else
  if _chdir(path) != 0 then return _error("cannot change current directory") end if
#endif
  return true
end function
