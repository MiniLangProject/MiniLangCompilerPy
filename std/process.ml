/*
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

// Portable process metadata and environment helpers.  Mutating the current
// directory affects every thread and should therefore only happen at startup.
//! Provides the std process package.

package std.process
import std.process._child as child

/// Start an executable directly with separately captured stdout and stderr.
/// The child inherits the environment and receives EOF on stdin.
/// @param executable Program path or executable name.
/// @param args String arguments excluding argv[0].
/// @param workingDirectory Directory to start in, or void for the current directory.
function spawn(executable, args, workingDirectory = void)
  nul = decode(bytes([0]))
  if typeof(executable) != "string" or executable == "" or stringIndexOf(executable, nul, 0) >= 0 then
    return error(child.CHILD_ERR, "invalid executable")
  end if
  if typeof(args) != "array" then return error(child.CHILD_ERR, "expected an argument array") end if
  for each argument in args
    if typeof(argument) != "string" or stringIndexOf(argument, nul, 0) >= 0 then return error(child.CHILD_ERR, "invalid process argument") end if
  end for
  if typeof(workingDirectory) != "void" then
    if typeof(workingDirectory) != "string" or workingDirectory == "" or stringIndexOf(workingDirectory, nul, 0) >= 0 then
      return error(child.CHILD_ERR, "invalid process working directory")
    end if
  end if
  return child.start(executable, args, workingDirectory)
end function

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

// ---------------------------------------------------------------------------
// Child processes with output capture.
//
// Commands are always executed through the platform shell: on Windows the
// C runtime runs them via `cmd.exe /C`, on Linux/MinUX via `/bin/sh -c`.
// The spawn path deliberately uses the simple portable popen/pclose family
// instead of CreateProcess/fork+exec: it covers the common use cases
// (run a shell command, capture its output, inspect the exit code) with a
// small, well-understood surface. stdin of the child is inherited (popen
// read mode), so interactive children still work.
// ---------------------------------------------------------------------------

/// Result of a spawned shell command with captured output.
struct CaptureResult
  /// Exit code reported by the child process.
  exitCode as int
  /// Captured output of the child process.
  output as string
end struct

#if TARGET_OS == "windows"
/// Returns popen.
/// @internal
extern function _popen(command as cstr, mode as cstr) from "ucrtbase.dll" symbol "_popen" returns ptr
/// Returns pclose.
/// @internal
extern function _pclose(stream as ptr) from "ucrtbase.dll" symbol "_pclose" returns i32
/// Returns fread.
/// @internal
extern function _freadData(buffer as bytes, size as u64, count as u64, stream as ptr) from "ucrtbase.dll" symbol "fread" returns u64
/// Returns system.
/// @internal
extern function _system(command as cstr) from "ucrtbase.dll" symbol "system" returns i32
#else
/// Returns popen.
/// @internal
#if TARGET_OS == "minux"
extern function _popen(command as cstr, mode as cstr) from "libc.so.1" symbol "popen" returns ptr
/// Returns pclose.
/// @internal
extern function _pclose(stream as ptr) from "libc.so.1" symbol "pclose" returns i32
/// Returns fread.
/// @internal
extern function _freadData(buffer as bytes, size as u64, count as u64, stream as ptr) from "libc.so.1" symbol "fread" returns u64
/// Returns system.
/// @internal
extern function _system(command as cstr) from "libc.so.1" symbol "system" returns i32
#elif TARGET_OS == "macos"
extern function _popen(command as cstr, mode as cstr) from "/usr/lib/libSystem.B.dylib" symbol "popen" returns ptr
extern function _pclose(stream as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pclose" returns i32
extern function _freadData(buffer as bytes, size as u64, count as u64, stream as ptr) from "/usr/lib/libSystem.B.dylib" symbol "fread" returns u64
extern function _system(command as cstr) from "/usr/lib/libSystem.B.dylib" symbol "system" returns i32
#else
extern function _popen(command as cstr, mode as cstr) from "libc.so.6" symbol "popen" returns ptr
/// Returns pclose.
/// @internal
extern function _pclose(stream as ptr) from "libc.so.6" symbol "pclose" returns i32
/// Returns fread.
/// @internal
extern function _freadData(buffer as bytes, size as u64, count as u64, stream as ptr) from "libc.so.6" symbol "fread" returns u64
/// Returns system.
/// @internal
extern function _system(command as cstr) from "libc.so.6" symbol "system" returns i32
#endif
#endif

/// Read a popen stream to EOF, draining it while the child writes so large
/// outputs cannot deadlock on a full pipe buffer.
/// @internal
function _drain(stream)
  data = bytes(65536, 0)
  size = 0
  while true
    chunk = bytes(65536, 0)
    count = _freadData(chunk, 1, 65536, stream)
    if count <= 0 then return decode(slice(data, 0, size)) end if
    if size + count > len(data) then
      grown = bytes((size + count) * 2, 0)
      if size > 0 then copyBytes(grown, 0, data, 0, size) end if
      data = grown
    end if
    copyBytes(data, size, chunk, 0, count)
    size = size + count
  end while
end function

/// Normalize a platform wait status to a plain exit code.
/// @internal
function _exitCode(status)
#if TARGET_OS == "windows"
  // The Windows CRT already reports the child exit code directly.
  return status
#else
  // POSIX wait status: exit code lives in the high byte.
  return (status >> 8) & 0xFF
#endif
end function

/// Run a shell command through popen, drain its stdout pipe, and build the
/// CaptureResult.  mergeStderr appends " 2>&1" so the shell folds stderr
/// into the captured stdout stream.
/// @internal
function _spawnCapture(command, mergeStderr)
  if typeof(command) != "string" or len(command) == 0 then return _error("command must be non-empty") end if
  full = command
  // Group the command so the merge redirect applies to the whole command
  // line; appending " 2>&1" alone would be mis-evaluated when the command
  // itself already contains redirections (shells apply them left to right).
  if mergeStderr then full = "(" + command + ") 2>&1" end if
  stream = _popen(full, "r")
  if stream == 0 then return _error("cannot start command") end if
  output = _drain(stream)
  status = _pclose(stream)
  if status < 0 then return _error("cannot wait for command") end if
  return std.process.CaptureResult(_exitCode(status), output)
end function

/// Run a shell command with inherited stdio and return its exit code.
/// The command runs via cmd.exe /C on Windows and /bin/sh -c elsewhere.
/// @param command Shell command line to execute.
function exec(command)
  if typeof(command) != "string" or len(command) == 0 then return _error("command must be non-empty") end if
  status = _system(command)
  if status < 0 then return _error("cannot run command") end if
  return _exitCode(status)
end function

/// Run a shell command and capture stdout and stderr combined into one
/// output string.  Large outputs are drained while the child writes, so
/// more than a pipe buffer (e.g. 1 MiB) does not deadlock.
/// @param command Shell command line to execute.
function capture(command)
  return _spawnCapture(command, true)
end function

/// Run a shell command and capture only stdout; stderr stays inherited.
/// Large outputs are drained while the child writes, so more than a pipe
/// buffer (e.g. 1 MiB) does not deadlock.
/// @param command Shell command line to execute.
function captureOut(command)
  return _spawnCapture(command, false)
end function

/// Return the resolved path of an executable found on the PATH, or void
/// when no such executable exists.
/// @param executable Name or path of the executable to resolve.
function where(executable)
  if typeof(executable) != "string" or len(executable) == 0 then return end if
#if TARGET_OS == "windows"
  result = _spawnCapture("where " + executable, false)
#else
  result = _spawnCapture("command -v -- " + executable, false)
#endif
  if typeof(result) == "error" then return end if
  if result.exitCode != 0 then return end if
  output = result.output
  line = ""
  index = 0
  total = len(output)
  while index < total and output[index] != "\n"
    character = output[index]
    if character != "\r" then line = line + character end if
    index = index + 1
  end while
  if len(line) == 0 then return end if
  return line
end function
