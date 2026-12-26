// SPDX-License-Identifier: Apache-2.0
//! Native implementation of owned subprocesses.
package std.process._child

import std.bytes as by
import std.string_builder as strings
import std.time as time

/// Child process lifecycle and I/O error code.
const CHILD_ERR = 266

/// An owned process with independent stdout and stderr pipes.
struct ChildProcess
  /// Native process handle or PID.
  handle
  /// Parent endpoint of stdout.
  stdoutPipe
  /// Parent endpoint of stderr.
  stderrPipe
  /// Cached exit code, or void until reaped.
  exitCode
  /// Whether this object has released native resources.
  closed

  /// Return the exit code or void while the child is still running.
  function status()
    if typeof(this.exitCode) != "void" then return this.exitCode end if
    result = try(_status(this.handle))
    if typeof(result) == "int" then this.exitCode = result end if
    return result
  end function

  /// Wait for the exit code; return void when the timeout expires.
  /// Drain captured output while the child is running for commands with large output.
  /// @param milliseconds Timeout in milliseconds, or -1 to wait indefinitely.
  function wait(milliseconds)
    if typeof(milliseconds) != "int" or milliseconds < -1 then return error(CHILD_ERR, "invalid process wait timeout") end if
    start = time.ticks()
    while true
      result = try(this.status())
      if typeof(result) != "void" then return result end if
      delay = 5
      if milliseconds >= 0 then
        remaining = milliseconds - time.elapsed(start, time.ticks())
        if remaining <= 0 then return end if
        if remaining < delay then delay = remaining end if
      end if
      time.sleep(delay)
    end while
  end function

  /// Read available stdout bytes, void if none are ready, or empty bytes at EOF.
  /// @param maximumBytes Maximum number of bytes to return.
  function readStdout(maximumBytes)
    if this.closed then return error(CHILD_ERR, "process is closed") end if
    return _read(this.stdoutPipe, maximumBytes)
  end function

  /// Read available stderr bytes, void if none are ready, or empty bytes at EOF.
  /// @param maximumBytes Maximum number of bytes to return.
  function readStderr(maximumBytes)
    if this.closed then return error(CHILD_ERR, "process is closed") end if
    return _read(this.stderrPipe, maximumBytes)
  end function

  /// Terminate the direct child and wait for it to exit.
  function terminate()
    result = try(this.status())
    if typeof(result) == "error" then return result end if
    if typeof(result) == "int" then return true end if
    stopped = _terminate(this.handle)
    if not stopped then
      result = try(this.status())
      if typeof(result) == "int" then return true end if
      return error(CHILD_ERR, "cannot terminate process")
    end if
    result = try(this.wait(-1))
    if typeof(result) == "error" then return result end if
    return true
  end function

  /// Terminate a still-running child and release all native resources.
  /// Repeated calls are harmless.
  function close()
    if this.closed then return true end if
    result = try(this.terminate())
    if typeof(result) == "error" then return result end if
    _closePipe(this.stdoutPipe)
    _closePipe(this.stderrPipe)
    _closeProcess(this.handle)
    this.closed = true
    return true
  end function
end struct

/// Validate the caller's requested pipe read.
/// @internal
function _read(handle, maximumBytes)
  if typeof(maximumBytes) != "int" or maximumBytes < 1 or maximumBytes > 0x7FFFFFFF then
    return error(CHILD_ERR, "invalid process read size")
  end if
  // Return at most one pipe chunk so a large maximum needs no huge allocation.
  if maximumBytes > 65536 then maximumBytes = 65536 end if
  return _readChunk(handle, maximumBytes)
end function

#if TARGET_OS == "windows"
/// @internal
extern function CreatePipe(reader as bytes, writer as bytes, security as bytes, size as u32) from "kernel32.dll" returns bool
/// @internal
extern function SetHandleInformation(handle as ptr, mask as u32, flags as u32) from "kernel32.dll" returns bool
/// @internal
extern function CreateFileW(path as wstr, access as u32, share as u32, security as ptr, disposition as u32, flags as u32, template as ptr) from "kernel32.dll" returns ptr
/// @internal
extern function CreateProcessW(application as wstr, command as wstr, processSecurity as ptr, threadSecurity as ptr, inherit as bool, flags as u32, environment as ptr, directory as wstr, startup as bytes, information as bytes) from "kernel32.dll" returns bool
/// @internal
extern function InitializeProcThreadAttributeList(list as ptr, count as u32, flags as u32, size as bytes) from "kernel32.dll" returns bool
/// @internal
extern function UpdateProcThreadAttribute(list as ptr, flags as u32, attribute as u64, value as bytes, valueSize as u64, previous as ptr, returnSize as ptr) from "kernel32.dll" returns bool
/// @internal
extern function DeleteProcThreadAttributeList(list as ptr) from "kernel32.dll" returns void
/// @internal
extern function TerminateProcess(handle as ptr, code as u32) from "kernel32.dll" returns bool
/// @internal
extern function CloseHandle(handle as ptr) from "kernel32.dll" returns bool
/// @internal
extern function GetExitCodeProcess(handle as ptr, code as bytes) from "kernel32.dll" returns bool
/// @internal
extern function WaitForSingleObject(handle as ptr, milliseconds as u32) from "kernel32.dll" returns u32
/// @internal
extern function PeekNamedPipe(handle as ptr, data as ptr, size as u32, got as ptr, available as bytes, left as ptr) from "kernel32.dll" returns bool
/// @internal
extern function ReadFile(handle as ptr, data as bytes, size as u32, count as bytes, overlapped as ptr) from "kernel32.dll" returns bool
/// @internal
extern function GetLastError() from "kernel32.dll" returns u32

/// Quote a single argument according to Windows CRT argv parsing.
/// @internal
function _quote(command, value)
  command.appendString("\"")
  if value == "" then
    command.appendString("\"")
    return
  end if
  slashes = 0
  for index = 0 to len(value) - 1
    char = value[index]
    if char == "\\" then
      slashes = slashes + 1
      continue
    end if
    if char == "\"" then slashes = slashes * 2 + 1 end if
    if slashes > 0 then command.appendString(stringRepeat("\\", slashes)) end if
    command.appendString(char)
    slashes = 0
  end for
  if slashes > 0 then command.appendString(stringRepeat("\\", slashes * 2)) end if
  command.appendString("\"")
end function

/// Create a pipe and clear inheritance on its parent endpoint.
/// @internal
function _pipe(security)
  input = bytes(8, 0)
  output = bytes(8, 0)
  if not CreatePipe(input, output, security, 0) then return error(CHILD_ERR, "cannot create process pipe") end if
  reader = by.readU64LE(input, 0)
  writer = by.readU64LE(output, 0)
  if SetHandleInformation(reader, 1, 0) then return [reader, writer] end if
  CloseHandle(reader)
  CloseHandle(writer)
  return error(CHILD_ERR, "cannot configure process pipe")
end function

/// Keep the handle array alive until Windows releases its attribute list.
/// @internal
function _releaseAttributes(attributes, handles)
  DeleteProcThreadAttributeList(nativeBytesPtr(attributes))
  return handles
end function

/// Launch with only the three explicit standard handles inherited by the child.
/// @internal
function _launch(command, directory, input, stdout, stderr)
  attributeSize = bytes(8, 0)
  InitializeProcThreadAttributeList(0, 1, 0, attributeSize)
  size = by.readU64LE(attributeSize, 0)
  if size < 1 then return error(CHILD_ERR, "cannot size process handle list") end if
  attributes = bytes(size, 0)
  if not InitializeProcThreadAttributeList(nativeBytesPtr(attributes), 1, 0, attributeSize) then
    return error(CHILD_ERR, "cannot initialize process handle list")
  end if
  handles = bytes(24, 0)
  defer _releaseAttributes(attributes, handles)
  by.writeU64LE(handles, 0, input)
  by.writeU64LE(handles, 8, stdout)
  by.writeU64LE(handles, 16, stderr)
  if not UpdateProcThreadAttribute(nativeBytesPtr(attributes), 0, 0x20002, handles, 24, 0, 0) then
    return error(CHILD_ERR, "cannot set process handle list")
  end if
  startup = bytes(112, 0)
  by.writeU32LE(startup, 0, 112)
  by.writeU32LE(startup, 60, 0x100)
  copyBytes(startup, 80, handles, 0, 24)
  by.writeU64LE(startup, 104, nativeBytesPtr(attributes))
  info = bytes(24, 0)
  if not CreateProcessW(void, command, 0, 0, true, 0x08080000, 0, directory, startup, info) then
    return error(CHILD_ERR, "cannot start process: native error " + GetLastError())
  end if
  CloseHandle(by.readU64LE(info, 8))
  return by.readU64LE(info, 0)
end function

/// Start a native subprocess and return its owned handles.
/// @internal
function start(executable, args, directory)
  command = strings.StringBuilder.new()
  _quote(command, executable)
  for each arg in args
    command.appendString(" ")
    _quote(command, arg)
  end for
  security = bytes(24, 0)
  by.writeU32LE(security, 0, 24)
  by.writeU32LE(security, 16, 1)
  input = CreateFileW("NUL", 0x80000000, 3, nativeBytesPtr(security), 3, 0, 0)
  if input == -1 then return error(CHILD_ERR, "cannot open process stdin") end if
  defer CloseHandle(input)
  stdout = try(_pipe(security))
  if typeof(stdout) == "error" then return stdout end if
  defer CloseHandle(stdout[1])
  stderr = try(_pipe(security))
  if typeof(stderr) == "error" then
    CloseHandle(stdout[0])
    return stderr
  end if
  defer CloseHandle(stderr[1])
  handle = try(_launch(command.toString(), directory, input, stdout[1], stderr[1]))
  if typeof(handle) == "error" then
    CloseHandle(stdout[0])
    CloseHandle(stderr[0])
    return handle
  end if
  return ChildProcess(handle, stdout[0], stderr[0], void, false)
end function

/// @internal
function _status(handle)
  status = WaitForSingleObject(handle, 0)
  if status == 258 then return end if
  code = bytes(4, 0)
  if status != 0 or not GetExitCodeProcess(handle, code) then return error(CHILD_ERR, "cannot query process status") end if
  return by.readU32LE(code, 0)
end function

/// @internal
function _readChunk(handle, maximumBytes)
  count = bytes(4, 0)
  if not PeekNamedPipe(handle, 0, 0, 0, count, 0) then
    if GetLastError() == 109 then return bytes(0, 0) end if
    return error(CHILD_ERR, "cannot query process pipe")
  end if
  size = by.readU32LE(count, 0)
  if size == 0 then return end if
  if size > maximumBytes then size = maximumBytes end if
  output = bytes(size, 0)
  if not ReadFile(handle, output, size, count, 0) then
    if GetLastError() == 109 then return bytes(0, 0) end if
    return error(CHILD_ERR, "cannot read process pipe")
  end if
  received = by.readU32LE(count, 0)
  if received == size then return output end if
  return slice(output, 0, received)
end function

/// @internal
function _terminate(handle) return TerminateProcess(handle, 137) end function
/// @internal
function _closePipe(handle) CloseHandle(handle) end function
/// @internal
function _closeProcess(handle) CloseHandle(handle) end function
#elif TARGET_OS == "linux"
/// @internal
extern function pipe2(pair as bytes, flags as int) from "libc.so.6" returns i32
/// @internal
extern function fcntl(descriptor as int, command as int, value as int) from "libc.so.6" returns i32
/// @internal
extern function closeFd(descriptor as int) from "libc.so.6" symbol "close" returns i32
/// @internal
extern function readFd(descriptor as int, output as bytes, count as u64) from "libc.so.6" symbol "read" returns i64
/// @internal
extern function kill(pid as i32, signal as int) from "libc.so.6" returns i32
/// @internal
extern function waitpid(pid as i32, status as bytes, flags as int) from "libc.so.6" returns i32
/// @internal
extern function strdup(text as cstr) from "libc.so.6" returns ptr
/// @internal
extern function free(block as ptr) from "libc.so.6" returns void
/// @internal
extern function dlsym(handle as ptr, name as cstr) from "libdl.so.2" returns ptr
/// @internal
extern function memcpy(output as bytes, source as ptr, count as u64) from "libc.so.6" returns ptr
/// @internal
extern function errnoLocation() from "libc.so.6" symbol "__errno_location" returns ptr
/// @internal
extern function posix_spawn_file_actions_init(actions as bytes) from "libc.so.6" returns i32
/// @internal
extern function posix_spawn_file_actions_destroy(actions as bytes) from "libc.so.6" returns i32
/// @internal
extern function posix_spawn_file_actions_adddup2(actions as bytes, descriptor as int, replacement as int) from "libc.so.6" returns i32
/// @internal
extern function posix_spawn_file_actions_addopen(actions as bytes, descriptor as int, path as cstr, flags as int, mode as u32) from "libc.so.6" returns i32
/// @internal
extern function posix_spawn_file_actions_addchdir_np(actions as bytes, directory as cstr) from "libc.so.6" returns i32
/// @internal
extern function posix_spawnp(pid as bytes, executable as cstr, actions as bytes, attributes as ptr, args as bytes, environment as ptr) from "libc.so.6" returns i32

/// @internal
function _errno()
  raw = bytes(4, 0)
  memcpy(raw, errnoLocation(), 4)
  return by.readU32LE(raw, 0)
end function

/// Move a pipe endpoint out of the three descriptors used by spawn actions.
/// @internal
function _aboveStdio(descriptor)
  if descriptor >= 3 then return descriptor end if
  replacement = fcntl(descriptor, 1030, 3)
  closeFd(descriptor)
  return replacement
end function

/// Open a close-on-exec pipe with a nonblocking parent endpoint.
/// @internal
function _pipe()
  pair = bytes(8, 0)
  if pipe2(pair, 0x80000) != 0 then return error(CHILD_ERR, "cannot create process pipe") end if
  reader = _aboveStdio(by.readU32LE(pair, 0))
  writer = _aboveStdio(by.readU32LE(pair, 4))
  if reader >= 0 and writer >= 0 and fcntl(reader, 4, 0x800) == 0 then return [reader, writer] end if
  if reader >= 0 then closeFd(reader) end if
  if writer >= 0 then closeFd(writer) end if
  return error(CHILD_ERR, "cannot configure process pipe")
end function

/// Free a native, null-terminated vector of copied argument strings.
/// @internal
function _freeArgs(nativeArgs, count)
  for index = 0 to count - 1
    free(by.readU64LE(nativeArgs, index * 8))
  end for
end function

/// Launch with separate stdout/stderr and the inherited environment.
/// @internal
function _launch(executable, args, directory, stdout, stderr)
  actions = bytes(128, 0)
  if posix_spawn_file_actions_init(actions) != 0 then return error(CHILD_ERR, "cannot initialize process file actions") end if
  defer posix_spawn_file_actions_destroy(actions)
  status = posix_spawn_file_actions_addopen(actions, 0, "/dev/null", 0, 0)
  if status == 0 then status = posix_spawn_file_actions_adddup2(actions, stdout, 1) end if
  if status == 0 then status = posix_spawn_file_actions_adddup2(actions, stderr, 2) end if
  if status == 0 and typeof(directory) == "string" then status = posix_spawn_file_actions_addchdir_np(actions, directory) end if
  if status != 0 then return error(CHILD_ERR, "cannot set process file actions: native error " + status) end if
  environmentSymbol = dlsym(0, "environ")
  if environmentSymbol == 0 then return error(CHILD_ERR, "cannot access process environment") end if
  environment = bytes(8, 0)
  memcpy(environment, environmentSymbol, 8)
  items = [executable] + args
  nativeArgs = bytes((len(items) + 1) * 8, 0)
  defer _freeArgs(nativeArgs, len(items))
  for index = 0 to len(items) - 1
    item = strdup(items[index])
    if item == 0 then return error(CHILD_ERR, "cannot allocate process argument") end if
    by.writeU64LE(nativeArgs, index * 8, item)
  end for
  pid = bytes(4, 0)
  status = posix_spawnp(pid, executable, actions, 0, nativeArgs, by.readU64LE(environment, 0))
  if status != 0 then return error(CHILD_ERR, "cannot start process: native error " + status) end if
  return by.readU32LE(pid, 0)
end function

/// Start a native subprocess and return its owned handles.
/// @internal
function start(executable, args, directory)
  stdout = try(_pipe())
  if typeof(stdout) == "error" then return stdout end if
  defer closeFd(stdout[1])
  stderr = try(_pipe())
  if typeof(stderr) == "error" then
    closeFd(stdout[0])
    return stderr
  end if
  defer closeFd(stderr[1])
  handle = try(_launch(executable, args, directory, stdout[1], stderr[1]))
  if typeof(handle) == "error" then
    closeFd(stdout[0])
    closeFd(stderr[0])
    return handle
  end if
  return ChildProcess(handle, stdout[0], stderr[0], void, false)
end function

/// @internal
function _status(pid)
  status = bytes(4, 0)
  while true
    result = waitpid(pid, status, 1)
    if result == 0 then return end if
    if result > 0 then
      signal = status[0] & 127
      if signal != 0 then return 128 + signal end if
      return status[1]
    end if
    if _errno() != 4 then return error(CHILD_ERR, "cannot query process status") end if
  end while
end function

/// @internal
function _readChunk(descriptor, maximumBytes)
  output = bytes(maximumBytes, 0)
  while true
    received = readFd(descriptor, output, maximumBytes)
    if received == maximumBytes then return output end if
    if received >= 0 then return slice(output, 0, received) end if
    nativeError = _errno()
    if nativeError == 11 then return end if
    if nativeError != 4 then return error(CHILD_ERR, "cannot read process pipe: native error " + nativeError) end if
  end while
end function

/// @internal
function _terminate(pid) return kill(pid, 9) == 0 end function
/// @internal
function _closePipe(descriptor) closeFd(descriptor) end function
/// @internal
function _closeProcess(pid) return end function
#else
/// @internal
function start(executable, args, directory) return error(CHILD_ERR, "direct subprocesses are unavailable on this target") end function
/// @internal
function _status(handle) return error(CHILD_ERR, "direct subprocesses are unavailable on this target") end function
/// @internal
function _readChunk(handle, maximumBytes) return error(CHILD_ERR, "direct subprocesses are unavailable on this target") end function
/// @internal
function _terminate(handle) return false end function
/// @internal
function _closePipe(handle) return end function
/// @internal
function _closeProcess(handle) return end function
#endif
