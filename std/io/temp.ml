// SPDX-License-Identifier: Apache-2.0
//! Exclusive creation of temporary files.
package std.io.temp

import std.fs as fs
import std.io.file as file
import std.path as paths
import std.process as process
import std.uuid as uuid

#if TARGET_OS == "windows"
/// Return the OS-selected temporary directory as a wide path.
/// @internal
extern function GetTempPathW(capacity as u32, buffer as bytes) from "kernel32.dll" returns u32
#endif

/// Return the default temporary directory, or an error if it is unavailable.
function directory()
#if TARGET_OS == "windows"
  raw = bytes(65536, 0)
  length = GetTempPathW(32768, raw)
  if length == 0 or length >= 32768 then return error(file.FILE_ERR, "cannot resolve the temporary directory") end if
  path = decode16Z(raw)
#else
  path = process.environment("TMPDIR")
  if typeof(path) != "string" or path == "" then path = "/tmp" end if
#endif
  if not fs.isDir(path) then return error(file.FILE_ERR, "temporary directory does not exist") end if
  return path
end function

/// Create and open a temporary file, returning an owned FileHandle.
/// Close the handle and delete its path when finished.
/// @param parent Parent directory, or void for the default temporary directory.
function createFile(parent = void)
  if typeof(parent) == "void" then
    parent = try(directory())
    if typeof(parent) == "error" then return parent end if
  end if
  if typeof(parent) != "string" or parent == "" or stringIndexOf(parent, decode(bytes([0])), 0) >= 0 or not fs.isDir(parent) then
    return error(file.FILE_ERR, "invalid temporary directory")
  end if
  for attempt = 1 to 8
    name = try(uuid.v4())
    if typeof(name) == "error" then return name end if
    path = paths.join(parent, "minilang-" + name + ".tmp")
    handle = try(file._createPrivateNew(path))
    if typeof(handle) != "error" or not fs.exists(path) then return handle end if
  end for
  return error(file.FILE_ERR, "cannot allocate a unique temporary file")
end function
