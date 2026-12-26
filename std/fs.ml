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

//! Provides the std fs package.

package std.fs

/// Directory status, size and last-write timestamp for a filesystem entry.
struct FileMetadata
  /// Whether this entry is a directory.
  isDirectory
  /// Size in bytes. Zero for directories.
  size
  /// Last modification as Unix milliseconds, or void if unavailable.
  modifiedUnixMillis
end struct

// Portable high-level filesystem API. The target-specific implementations use
// Win32 wide-character calls or target-native POSIX file and directory operations.
#if TARGET_OS == "linux" or TARGET_OS == "minux" or TARGET_OS == "macos"
#if TARGET_OS == "macos"
import std._macos_fs as linuxfs
#else
import std._linux_fs as linuxfs
#endif

/// Provide the fs err operation for this standard-library module.
/// @internal
function _fsErr(msg) return error(1, msg) end function
/// Provide the exists operation for this standard-library module.
/// @param path Path to operate on.
function exists(path) return linuxfs.exists(path) end function
/// Reports whether is dir.
/// @param path Path to operate on.
function isDir(path) return linuxfs.isDir(path) end function
/// Reports whether is file.
/// @param path Path to operate on.
function isFile(path) return linuxfs.isFile(path) end function
/// Provide the join path operation for this standard-library module.
/// @param base Value supplied for `base`.
/// @param name Name of the requested item.
function joinPath(base, name) return linuxfs.joinPath(base, name) end function
/// Provide the list dir operation for this standard-library module.
/// @param path Path to operate on.
function listDir(path) return linuxfs.listDir(path) end function
/// Releases or resets delete.
/// @param path Path to operate on.
function delete(path) return linuxfs.delete(path) end function
/// Updates write all bytes.
/// @param path Path to operate on.
/// @param data Data to process.
function writeAllBytes(path, data) return linuxfs.writeAllBytes(path, data) end function
/// Returns read all bytes.
/// @param path Path to operate on.
function readAllBytes(path) return linuxfs.readAllBytes(path) end function
/// Updates write all text.
/// @param path Path to operate on.
/// @param text Text to process.
function writeAllText(path, text) return linuxfs.writeAllText(path, text) end function
/// Returns read all text.
/// @param path Path to operate on.
function readAllText(path) return linuxfs.readAllText(path) end function
/// Provide the copy file operation for this standard-library module.
/// @param sourcePath Value supplied for `sourcePath`.
/// @param destPath Value supplied for `destPath`.
/// @param overwrite Value supplied for `overwrite`.
function copyFile(sourcePath, destPath, overwrite) return linuxfs.copyFile(sourcePath, destPath, overwrite) end function
/// Provide the move file operation for this standard-library module.
/// @param sourcePath Value supplied for `sourcePath`.
/// @param destPath Value supplied for `destPath`.
/// @param overwrite Value supplied for `overwrite`.
function moveFile(sourcePath, destPath, overwrite) return linuxfs.moveFile(sourcePath, destPath, overwrite) end function
/// Provide the file size operation for this standard-library module.
/// @param path Path to operate on.
function fileSize(path) return linuxfs.fileSize(path) end function
/// Return directory status, size and last-write time for the given path.
/// @param path Non-empty filesystem path.
function metadata(path)
  if typeof(path) != "string" or path == "" or stringIndexOf(path, decode(bytes([0])), 0) >= 0 then return _fsErr("metadata: invalid path") end if
  fields = try(linuxfs._metadata(path))
  if typeof(fields) == "error" then return fields end if
  return FileMetadata(fields[0], fields[1], fields[2])
end function
/// Updates append all bytes.
/// @param path Path to operate on.
/// @param data Data to process.
function appendAllBytes(path, data) return linuxfs.appendAllBytes(path, data) end function
/// Updates append all text.
/// @param path Path to operate on.
/// @param text Text to process.
function appendAllText(path, text) return linuxfs.appendAllText(path, text) end function
/// Returns read all lines.
/// @param path Path to operate on.
function readAllLines(path) return linuxfs.readAllLines(path) end function

#else

/// Error helper (stdlib migrated to value-or-error).
/// @internal
function _fsErr(msg)
  return error(1, msg)
end function

import std.string as s

// Native Win32 backend for the portable public helpers above.

// ------------------------------------------------------------
// std.fs (native Win32)
// Declaration-only: only imports/externs/functions.
// ------------------------------------------------------------

/// Win32 constants (kept local to std.fs).
const INVALID_HANDLE_VALUE = -1
/// Track the invalid file attributes value used by this standard-library module.
const INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

/// Win32 generic access masks accepted by File.open().
enum Access
  /// Selects the generic read value.
  GENERIC_READ = 0x80000000
  /// Selects the generic write value.
  GENERIC_WRITE = 0x40000000
end enum

/// Win32 file-sharing modes accepted by File.open().
enum Share
  /// Selects the none value.
  NONE = 0
  /// Selects the file share read value.
  FILE_SHARE_READ = 0x00000001
  /// Selects the file share write value.
  FILE_SHARE_WRITE = 0x00000002
  /// Selects the file share delete value.
  FILE_SHARE_DELETE = 0x00000004
end enum

/// Win32 creation dispositions accepted by File.open().
enum Creation
  /// Selects the create new value.
  CREATE_NEW = 1
  /// Selects the create always value.
  CREATE_ALWAYS = 2
  /// Selects the open existing value.
  OPEN_EXISTING = 3
  /// Selects the open always value.
  OPEN_ALWAYS = 4
  /// Selects the truncate existing value.
  TRUNCATE_EXISTING = 5
end enum

/// Common Win32 file attribute flags.
enum FileAttr
  /// Selects the file attribute readonly value.
  FILE_ATTRIBUTE_READONLY = 0x00000001
  /// Selects the file attribute hidden value.
  FILE_ATTRIBUTE_HIDDEN = 0x00000002
  /// Selects the file attribute system value.
  FILE_ATTRIBUTE_SYSTEM = 0x00000004
  /// Selects the file attribute directory value.
  FILE_ATTRIBUTE_DIRECTORY = 0x00000010
  /// Selects the file attribute archive value.
  FILE_ATTRIBUTE_ARCHIVE = 0x00000020
  /// Selects the file attribute normal value.
  FILE_ATTRIBUTE_NORMAL = 0x00000080
  /// Selects the file attribute temporary value.
  FILE_ATTRIBUTE_TEMPORARY = 0x00000100
  /// Selects the file attribute reparse point value.
  FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
  /// Selects the file attribute compressed value.
  FILE_ATTRIBUTE_COMPRESSED = 0x00000800
  /// Selects the file attribute not content indexed value.
  FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x00002000
  /// Selects the file attribute encrypted value.
  FILE_ATTRIBUTE_ENCRYPTED = 0x00004000
end enum

/// Track the dword size value used by this standard-library module.
const DWORD_SIZE = 4
/// Track the io buf size value used by this standard-library module.
const IO_BUF_SIZE = 4096
/// Maximum read chunk when filling a caller-owned whole-file buffer.
/// @internal
const READ_CHUNK_SIZE = 1048576
/// Native access right that writes only at the current end of a file.
const FILE_APPEND_DATA = 0x00000004
/// Track the delete retry count value used by this standard-library module.
const DELETE_RETRY_COUNT = 30
/// Track the delete retry sleep ms value used by this standard-library module.
const DELETE_RETRY_SLEEP_MS = 5
/// Track the write retry count value used by this standard-library module.
const WRITE_RETRY_COUNT = 30
/// Track the write retry sleep ms value used by this standard-library module.
const WRITE_RETRY_SLEEP_MS = 10

/// Creates create file w.
/// @internal
extern function CreateFileW(
path as wstr,
access as int,
share as int,
security as ptr,
creation as int,
flags as int,
template as ptr
) from "kernel32.dll" returns ptr

/// Returns read file.
/// @internal
extern function ReadFile(
h as ptr,
buf as bytes,
n as int,
bytesRead as bytes,
overlapped as ptr
) from "kernel32.dll" returns bool

/// Read into a checked interior address of a caller-owned byte buffer.
/// @internal
extern function ReadFilePointer(
h as ptr,
buf as ptr,
n as int,
bytesRead as bytes,
overlapped as ptr
) from "kernel32.dll" symbol "ReadFile" returns bool

/// Updates write file.
/// @internal
extern function WriteFile(
h as ptr,
buf as bytes,
n as int,
bytesWritten as bytes,
overlapped as ptr
) from "kernel32.dll" returns bool

/// Write a checked byte-buffer range without materializing a slice.
/// @internal
extern function WriteFilePointer(
h as ptr,
buf as ptr,
n as int,
bytesWritten as bytes,
overlapped as ptr
) from "kernel32.dll" symbol "WriteFile" returns bool

/// Updates write file cstr.
/// @internal
extern function WriteFileCStr(
h as ptr,
buf as cstr,
n as int,
bytesWritten as bytes,
overlapped as ptr
) from "kernel32.dll" symbol "WriteFile" returns bool

/// Releases or resets close handle.
/// @internal
extern function CloseHandle(h as ptr) from "kernel32.dll" returns bool
/// Releases or resets delete file w.
/// @internal
extern function DeleteFileW(path as wstr) from "kernel32.dll" returns bool
/// Provide the copy file w operation for this standard-library module.
/// @internal
extern function CopyFileW(existingPath as wstr, newPath as wstr, failIfExists as bool) from "kernel32.dll" returns bool
/// Provide the move file w operation for this standard-library module.
/// @internal
extern function MoveFileW(existingPath as wstr, newPath as wstr) from "kernel32.dll" returns bool
/// Returns get file attributes w.
/// @internal
extern function GetFileAttributesW(path as wstr) from "kernel32.dll" returns u32
/// Read the attributes, last-write time and size in one native call.
/// @internal
extern function GetFileAttributesExW(path as wstr, level as int, info as bytes) from "kernel32.dll" returns bool
/// Returns get last error.
/// @internal
extern function GetLastError() from "kernel32.dll" returns u32

/// Directory enumeration (FindFirstFileW/FindNextFileW).
const FIND_DATA_SIZE = 592
/// Track the find name off value used by this standard-library module.
const FIND_NAME_OFF = 44
/// Track the find name len value used by this standard-library module.
const FIND_NAME_LEN = 520

/// Returns find first file w.
/// @internal
extern function FindFirstFileW(pattern as wstr, data as bytes) from "kernel32.dll" returns ptr
/// Returns find next file w.
/// @internal
extern function FindNextFileW(h as ptr, data as bytes) from "kernel32.dll" returns bool
/// Returns find close.
/// @internal
extern function FindClose(h as ptr) from "kernel32.dll" returns bool
/// Returns get file size ex.
/// @internal
extern function GetFileSizeEx(h as ptr, sizeBuf as bytes) from "kernel32.dll" returns bool
/// Provide the sleep operation for this standard-library module.
/// @internal
extern function Sleep(ms as int) from "kernel32.dll" returns void

/// Decode a 32-bit little-endian unsigned integer from a bytes(4) buffer.
/// @internal
function _u32le4(b4)
  // b4 is bytes(4)
  return b4[0] + b4[1] * 256 + b4[2] * 65536 + b4[3] * 16777216
end function

/// Decode a 64-bit little-endian unsigned integer from a bytes(8) buffer.
/// @internal
function _u64le8(b8)
  return b8[0] + b8[1] * 256 + b8[2] * 65536 + b8[3] * 16777216 + b8[4] * 4294967296 + b8[5] * 1099511627776 + b8[6] * 281474976710656 + b8[7] * 72057594037927936
end function

/// Return directory status, size and last-write time for the given path.
/// @param path Non-empty filesystem path.
function metadata(path)
  if typeof(path) != "string" or path == "" or stringIndexOf(path, decode(bytes([0])), 0) >= 0 then return _fsErr("metadata: invalid path") end if
  info = bytes(36, 0)
  if not GetFileAttributesExW(path, 0, info) then return _fsErr("metadata: GetFileAttributesExW failed") end if
  directory = (info[0] & std.fs.FileAttr.FILE_ATTRIBUTE_DIRECTORY) != 0
  size = 0
  if not directory then
    sizeHigh = _u32le4(slice(info, 28, 4))
    if sizeHigh >= 0x10000000 then return _fsErr("metadata: size exceeds the MiniLang integer range") end if
    size = (sizeHigh << 32) | _u32le4(slice(info, 32, 4))
  end if
  // Divide each half of FILETIME by 10000 without constructing a 64-bit tick count.
  timeHigh = _u32le4(slice(info, 24, 4))
  lowTicks = timeHigh * 7296 + _u32le4(slice(info, 20, 4))
  millis = timeHigh * 429496 + (lowTicks - lowTicks % 10000) / 10000
  return FileMetadata(directory, size, millis - 11644473600000)
end function

/// Check whether a file or directory exists.
/// @param path Path to operate on.
function exists(path)
  a = GetFileAttributesW(path)
  if a == std.fs.INVALID_FILE_ATTRIBUTES then
    return false
  end if
  return true
end function

/// Check whether a path is a directory.
/// @param path Path to operate on.
function isDir(path)
  if typeof(path) != "string" then
    return false
  end if
  a = GetFileAttributesW(path)
  if a == std.fs.INVALID_FILE_ATTRIBUTES then
    return false
  end if
  return (a & std.fs.FileAttr.FILE_ATTRIBUTE_DIRECTORY) != 0
end function

/// Check whether a path is a regular file.
/// @param path Path to operate on.
function isFile(path)
  if exists(path) == false then
    return false
  end if
  return isDir(path) == false
end function

/// Join two path components using the Windows separator.
/// @param base Value supplied for `base`.
/// @param name Name of the requested item.
function joinPath(base, name)
  if typeof(base) != "string" or typeof(name) != "string" then
    return
  end if
  if base == "" then
    return name
  end if
  if s.endsWith(base, "\\") or s.endsWith(base, "/") then
    return base + name
  end if
  return base + "\\" + name
end function

/// Decode the UTF-16 filename field of a WIN32_FIND_DATAW buffer.
/// @internal
function _findDataName(buf)
  if typeof(buf) != "bytes" then
    return
  end if
  if len(buf) <(std.fs.FIND_NAME_OFF + std.fs.FIND_NAME_LEN) then
    return
  end if
  nameBuf = slice(buf, std.fs.FIND_NAME_OFF, std.fs.FIND_NAME_LEN)
  return decode16Z(nameBuf)
end function

/// Grow an internal string buffer geometrically for directory enumeration.
/// @internal
function _growStringArray(items, need)
  if typeof(items) != "array" then
    return
  end if
  if typeof(need) != "int" then
    return
  end if

  oldLen = len(items)
  newLen = oldLen
  if newLen < 8 then
    newLen = 8
  end if
  while newLen < need
    newLen = newLen * 2
  end while

  grown = array(newLen)
  if oldLen > 0 then
    copyArray(grown, 0, items, 0, oldLen)
  end if
  return grown
end function

/// Trim an internal buffer to exactly its initialized elements.
/// @internal
function _takeStringArray(items, count)
  if typeof(items) != "array" then
    return
  end if
  if typeof(count) != "int" then
    return
  end if
  if count <= 0 then
    return []
  end if
  if count == len(items) then
    return items
  end if

  output = array(count)
  copyArray(output, 0, items, 0, count)
  return output
end function

/// List directory entries (names only, without '.' and '..').
/// @param path Path to operate on.
function listDir(path)
  if typeof(path) != "string" then
    return _fsErr("listDir: invalid args")
  end if
  if isDir(path) == false then
    return _fsErr("listDir: not a directory")
  end if

  patt = path
  if s.endsWith(patt, "\\") or s.endsWith(patt, "/") then
    patt = patt + "*"
  else
    patt = patt + "\\*"
  end if

  data = bytes(std.fs.FIND_DATA_SIZE, 0)
  h = FindFirstFileW(patt, data)
  if h == std.fs.INVALID_HANDLE_VALUE then
    return _fsErr("listDir: FindFirstFileW failed")
  end if

  names = array(8)
  count = 0
  while true
    nm = std.fs._findDataName(data)
    if typeof(nm) == "string" then
      if nm != "." and nm != ".." then
        if count == len(names) then
          names = std.fs._growStringArray(names, count + 1)
        end if
        names[count] = nm
        count = count + 1
      end if
    end if

    ok = FindNextFileW(h, data)
    if ok == false then
      break
    end if
  end while

  FindClose(h)
  return std.fs._takeStringArray(names, count)
end function

/// Delete a file (treats "already missing" as success).
/// @param path Path to operate on.
function delete(path)
  if typeof(path) != "string" then
    return false
  end if

  // Treat "already gone" as success.
  if exists(path) == false then
    return true
  end if

  // Some Windows components (AV/indexer) can briefly hold a handle after a write.
  // Retry a few times to make deletes reliable in tight test loops.
  i = 0
  while i < std.fs.DELETE_RETRY_COUNT
    ok = DeleteFileW(path)
    if ok == true then
      return true
    end if
    if exists(path) == false then
      return true
    end if
    Sleep(std.fs.DELETE_RETRY_SLEEP_MS)
    i = i + 1
  end while
  return false
end function

/// Open a file for replacement, creating it when necessary.
/// @internal
function _openWriteAlways(path)
  last_error = 0
  i = 0
  while i < std.fs.WRITE_RETRY_COUNT
    h = CreateFileW(
      path,
      std.fs.Access.GENERIC_WRITE,
      std.fs.Share.FILE_SHARE_READ + std.fs.Share.FILE_SHARE_DELETE,
      0,
      std.fs.Creation.CREATE_ALWAYS,
      std.fs.FileAttr.FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h != std.fs.INVALID_HANDLE_VALUE then
      return h
    end if
    last_error = GetLastError()
    Sleep(std.fs.WRITE_RETRY_SLEEP_MS)
    i = i + 1
  end while
  return _fsErr("CreateFileW failed last_error=" + last_error)
end function

/// Open without truncating, with the OS selecting the end of file per write.
/// @internal
function _openAppend(path)
  last_error = 0
  i = 0
  while i < std.fs.WRITE_RETRY_COUNT
    h = CreateFileW(
      path,
      std.fs.FILE_APPEND_DATA,
      std.fs.Share.FILE_SHARE_READ + std.fs.Share.FILE_SHARE_WRITE + std.fs.Share.FILE_SHARE_DELETE,
      0,
      std.fs.Creation.OPEN_ALWAYS,
      std.fs.FileAttr.FILE_ATTRIBUTE_NORMAL,
      0,
    )
    if h != std.fs.INVALID_HANDLE_VALUE then return h end if
    last_error = GetLastError()
    Sleep(std.fs.WRITE_RETRY_SLEEP_MS)
    i = i + 1
  end while
  return _fsErr("append open failed last_error=" + last_error)
end function

/// Keep the original byte array rooted while native writes use its interior.
/// @internal
function _writeAllHandleFrom(h, data, position, operation)
  writtenRaw = bytes(std.fs.DWORD_SIZE, 0)
  while position < len(data)
    remaining = len(data) - position
    if remaining > 0x7FFFFFFF then remaining = 0x7FFFFFFF end if
    if not WriteFilePointer(h, nativeBytesPtr(data) + position, remaining, writtenRaw, 0) then
      return _fsErr(operation + ": WriteFile failed")
    end if
    written = _u32le4(writtenRaw)
    if written <= 0 or written > remaining then return _fsErr(operation + ": write made no progress") end if
    position = position + written
  end while
  return true
end function

/// Write a complete byte buffer from its beginning.
/// @internal
function _writeAllHandle(h, data, operation)
  return _writeAllHandleFrom(h, data, 0, operation)
end function

/// Write all bytes to a file (overwrites if it exists).
/// @param path Path to operate on.
/// @param data Data to process.
function writeAllBytes(path, data)
  if typeof(path) != "string" or typeof(data) != "bytes" then
    return _fsErr("writeAllBytes: invalid args")
  end if

  h = _openWriteAlways(path)
  if typeof(h) == "error" then
    return _fsErr("writeAllBytes: " + h.message)
  end if

  result = _writeAllHandle(h, data, "writeAllBytes")
  CloseHandle(h)
  return result
end function

/// Read all bytes from a file.
/// @param path Path to operate on.
function readAllBytes(path)
  if typeof(path) != "string" then
    return _fsErr("readAllBytes: invalid args")
  end if

  h = CreateFileW(
  path,
  std.fs.Access.GENERIC_READ,
  std.fs.Share.FILE_SHARE_READ,
  0,
  std.fs.Creation.OPEN_EXISTING,
  std.fs.FileAttr.FILE_ATTRIBUTE_NORMAL,
  0
)
  if h == std.fs.INVALID_HANDLE_VALUE then
    return _fsErr("readAllBytes: CreateFileW failed")
  end if

  // --- file size (u64) via GetFileSizeEx ---
  sz8 = bytes(8)
  ok = GetFileSizeEx(h, sz8)
  if ok == false then
    CloseHandle(h)
    return _fsErr("readAllBytes: GetFileSizeEx failed")
  end if

  lo = sz8[0] |(sz8[1] << 8) |(sz8[2] << 16) |(sz8[3] << 24)
  hi = sz8[4] |(sz8[5] << 8) |(sz8[6] << 16) |(sz8[7] << 24)

  if hi != 0 or lo > 0x7FFFFFFF then
    CloseHandle(h)
    return _fsErr("readAllBytes: file too large")
  end if

  size = lo

  // --- single big allocation ---
  output = bytes(size)

  // Read straight into the final array. Its local reference remains rooted
  // throughout the synchronous native call.
  br4 = bytes(std.fs.DWORD_SIZE)

  pos = 0
  while pos < size
    toRead = size - pos
    if toRead > std.fs.READ_CHUNK_SIZE then
      toRead = std.fs.READ_CHUNK_SIZE
    end if

    ok = ReadFilePointer(h, nativeBytesPtr(output) + pos, toRead, br4, 0)
    if ok == false then
      CloseHandle(h)
      return _fsErr("readAllBytes: ReadFile failed")
    end if

    n = _u32le4(br4)
    if n <= 0 then
      break
    end if

    pos = pos + n
  end while

  CloseHandle(h)

  if pos != size then
    output = slice(output, 0, pos)
  end if

  return output
end function

/// Write all text to a file (overwrites if it exists).
/// @param path Path to operate on.
/// @param text Text to process.
function writeAllText(path, text)
  if typeof(path) != "string" or typeof(text) != "string" then
    return _fsErr("writeAllText: invalid args")
  end if

  h = _openWriteAlways(path)
  if typeof(h) == "error" then
    return _fsErr("writeAllText: " + h.message)
  end if

  n = len(text)
  if n > 0x7FFFFFFF then
    result = _writeAllHandle(h, bytes(text), "writeAllText")
    CloseHandle(h)
    return result
  end if
  bw4 = bytes(std.fs.DWORD_SIZE)
  ok = WriteFileCStr(h, text, n, bw4, 0)
  if ok == false then
    CloseHandle(h)
    return _fsErr("writeAllText: WriteFile failed")
  end if

  written = _u32le4(bw4)
  if written > n then
    CloseHandle(h)
    return _fsErr("writeAllText: invalid write count")
  end if
  if written < n then
    // Keep the fast C-string path for ordinary writes, but finish a short
    // native write from the exact byte offset rather than silently truncating.
    result = _writeAllHandleFrom(h, bytes(text), written, "writeAllText")
    CloseHandle(h)
    return result
  end if
  CloseHandle(h)

  return true
end function

/// Read all text from a file (assumes UTF-8).
/// @param path Path to operate on.
function readAllText(path)
  if typeof(path) != "string" then
    return _fsErr("readAllText: invalid args")
  end if

  h = CreateFileW(
  path,
  std.fs.Access.GENERIC_READ,
  std.fs.Share.FILE_SHARE_READ,
  0,
  std.fs.Creation.OPEN_EXISTING,
  std.fs.FileAttr.FILE_ATTRIBUTE_NORMAL,
  0
)
  if h == std.fs.INVALID_HANDLE_VALUE then
    return _fsErr("readAllText: CreateFileW failed")
  end if

  // --- file size (u64) via GetFileSizeEx ---
  sz8 = bytes(8)
  ok = GetFileSizeEx(h, sz8)
  if ok == false then
    CloseHandle(h)
    return _fsErr("readAllText: GetFileSizeEx failed")
  end if

  lo = sz8[0] |(sz8[1] << 8) |(sz8[2] << 16) |(sz8[3] << 24)
  hi = sz8[4] |(sz8[5] << 8) |(sz8[6] << 16) |(sz8[7] << 24)

  if hi != 0 or lo > 0x7FFFFFFF then
    CloseHandle(h)
    return _fsErr("readAllText: file too large")
  end if

  size = lo

  // Empty file -> empty string (avoid decode(bytes(0)) yielding void)
  if size == 0 then
    CloseHandle(h)
    return ""
  end if

  // --- single big allocation ---
  output = bytes(size)

  // Read straight into the final array rather than copying each chunk.
  br4 = bytes(std.fs.DWORD_SIZE)

  pos = 0
  while pos < size
    toRead = size - pos
    if toRead > std.fs.READ_CHUNK_SIZE then
      toRead = std.fs.READ_CHUNK_SIZE
    end if

    ok = ReadFilePointer(h, nativeBytesPtr(output) + pos, toRead, br4, 0)
    if ok == false then
      CloseHandle(h)
      return _fsErr("readAllText: ReadFile failed")
    end if

    n = _u32le4(br4)
    if n <= 0 then
      break
    end if

    pos = pos + n
  end while

  CloseHandle(h)

  if pos != size then
    output = slice(output, 0, pos)
  end if

  t = decode(output)
  if typeof(t) == "void" then
    return _fsErr("readAllText: decode failed (not UTF-8?)")
  end if
  return t
end function

/// Copy a file.
/// @param sourcePath Value supplied for `sourcePath`.
/// @param destPath Value supplied for `destPath`.
/// @param overwrite Value supplied for `overwrite`.
function copyFile(sourcePath, destPath, overwrite)
  if typeof(sourcePath) != "string" or typeof(destPath) != "string" then
    return _fsErr("copyFile: invalid args")
  end if
  if typeof(overwrite) != "bool" then
    overwrite = false
  end if
  if exists(sourcePath) == false then
    return _fsErr("copyFile: source not found")
  end if

  // CopyFileW uses a fail-if-exists flag.
  ok = CopyFileW(sourcePath, destPath, overwrite == false)
  if ok == false then
    return _fsErr("copyFile: CopyFileW failed")
  end if
  return true
end function

/// Move/rename a file.
/// @param sourcePath Value supplied for `sourcePath`.
/// @param destPath Value supplied for `destPath`.
/// @param overwrite Value supplied for `overwrite`.
function moveFile(sourcePath, destPath, overwrite)
  if typeof(sourcePath) != "string" or typeof(destPath) != "string" then
    return _fsErr("moveFile: invalid args")
  end if
  if typeof(overwrite) != "bool" then
    overwrite = false
  end if
  if exists(sourcePath) == false then
    return _fsErr("moveFile: source not found")
  end if

  if overwrite and exists(destPath) then
    if delete(destPath) == false then
      return _fsErr("moveFile: failed to delete destination")
    end if
  end if

  ok = MoveFileW(sourcePath, destPath)
  if ok == false then
    return _fsErr("moveFile: MoveFileW failed")
  end if
  return true
end function

/// Get the size of a file in bytes.
/// @param path Path to operate on.
function fileSize(path)
  if typeof(path) != "string" then
    return _fsErr("fileSize: invalid args")
  end if

  h = CreateFileW(path, std.fs.Access.GENERIC_READ, std.fs.Share.FILE_SHARE_READ, 0, std.fs.Creation.OPEN_EXISTING, std.fs.FileAttr.FILE_ATTRIBUTE_NORMAL, 0)
  if h == std.fs.INVALID_HANDLE_VALUE then
    return _fsErr("fileSize: CreateFileW failed")
  end if

  sizeBuf = bytes(8)
  ok = GetFileSizeEx(h, sizeBuf)
  CloseHandle(h)
  if ok == false then
    return _fsErr("fileSize: GetFileSizeEx failed")
  end if

  return _u64le8(sizeBuf)
end function

/// Append bytes without reading or rewriting the existing file.
/// @param path Path to operate on.
/// @param data Data to process.
function appendAllBytes(path, data)
  if typeof(path) != "string" or typeof(data) != "bytes" then
    return _fsErr("appendAllBytes: invalid args")
  end if

  h = _openAppend(path)
  if typeof(h) == "error" then return h end if
  result = _writeAllHandle(h, data, "appendAllBytes")
  CloseHandle(h)
  return result
end function

/// Append UTF-8 text without reading or rewriting the existing file.
/// @param path Path to operate on.
/// @param text Text to process.
function appendAllText(path, text)
  if typeof(path) != "string" or typeof(text) != "string" then
    return _fsErr("appendAllText: invalid args")
  end if

  return appendAllBytes(path, bytes(text))
end function

/// Read a file as lines (split by '\n', trims a trailing '\r').
/// @param path Path to operate on.
function readAllLines(path)
  t = readAllText(path)
  if typeof(t) == "error" then
    return t
  end if

  // Keep empty trailing line behavior consistent with std.string.split.
  lines = s.split(t, "\n")
  if typeof(lines) == "void" then
    return []
  end if

  i = 0
  while i < len(lines)
    line = lines[i]
    // trim a single trailing CR
    if len(line) > 0 and s.endsWith(line, "\r") then
      lines[i] = s.substr(line, 0, len(line) - 1)
    end if
    i = i + 1
  end while

  return lines
end function
#endif
