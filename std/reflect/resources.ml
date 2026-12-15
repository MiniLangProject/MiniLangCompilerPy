//! Read portable embedded resources from an executable or library as data.
package std.reflect.resources

import std.io.file as fileio
import std.checksum.crc32 as crc32
import std.ds.list as lists
import std.reflect._module_image as image
import std.process as process

const MAGIC = "MLRES001"
const FOOTER_SIZE = 24
const MAX_COUNT = 4096
const MAX_BYTES = 268435456
const MAX_DIRECTORY = 1093632

struct ResourceInfo
  name as string
  size as int
end struct

function _invalid()
  return error(1663, "Malformed MiniLang resource directory")
end function

function validName(name)
  if typeof(name) != "string" then return false end if
  raw = bytes(name)
  if len(raw) == 0 or len(raw) > 255 then return false end if
  for each c in raw
    if (c >= 65 and c <= 90) or (c >= 97 and c <= 122) or (c >= 48 and c <= 57) then continue end if
    if c != 46 and c != 95 and c != 45 and c != 47 then return false end if
  end for
  return true
end function

/// The native module footer remains at EOF so existing imports still work.
function _contentEnd(file, length)
  if length < image.FOOTER_SIZE then return length end if
  tail = bytes(image.FOOTER_SIZE, 0)
  fileio.readExactAt(file, length - len(tail), tail, 0, len(tail))
  if bytesCompare(slice(tail, 0, 8), bytes(image.MAGIC)) != 0 then return length end if
  count = image._u32(tail, 12)
  if image._u32(tail, 8) != image.VERSION or count > image.MAX_PAYLOAD or count > length - len(tail) then
    return _invalid()
  end if
  return length - len(tail) - count
end function

function _directory(file)
  endOffset = _contentEnd(file, fileio.size(file))
  if endOffset < FOOTER_SIZE then return [0, []] end if
  footer = bytes(FOOTER_SIZE, 0)
  fileio.readExactAt(file, endOffset - FOOTER_SIZE, footer, 0, FOOTER_SIZE)
  if bytesCompare(slice(footer, 0, 8), bytes(MAGIC)) != 0 then return [0, []] end if
  count = image._u32(footer, 12)
  payload = image._u32(footer, 16)
  if image._u32(footer, 8) != 1 or count == 0 or count > MAX_DIRECTORY or payload > MAX_BYTES or count + payload > endOffset - FOOTER_SIZE then
    return _invalid()
  end if
  directoryOffset = endOffset - FOOTER_SIZE - count
  directory = bytes(count, 0)
  fileio.readExactAt(file, directoryOffset, directory, 0, count)
  if crc32.compute(directory) != image._u32(footer, 20) then return _invalid() end if
  pos = 0
  nextOffset = 0
  previous = ""
  entries = lists.List.new()
  while pos < count
    if count - pos < 12 or entries.len() >= MAX_COUNT then return _invalid() end if
    offset = image._u32(directory, pos)
    size = image._u32(directory, pos + 4)
    nameSize = image._u32(directory, pos + 8)
    pos = pos + 12
    if offset != nextOffset or size > payload - offset or nameSize < 1 or nameSize > 255 or nameSize > count - pos then
      return _invalid()
    end if
    raw = slice(directory, pos, nameSize)
    if not image.valid_utf8(raw, 0, nameSize) then return _invalid() end if
    name = decode(raw)
    if not validName(name) or bytesCompare(bytes(previous), raw) >= 0 then return _invalid() end if
    entries.add([name, offset, size])
    previous = name
    nextOffset = offset + size
    pos = pos + nameSize
  end while
  if nextOffset != payload then return _invalid() end if
  return [directoryOffset - payload, entries.toArray()]
end function

function _withFile(path, reader)
  file = fileio.openRead(path)
  result = try(reader(file))
  closed = try(fileio.close(file))
  if typeof(result) == "error" then return result end if
  if typeof(closed) == "error" then return closed end if
  return result
end function

function _list(file)
  table = _directory(file)
  entries = table[1]
  result = array(len(entries))
  index = 0
  for each entry in entries
    result[index] = ResourceInfo(entry[0], entry[2])
    index = index + 1
  end for
  return result
end function

/// Enumerate names and sizes without loading or initializing the image.
function list(path = "")
  if path == "" then path = process.executablePath() end if
  return _withFile(path, _list)
end function

function _read(file, name)
  table = _directory(file)
  for each entry in table[1]
    if entry[0] != name then continue end if
    data = bytes(entry[2], 0)
    fileio.readExactAt(file, table[0] + entry[1], data, 0, len(data))
    return data
  end for
  return error(1663, "MiniLang resource not found " + name)
end function

/// Return an owned byte array. An empty path means the running executable.
function readBytes(path, name)
  if path == "" then path = process.executablePath() end if
  return _withFile(path, function(file) => _read(file, name))
end function

/// Decode a resource as strict UTF-8.
function readText(path, name)
  raw = readBytes(path, name)
  if not image.valid_utf8(raw, 0, len(raw)) then return error(1663, "Resource is not UTF-8 " + name) end if
  return decode(raw)
end function
