// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Bounded data-only reader shared by discovery and the native compiler.
package std.reflect._module_image
import std.checksum.crc32 as crc32
import std.checksum.crc32c as crc32c
import std.io.file as fileio

const MAGIC = "MLNMIR01"
const VERSION = 1
const MAX_PAYLOAD = 67108864
const MAX_DEPTH = 128
const MAX_NODES = 2000000
const FOOTER_SIZE = 24

/// Bounded cursor over one encoded metadata payload.
struct Reader
  /// Encoded payload bytes being consumed.
  data,
  /// Current read offset inside the payload.
  pos,
  /// Cleared as soon as malformed input is detected.
  valid,
  /// Remaining node budget for nested values.
  remaining,
end struct

/// @internal
/// Decode one little-endian unsigned integer of the given width.
function _number(reader, width)
  if not reader.valid or reader.pos > len(reader.data) - width then
    reader.valid = false
    return 0
  end if
  number = 0
  for i = 0 to width - 1
    number = number | (reader.data[reader.pos + i] << (8 * i))
  end for
  reader.pos = reader.pos + width
  return number
end function

/// Use a distinct compiler diagnostic family for malformed module metadata.
/// @internal
function _error(message)
  return error(1661, message)
end function

/// Validate Unicode before a raw byte sequence becomes a metadata string.
/// @param raw Byte buffer containing the candidate text.
/// @param start Index of the first byte to validate.
/// @param count Number of bytes to validate.
function valid_utf8(raw, start, count)
  stop = start + count
  i = start
  while i < stop
    first = raw[i]
    if first < 128 then
      i = i + 1
      continue
    end if
    width = 0
    lower = 128
    upper = 191
    if first >= 194 and first <= 223 then
      width = 2
    else if first >= 224 and first <= 239 then
      width = 3
      if first == 224 then lower = 160 end if
      if first == 237 then upper = 159 end if
    else if first >= 240 and first <= 244 then
      width = 4
      if first == 240 then lower = 144 end if
      if first == 244 then upper = 143 end if
    else
      return false
    end if
    if i > stop - width then return false end if
    second = raw[i + 1]
    if second < lower or second > upper then return false end if
    j = 2
    while j < width
      next_byte = raw[i + j]
      if next_byte < 128 or next_byte > 191 then return false end if
      j = j + 1
    end while
    i = i + width
  end while
  return true
end function

/// Read canonical signed61 integers and strict UTF-8 before constructing data.
/// @internal
function _read_data(reader, depth)
  if not reader.valid or depth > MAX_DEPTH or reader.remaining <= 0 then reader.valid = false; return end if
  reader.remaining = reader.remaining - 1
  tag = _number(reader, 2)
  if not reader.valid then return end if
  if tag == 0 then return end if
  if tag == 1 then return false end if
  if tag == 2 then return true end if
  if tag == 3 then
    if reader.pos > len(reader.data) - 8 then reader.valid = false; return end if
    high = reader.data[reader.pos + 7] & 240
    if high != 0 and high != 240 then reader.valid = false; return end if
    return _number(reader, 8)
  end if
  if tag == 4 or tag == 5 then
    count = _number(reader, 4)
    if not reader.valid or count > len(reader.data) - reader.pos then reader.valid = false; return end if
    if tag == 4 and not valid_utf8(reader.data, reader.pos, count) then reader.valid = false; return end if
    raw = slice(reader.data, reader.pos, count)
    reader.pos = reader.pos + count
    if tag == 4 then return decode(raw) end if
    return raw
  end if
  if tag == 6 then
    count = _number(reader, 4)
    if not reader.valid or count > reader.remaining or count > (len(reader.data) - reader.pos) / 2 then reader.valid = false; return end if
    result = array(count)
    if count > 0 then
      for i = 0 to count - 1
        result[i] = _read_data(reader, depth + 1)
        if not reader.valid then return end if
      end for
    end if
    return result
  end if
  reader.valid = false
  return
end function

/// Reject malformed records, including invalid UTF-8, range wrap and suffixes.
/// @param raw Encoded payload bytes to decode.
function decode_data(raw)
  if typeof(raw) != "bytes" or len(raw) > MAX_PAYLOAD then return _error("Invalid MiniLang module payload size") end if
  reader = Reader(raw, 0, true, MAX_NODES)
  result = _read_data(reader, 0)
  if not reader.valid or reader.pos != len(raw) then return _error("Malformed MiniLang module data") end if
  return result
end function

/// Read a little-endian word after the caller has checked its whole range.
/// @internal
function _u16(raw, offset)
  return raw[offset] | (raw[offset + 1] << 8)
end function

/// Read a little-endian dword after the caller has checked its whole range.
/// @internal
function _u32(raw, offset)
  return raw[offset] | (raw[offset + 1] << 8) | (raw[offset + 2] << 16) | (raw[offset + 3] << 24)
end function

/// Recognize a PE image without accepting another image type by extension.
/// @internal
function _is_pe(raw)
  return len(raw) >= 2 and raw[0] == 77 and raw[1] == 90
end function

/// Inspect the shared-image header without loading or initializing the image.
/// @param image Header bytes of the candidate library.
function image_target(image)
  if typeof(image) != "bytes" then return _error("MiniLang module image must be bytes") end if
  if len(image) >= 4 and image[0] == 127 and image[1] == 69 and image[2] == 76 and image[3] == 70 then
    if len(image) < 64 then return _error("Truncated MiniLang ELF header") end if
    if image[4] != 2 or image[5] != 1 or image[6] != 1 or _u16(image, 16) != 3 or _u16(image, 18) != 62 or _u32(image, 20) != 1 then
      return _error("MiniLang module requires an x86-64 ELF shared library")
    end if
    return "linux-x64"
  end if
  if _is_pe(image) then
    if len(image) < 64 then return _error("Truncated MiniLang DLL header") end if
    offset = _u32(image, 60)
    if offset > len(image) - 26 then return _error("Truncated MiniLang PE header") end if
    if image[offset] != 80 or image[offset + 1] != 69 or image[offset + 2] != 0 or image[offset + 3] != 0 or
       _u16(image, offset + 4) != 0x8664 or (_u16(image, offset + 22) & 0x2000) == 0 or _u16(image, offset + 24) != 0x20B then
      return _error("MiniLang module requires an x86-64 Windows DLL")
    end if
    return "windows-x64"
  end if
  return _error("MiniLang module is not a PE DLL or ELF shared library")
end function

/// Read only the bounded header, including an out-of-page PE signature.
/// @param file Open file handle positioned at the image start.
/// @param image_size Total size of the image being inspected.
function read_header(file, image_size)
  count = image_size
  if count > 4096 then count = 4096 end if
  header = bytes(count, 0)
  read = try(fileio.readExactAt(file, 0, header, 0, count))
  if typeof(read) == "error" then return read end if
  if _is_pe(header) and len(header) >= 64 then
    required = _u32(header, 60) + 26
    if required > image_size or required > MAX_PAYLOAD then return _error("Invalid MiniLang PE header size") end if
    if required > len(header) then
      header = bytes(required, 0)
      read = try(fileio.readExactAt(file, 0, header, 0, required))
      if typeof(read) == "error" then return read end if
    end if
  end if
  return header
end function

/// Work on an owned file handle; the public wrapper closes every error path.
/// @internal
function _read_module_file(file, target)
  size = try(fileio.size(file))
  if typeof(size) == "error" then return size end if
  if size < FOOTER_SIZE then return _error("Library has no MiniLang module information; use extern for foreign libraries") end if
  footer = bytes(FOOTER_SIZE, 0)
  read = try(fileio.readExactAt(file, size - FOOTER_SIZE, footer, 0, FOOTER_SIZE))
  if typeof(read) == "error" then return read end if
  if decode(slice(footer, 0, 8)) != MAGIC then return _error("Library has no MiniLang module information; rebuild it with native import support, or use extern") end if
  version = _u32(footer, 8)
  length = _u32(footer, 12)
  if version != VERSION then return _error("Unsupported MiniLang module format " + version) end if
  if length > MAX_PAYLOAD or length > size - FOOTER_SIZE then return _error("Invalid MiniLang module payload length") end if
  start = size - FOOTER_SIZE - length
  header = try(read_header(file, start))
  if typeof(header) == "error" then return header end if
  actual_target = try(image_target(header))
  if typeof(actual_target) == "error" then return actual_target end if
  if typeof(target) == "string" and target != "" and target != actual_target then
    return _error("MiniLang library target " + actual_target + " does not match program target " + target)
  end if
  payload = bytes(length, 0)
  read = try(fileio.readExactAt(file, start, payload, 0, length))
  if typeof(read) == "error" then return read end if
  if crc32.compute(payload) != _u32(footer, 16) or crc32c.compute(payload) != _u32(footer, 20) then
    return _error("MiniLang module checksum mismatch")
  end if
  metadata = decode_data(payload)
  if typeof(metadata) != "array" or len(metadata) < 3 or metadata[2] != actual_target then
    return _error("MiniLang module metadata does not match the image target")
  end if
  return metadata
end function

/// Read metadata using bounded positional I/O, never a DLL loader or eval.
/// @param path File path of the native library.
/// @param target Required image target; empty accepts any supported target.
function read_module(path, target = "")
  file = try(fileio.openRead(path))
  if typeof(file) == "error" then return file end if
  result = try(_read_module_file(file, target))
  closed = try(fileio.close(file))
  if typeof(result) == "error" then return result end if
  if typeof(closed) == "error" then return closed end if
  return result
end function
