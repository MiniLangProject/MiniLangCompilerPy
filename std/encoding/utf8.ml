// SPDX-License-Identifier: Apache-2.0
//! Strict UTF-8 conversion and Unicode scalar operations.
package std.encoding.utf8

/// Error for invalid UTF-8, scalars and ranges.
const UTF8_ERR = 2720

/// Decode one scalar packed with its width, or return -1 for malformed UTF-8.
/// @internal
function _scalar(data, offset)
  first = data[offset]
  if first < 0x80 then return (first << 3) | 1 end if
  if first < 0xC2 or first > 0xF4 then return -1 end if
  width = 2
  minimum = 0x80
  value = first & 0x1F
  if first >= 0xF0 then
    width = 4
    minimum = 0x10000
    value = first & 7
  else if first >= 0xE0 then
    width = 3
    minimum = 0x800
    value = first & 15
  end if
  if width > len(data) - offset then return -1 end if
  for index = offset + 1 to offset + width - 1
    next = data[index]
    if (next & 0xC0) != 0x80 then return -1 end if
    value = (value << 6) | (next & 0x3F)
  end for
  if value < minimum or value > 0x10FFFF or (value >= 0xD800 and value <= 0xDFFF) then return -1 end if
  return (value << 3) | width
end function

/// Report a malformed sequence using its starting byte offset.
/// @internal
function _invalid(offset)
  return error(UTF8_ERR, "invalid UTF-8 at byte " + offset)
end function

/// Check a string or byte buffer for well-formed UTF-8.
/// @param value String or bytes to validate.
function isValid(value)
  if typeof(value) == "string" then value = bytes(value) end if
  if typeof(value) != "bytes" then return false end if
  offset = 0
  while offset < len(value)
    item = _scalar(value, offset)
    if item < 0 then return false end if
    offset = offset + (item & 7)
  end while
  return true
end function

/// Turn a validated byte buffer into a string, preserving embedded NULs.
/// @param data UTF-8 bytes.
function decodeBytes(data)
  if typeof(data) != "bytes" then return error(UTF8_ERR, "expected UTF-8 bytes") end if
  offset = 0
  while offset < len(data)
    item = _scalar(data, offset)
    if item < 0 then return _invalid(offset) end if
    offset = offset + (item & 7)
  end while
  return decode(data)
end function

/// Encode one Unicode scalar as a string.
/// @param value Unicode code point excluding surrogate values.
function encode(value)
  if typeof(value) != "int" or value < 0 or value > 0x10FFFF or (value >= 0xD800 and value <= 0xDFFF) then
    return error(UTF8_ERR, "expected a Unicode scalar")
  end if
  if value < 0x80 then return decode(bytes([value])) end if
  if value < 0x800 then return decode(bytes([0xC0 | (value >> 6), 0x80 | (value & 0x3F)])) end if
  if value < 0x10000 then return decode(bytes([0xE0 | (value >> 12), 0x80 | ((value >> 6) & 0x3F), 0x80 | (value & 0x3F)])) end if
  return decode(bytes([0xF0 | (value >> 18), 0x80 | ((value >> 12) & 0x3F), 0x80 | ((value >> 6) & 0x3F), 0x80 | (value & 0x3F)]))
end function

/// An owned cursor over the UTF-8 bytes of a string.
struct Cursor
  /// Bytes of the original string.
  data
  /// Byte index of the next scalar or the malformed sequence.
  offset

  /// Return the next code point, void at EOF, or an error for malformed UTF-8.
  function next()
    if this.offset == len(this.data) then return end if
    item = _scalar(this.data, this.offset)
    if item < 0 then return _invalid(this.offset) end if
    this.offset = this.offset + (item & 7)
    return item >> 3
  end function
end struct

/// Open a cursor that iterates over Unicode scalars.
/// @param text UTF-8 string.
function cursor(text)
  if typeof(text) != "string" then return error(UTF8_ERR, "expected a UTF-8 string") end if
  return Cursor(bytes(text), 0)
end function

/// Count Unicode scalars, returning an error for malformed UTF-8.
/// @param text UTF-8 string.
function length(text)
  if typeof(text) != "string" then return error(UTF8_ERR, "expected a UTF-8 string") end if
  data = bytes(text)
  offset = 0
  count = 0
  while offset < len(data)
    item = _scalar(data, offset)
    if item < 0 then return _invalid(offset) end if
    offset = offset + (item & 7)
    count = count + 1
  end while
  return count
end function

/// Slice by Unicode scalar index, clamping the range at the end of the string.
/// @param text UTF-8 string.
/// @param start Nonnegative index of the first scalar.
/// @param count Maximum number of scalars.
function sub(text, start, count)
  if typeof(text) != "string" then return error(UTF8_ERR, "expected a UTF-8 string") end if
  if typeof(start) != "int" or typeof(count) != "int" or start < 0 or count < 0 then
    return error(UTF8_ERR, "invalid scalar range")
  end if
  data = bytes(text)
  first = len(data)
  last = first
  index = 0
  offset = 0
  while offset < len(data)
    item = _scalar(data, offset)
    if item < 0 then return _invalid(offset) end if
    if index == start then first = offset end if
    if index >= start and index - start == count then last = offset end if
    offset = offset + (item & 7)
    index = index + 1
  end while
  return stringSlice(text, first, last - first)
end function

/// Reverse Unicode scalars while preserving the original UTF-8 of each scalar.
/// @param text UTF-8 string.
function reverse(text)
  if typeof(text) != "string" then return error(UTF8_ERR, "expected a UTF-8 string") end if
  data = bytes(text)
  output = bytes(len(data), 0)
  offset = 0
  while offset < len(data)
    item = _scalar(data, offset)
    if item < 0 then return _invalid(offset) end if
    width = item & 7
    copyBytes(output, len(data) - offset - width, data, offset, width)
    offset = offset + width
  end while
  return decode(output)
end function
