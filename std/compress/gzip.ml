// SPDX-License-Identifier: Apache-2.0
//! RFC 1952 gzip framing, including concatenated members.
package std.compress.gzip

import std.bytes as by
import std.checksum.crc32 as crc
import std.compress.deflate as deflate
import std.ds.list as lists

/// Read a gzip member header and return the first compressed byte offset.
/// @internal
function _payloadOffset(data, start)
  if not deflate._hasRange(data, start, 10) then return deflate._error("truncated gzip header") end if
  flags = data[start + 3]
  if data[start] != 0x1F or data[start + 1] != 0x8B or data[start + 2] != 8 or (flags & 0xE0) != 0 then
    return deflate._error("invalid gzip header")
  end if
  offset = start + 10
  if (flags & 4) != 0 then
    if not deflate._hasRange(data, offset, 2) then return deflate._error("truncated gzip extra field") end if
    offset = offset + 2 + by.readU16LE(data, offset)
    if offset > len(data) then return deflate._error("truncated gzip extra field") end if
  end if
  for bit = 3 to 4
    if (flags & (1 << bit)) != 0 then
      while offset < len(data) and data[offset] != 0
        offset = offset + 1
      end while
      if offset >= len(data) then return deflate._error("unterminated gzip text field") end if
      offset = offset + 1
    end if
  end for
  if (flags & 2) != 0 then
    if not deflate._hasRange(data, offset, 2) or (crc.computeRange(data, start, offset - start) & 0xFFFF) != by.readU16LE(data, offset) then
      return deflate._error("invalid gzip header checksum")
    end if
    offset = offset + 2
  end if
  return offset
end function

/// Decode one or more complete gzip members, checking size and CRC-32.
/// @param data Gzip-framed DEFLATE.
/// @param maximumBytes Hard limit on combined decoded output.
function decode(data, maximumBytes)
  if typeof(data) != "bytes" or len(data) == 0 then return deflate._error("expected a gzip stream") end if
  if typeof(maximumBytes) != "int" or maximumBytes < 0 or maximumBytes > 0x7FFFFFFF then return deflate._error("invalid decoded size limit") end if
  parts = lists.List.new()
  start = 0
  total = 0
  while start < len(data)
    payload = try(_payloadOffset(data, start))
    if typeof(payload) == "error" then return payload end if
    result = try(deflate._inflateRaw(data, payload, maximumBytes - total, 32768))
    if typeof(result) == "error" then return result end if
    trailer = payload + result[1]
    if not deflate._hasRange(data, trailer, 8) then return deflate._error("truncated gzip trailer") end if
    member = result[0]
    if by.readU32LE(data, trailer + 4) != len(member) or by.readU32LE(data, trailer) != crc.compute(member) then return deflate._error("gzip size or CRC-32 mismatch") end if
    total = total + len(member)
    start = trailer + 8
    if start == len(data) and parts.len() == 0 then return member end if
    if len(member) > 0 then parts.add(member) end if
  end while
  output = bytes(total, 0)
  offset = 0
  if parts.len() > 0 then
    for index = 0 to parts.len() - 1
      member = parts.get(index)
      copyBytes(output, offset, member, 0, len(member))
      offset = offset + len(member)
    end for
  end if
  return output
end function

/// Wrap interoperable uncompressed DEFLATE blocks in one gzip member.
/// @param data Source bytes.
function encodeStored(data)
  payload = try(deflate.encodeStored(data))
  if typeof(payload) == "error" then return payload end if
  return _frame(data, payload)
end function

/// Compress bytes into a single gzip member.
/// @param data Source bytes.
function encode(data)
  payload = try(deflate.encode(data))
  if typeof(payload) == "error" then return payload end if
  return _frame(data, payload)
end function

/// Attach the gzip header, size and CRC-32 trailer.
/// @internal
function _frame(data, payload)
  if len(payload) > 0x7FFFFFFF - 18 then return deflate._error("encoded stream is too large") end if
  output = bytes(len(payload) + 18, 0)
  output[0] = 0x1F
  output[1] = 0x8B
  output[2] = 8
  output[9] = 255
  copyBytes(output, 10, payload, 0, len(payload))
  by.writeU32LE(output, len(output) - 8, crc.compute(data))
  by.writeU32LE(output, len(output) - 4, len(data))
  return output
end function
