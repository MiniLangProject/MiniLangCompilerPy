// SPDX-License-Identifier: Apache-2.0
//! RFC 1950 zlib framing for the portable DEFLATE codec.
package std.compress.zlib

import std.bytes as by
import std.compress.deflate as deflate

/// Decode a complete zlib stream, checking its Adler-32 trailer.
/// @param data Zlib-framed DEFLATE.
/// @param maximumBytes Hard limit on decoded output.
function decode(data, maximumBytes)
  if not deflate._hasRange(data, 0, 6) then return deflate._error("truncated zlib stream") end if
  method = data[0]
  flags = data[1]
  if (method & 15) != 8 or (method >> 4) > 7 or ((method << 8) | flags) % 31 != 0 then
    return deflate._error("invalid zlib header")
  end if
  if (flags & 32) != 0 then return deflate._error("zlib preset dictionary is unsupported") end if
  result = try(deflate._inflateRaw(data, 2, maximumBytes, 1 << (8 + (method >> 4))))
  if typeof(result) == "error" then return result end if
  trailer = 2 + result[1]
  if len(data) - trailer != 4 then return deflate._error("invalid zlib trailer or trailing bytes") end if
  if by.readU32BE(data, trailer) != deflate._adler32(result[0]) then return deflate._error("zlib Adler-32 mismatch") end if
  return result[0]
end function

/// Wrap interoperable uncompressed DEFLATE blocks in a zlib stream.
/// @param data Source bytes.
function encodeStored(data)
  payload = try(deflate.encodeStored(data))
  if typeof(payload) == "error" then return payload end if
  return _frame(data, payload)
end function

/// Compress bytes in zlib format.
/// @param data Source bytes.
function encode(data)
  payload = try(deflate.encode(data))
  if typeof(payload) == "error" then return payload end if
  return _frame(data, payload)
end function

/// Attach the zlib header and Adler-32 trailer.
/// @internal
function _frame(data, payload)
  if len(payload) > 0x7FFFFFFF - 6 then return deflate._error("encoded stream is too large") end if
  output = bytes(len(payload) + 6, 0)
  output[0] = 0x78
  output[1] = 1
  copyBytes(output, 2, payload, 0, len(payload))
  by.writeU32BE(output, len(output) - 4, deflate._adler32(data))
  return output
end function
