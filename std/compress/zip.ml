// SPDX-License-Identifier: Apache-2.0
//! Read classic single-disk ZIP archives from a byte buffer.
package std.compress.zip

import std.bytes as by
import std.checksum.crc32 as crc
import std.compress.deflate as deflate
import std.encoding.utf8 as utf8

/// One central-directory entry. Its name is metadata, not a local path.
struct Entry
  /// Entry name as UTF-8, or void if encoded in a legacy code page.
  name
  /// Original entry name bytes.
  nameBytes
  /// Compression method number.
  method
  /// Size of the compressed data.
  compressedSize
  /// Decoded entry size.
  size
  /// Expected CRC-32 of the decoded contents.
  checksum
  /// Offset of the local header.
  offset
end struct

/// An indexed ZIP archive backed by a caller-provided byte buffer.
struct Archive
  /// Input bytes, which must remain unchanged while the archive is in use.
  data
  /// Offset of the central directory.
  centralOffset
  /// Entries in central-directory order.
  entries

  /// Read and validate an entry by its index in entries.
  /// @param index Zero-based entry index.
  /// @param maximumBytes Hard limit on decoded output.
  function read(index, maximumBytes)
    if typeof(index) != "int" or index < 0 or index >= len(this.entries) then return deflate._error("invalid ZIP entry index") end if
    entry = this.entries[index]
    if typeof(maximumBytes) != "int" or maximumBytes < 0 or entry.size > maximumBytes then return deflate._error("ZIP entry exceeds configured limit") end if
    if entry.method != 0 and entry.method != 8 then return deflate._error("unsupported ZIP compression method") end if
    source = this.data
    header = entry.offset
    if header + 30 > this.centralOffset or by.readU32LE(source, header) != 0x04034B50 then return deflate._error("invalid ZIP local header") end if
    if (by.readU16LE(source, header + 6) & 0x2041) != 0 or by.readU16LE(source, header + 8) != entry.method then
      return deflate._error("ZIP local header conflicts with the directory")
    end if
    nameLength = by.readU16LE(source, header + 26)
    start = header + 30 + nameLength + by.readU16LE(source, header + 28)
    if start > this.centralOffset or entry.compressedSize > this.centralOffset - start then return deflate._error("invalid ZIP data range") end if
    if slice(source, header + 30, nameLength) != entry.nameBytes then return deflate._error("ZIP local name differs from directory") end if
    payload = void
    if entry.method == 8 then
      result = try(deflate._inflateRaw(source, start, entry.size, 32768))
      if typeof(result) == "error" then return result end if
      if result[1] != entry.compressedSize then return deflate._error("ZIP compressed size mismatch") end if
      payload = result[0]
    else
      if entry.compressedSize != entry.size then return deflate._error("ZIP stored size mismatch") end if
      payload = slice(source, start, entry.size)
    end if
    if len(payload) != entry.size or crc.compute(payload) != entry.checksum then return deflate._error("ZIP size or CRC-32 mismatch") end if
    return payload
  end function
end struct

/// Find the end-of-central-directory record within the maximum comment length.
/// @internal
function _endRecord(data)
  offset = len(data) - 22
  lower = offset - 65535
  if lower < 0 then lower = 0 end if
  while offset >= lower
    if by.readU32LE(data, offset) == 0x06054B50 and by.readU16LE(data, offset + 20) == len(data) - offset - 22 then return offset end if
    offset = offset - 1
  end while
  return -1
end function

/// Index a classic ZIP archive. Supports stored and DEFLATE data.
/// @param data Entire ZIP archive, kept by the returned Archive.
function open(data)
  if typeof(data) != "bytes" or len(data) < 22 then return deflate._error("truncated ZIP archive") end if
  tail = _endRecord(data)
  if tail < 0 then return deflate._error("missing ZIP directory") end if
  count = by.readU16LE(data, tail + 10)
  if by.readU32LE(data, tail + 4) != 0 or by.readU16LE(data, tail + 8) != count then return deflate._error("multi-disk ZIP is unsupported") end if
  length = by.readU32LE(data, tail + 12)
  start = by.readU32LE(data, tail + 16)
  if count == 0xFFFF or start == 0xFFFFFFFF or length == 0xFFFFFFFF then return deflate._error("ZIP64 is unsupported") end if
  if start > tail or length != tail - start or count * 46 > length then return deflate._error("invalid ZIP directory range") end if
  entries = array(count, void)
  position = start
  index = 0
  while index < count
    if tail - position < 46 or by.readU32LE(data, position) != 0x02014B50 then return deflate._error("invalid ZIP directory entry") end if
    flags = by.readU16LE(data, position + 8)
    if (flags & 0x2041) != 0 then return deflate._error("encrypted ZIP entries are unsupported") end if
    if by.readU16LE(data, position + 34) != 0 then return deflate._error("multi-disk ZIP entry is unsupported") end if
    compressed = by.readU32LE(data, position + 20)
    size = by.readU32LE(data, position + 24)
    offset = by.readU32LE(data, position + 42)
    if compressed == 0xFFFFFFFF or size == 0xFFFFFFFF or offset == 0xFFFFFFFF then return deflate._error("ZIP64 entry is unsupported") end if
    nameLength = by.readU16LE(data, position + 28)
    next = position + 46 + nameLength + by.readU16LE(data, position + 30) + by.readU16LE(data, position + 32)
    if nameLength == 0 or next > tail or offset + 30 > start then return deflate._error("invalid ZIP entry range") end if
    rawName = slice(data, position + 46, nameLength)
    name = void
    if utf8.isValid(rawName) then
      name = decode(rawName)
    else if (flags & 0x800) != 0 then
      return deflate._error("invalid UTF-8 ZIP entry name")
    end if
    entries[index] = Entry(name, rawName, by.readU16LE(data, position + 10), compressed, size, by.readU32LE(data, position + 16), offset)
    index = index + 1
    position = next
  end while
  if position != tail then return deflate._error("ZIP directory length mismatch") end if
  return Archive(data, start, entries)
end function
