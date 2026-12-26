// SPDX-License-Identifier: Apache-2.0

//! Portable raw DEFLATE codec. The decoder derives from MiniIDE's Apache-2.0
//! Git inflater and the MiniPixels PNG reader.

package std.compress.deflate

import std.bytes as by

/// Deflate decoding error code.
const DEFLATE_ERR = 2730
/// Maximum canonical Deflate Huffman code length.
const MAX_BITS = 15

/// Mutable least-significant-bit-first Deflate reader.
/// @internal
struct BitReader
  /// Compressed input bytes.
  data
  /// Next unread byte offset.
  position
  /// Buffered low-order bits.
  bits
  /// Number of buffered bits.
  bitCount
  /// Whether an invalid read occurred.
  failed
end struct

/// Canonical Deflate Huffman decoding table.
/// @internal
struct Huffman
  /// Number of symbols for each bit length.
  counts
  /// Symbols ordered by bit length and canonical code.
  symbols
  /// Whether the table is valid.
  valid
end struct

/// Little-endian bit writer for a fixed-Huffman DEFLATE block.
/// @internal
struct BitWriter
  /// Output storage.
  data
  /// Offset of the next complete byte.
  position
  /// Pending low-order bits.
  bits
  /// Number of pending bits.
  bitCount
end struct

/// Creates a consistent Deflate error value.
/// @param message Human-readable decoding failure.
/// @internal
function _error(message)
  return error(DEFLATE_ERR, message)
end function

/// Returns whether an exact byte range is available.
/// @param data Byte buffer to inspect.
/// @param offset Starting byte offset.
/// @param size Required byte count.
/// @internal
function _hasRange(data, offset, size)
  return typeof(data) == "bytes" and offset >= 0 and offset <= len(data) and size >= 0 and size <= len(data) - offset
end function

/// Reads bits from a Deflate stream.
/// @param reader Mutable bit reader.
/// @param count Number of low-order bits to consume.
/// @internal
function _readBits(reader, count)
  if count == 0 then return 0 end if
  while reader.bitCount < count
    if reader.position >= len(reader.data) then
      reader.failed = true
      return -1
    end if
    reader.bits = reader.bits | (reader.data[reader.position] << reader.bitCount)
    reader.position = reader.position + 1
    reader.bitCount = reader.bitCount + 8
  end while
  mask = (1 << count) - 1
  value = reader.bits & mask
  reader.bits = reader.bits >> count
  reader.bitCount = reader.bitCount - count
  return value
end function

/// Aligns a Deflate reader to the next byte boundary.
/// @param reader Mutable bit reader.
/// @internal
function _alignBits(reader)
  reader.bits = 0
  reader.bitCount = 0
end function

/// Builds a canonical Huffman table from symbol bit lengths.
/// @param lengths Bit length for every symbol.
/// @internal
function _buildHuffman(lengths, allowSingle)
  counts = array(MAX_BITS + 1, 0)
  symbolCount = len(lengths)
  for symbolValue = 0 to symbolCount - 1
    length = lengths[symbolValue]
    if length < 0 or length > MAX_BITS then return Huffman(counts, [], false) end if
    counts[length] = counts[length] + 1
  end for
  if counts[0] == symbolCount then return Huffman(counts, [], false) end if
  remaining = 1
  for length = 1 to MAX_BITS
    remaining = (remaining << 1) - counts[length]
    if remaining < 0 then return Huffman(counts, [], false) end if
  end for
  if remaining != 0 and not (allowSingle and counts[1] == 1 and counts[0] == symbolCount - 1) then
    return Huffman(counts, [], false)
  end if
  offsets = array(MAX_BITS + 1, 0)
  for length = 1 to MAX_BITS - 1
    offsets[length + 1] = offsets[length] + counts[length]
  end for
  symbols = array(symbolCount - counts[0], 0)
  for symbolValue = 0 to symbolCount - 1
    length = lengths[symbolValue]
    if length > 0 then
      symbols[offsets[length]] = symbolValue
      offsets[length] = offsets[length] + 1
    end if
  end for
  return Huffman(counts, symbols, true)
end function

/// Decodes one symbol from a canonical Deflate table.
/// @param reader Mutable bit reader.
/// @param table Canonical decoding table.
/// @internal
function _decodeSymbol(reader, table)
  if table.valid == false then return -1 end if
  code = 0
  first = 0
  symbolIndex = 0
  for length = 1 to MAX_BITS
    bit = _readBits(reader, 1)
    if bit < 0 then return -1 end if
    code = code | bit
    count = table.counts[length]
    if code < first + count then
      index = symbolIndex + (code - first)
      if index < 0 or index >= len(table.symbols) then return -1 end if
      return table.symbols[index]
    end if
    symbolIndex = symbolIndex + count
    first = (first + count) << 1
    code = code << 1
  end for
  return -1
end function

/// Creates the fixed Deflate literal/length table.
/// @internal
function _fixedLiteralTable()
  lengths = array(288, 0)
  for symbolValue = 0 to 143 lengths[symbolValue] = 8 end for
  for symbolValue = 144 to 255 lengths[symbolValue] = 9 end for
  for symbolValue = 256 to 279 lengths[symbolValue] = 7 end for
  for symbolValue = 280 to 287 lengths[symbolValue] = 8 end for
  return _buildHuffman(lengths, false)
end function

/// Creates the fixed Deflate distance table.
/// @internal
function _fixedDistanceTable()
  return _buildHuffman(array(32, 5), false)
end function

/// Reads dynamic Deflate Huffman tables.
/// @param reader Mutable bit reader positioned after the block type.
/// @internal
function _dynamicTables(reader)
  literalCount = _readBits(reader, 5) + 257
  distanceCount = _readBits(reader, 5) + 1
  codeCount = _readBits(reader, 4) + 4
  if reader.failed or literalCount > 286 then return _error("invalid dynamic deflate header") end if
  order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
  codeLengths = array(19, 0)
  for index = 0 to codeCount - 1
    codeLengths[order[index]] = _readBits(reader, 3)
  end for
  codeTable = _buildHuffman(codeLengths, false)
  if codeTable.valid == false then return _error("dynamic code-length table invalid") end if
  total = literalCount + distanceCount
  lengths = array(total, 0)
  offset = 0
  while offset < total
    symbolValue = _decodeSymbol(reader, codeTable)
    if symbolValue < 0 then return _error("dynamic code lengths truncated") end if
    if symbolValue <= 15 then
      lengths[offset] = symbolValue
      offset = offset + 1
    else
      repeat = 0
      value = 0
      if symbolValue == 16 then
        if offset <= 0 then return _error("repeat code has no previous length") end if
        repeat = _readBits(reader, 2) + 3
        value = lengths[offset - 1]
      else
        if symbolValue == 17 then
          repeat = _readBits(reader, 3) + 3
          value = 0
        else
          if symbolValue != 18 then return _error("dynamic repeat code invalid") end if
          repeat = _readBits(reader, 7) + 11
          value = 0
        end if
      end if
      if reader.failed or offset + repeat > total then return _error("dynamic repeat exceeds table") end if
      for index = 0 to repeat - 1
        lengths[offset] = value
        offset = offset + 1
      end for
    end if
  end while
  literalLengths = array(literalCount, 0)
  distanceLengths = array(distanceCount, 0)
  copyArray(literalLengths, 0, lengths, 0, literalCount)
  copyArray(distanceLengths, 0, lengths, literalCount, distanceCount)
  if literalLengths[256] == 0 then return _error("missing end-of-block symbol") end if
  literalTable = _buildHuffman(literalLengths, true)
  distanceTable = _buildHuffman(distanceLengths, true)
  noDistances = distanceCount == 1 and distanceLengths[0] == 0
  if not literalTable.valid or (not distanceTable.valid and not noDistances) then return _error("dynamic deflate table invalid") end if
  return [literalTable, distanceTable]
end function

/// DEFLATE table indexed by the decoded length or distance symbol.
/// @internal
LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]

/// DEFLATE table indexed by the decoded length or distance symbol.
/// @internal
LENGTH_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]

/// DEFLATE table indexed by the decoded length or distance symbol.
/// @internal
DISTANCE_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]

/// DEFLATE table indexed by the decoded length or distance symbol.
/// @internal
DISTANCE_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]

/// Computes an Adler-32 checksum over decoded zlib output.
/// @param data Uncompressed byte sequence.
/// @internal
function _adler32(data)
  a = 1
  b = 0
  if len(data) > 0 then
    for index = 0 to len(data) - 1
      a = (a + data[index]) % 65521
      b = (b + a) % 65521
    end for
  end if
  return (b << 16) | a
end function

/// Inflate a raw Deflate stream at an arbitrary byte offset.
/// @param data Complete buffer containing the compressed stream.
/// @param offset Start of the raw Deflate stream.
/// @param maximumBytes Maximum uncompressed byte count.
/// @param maximumDistance Largest permitted back-reference.
/// @internal
function _inflateRaw(data, offset, maximumBytes, maximumDistance)
  if typeof(data) != "bytes" or typeof(offset) != "int" or offset < 0 or offset >= len(data) then return _error("deflate stream is missing") end if
  if typeof(maximumBytes) != "int" or maximumBytes < 0 or maximumBytes > 0x7FFFFFFF then return _error("invalid decoded size limit") end if
  output = bytes(0, 0)
  fixedLiteral = void
  fixedDistance = void
  outputPosition = 0
  reader = BitReader(data, offset, 0, 0, false)
  finalBlock = false
  while finalBlock == false
    finalBlock = _readBits(reader, 1) != 0
    blockType = _readBits(reader, 2)
    if reader.failed then return _error("deflate block header truncated") end if
    if blockType == 0 then
      _alignBits(reader)
      if not _hasRange(data, reader.position, 4) then return _error("stored block truncated") end if
      size = by.readU16LE(data, reader.position)
      inverse = by.readU16LE(data, reader.position + 2)
      reader.position = reader.position + 4
      if (size ^ inverse) != 0xFFFF then return _error("stored block length check failed") end if
      if not _hasRange(data, reader.position, size) or size > maximumBytes - outputPosition then return _error("stored block payload invalid") end if
      if size > 0 then
        if outputPosition + size > len(output) then output = _grow(output, outputPosition, outputPosition + size, maximumBytes) end if
        copyBytes(output, outputPosition, data, reader.position, size)
      end if
      outputPosition = outputPosition + size
      reader.position = reader.position + size
    else
      if blockType == 3 then return _error("deflate block type is reserved") end if
      literalTable = void
      distanceTable = void
      if blockType == 1 then
        if typeof(fixedLiteral) == "void" then
          fixedLiteral = _fixedLiteralTable()
          fixedDistance = _fixedDistanceTable()
        end if
        literalTable = fixedLiteral
        distanceTable = fixedDistance
      else
        tables = try(_dynamicTables(reader))
        if typeof(tables) == "error" then return tables end if
        literalTable = tables[0]
        distanceTable = tables[1]
      end if
      blockDone = false
      while blockDone == false
        symbolValue = _decodeSymbol(reader, literalTable)
        if symbolValue < 0 then return _error("deflate literal stream invalid") end if
        if symbolValue < 256 then
          if outputPosition >= maximumBytes then return _error("inflated output exceeds configured limit") end if
          if outputPosition == len(output) then output = _grow(output, outputPosition, outputPosition + 1, maximumBytes) end if
          output[outputPosition] = symbolValue
          outputPosition = outputPosition + 1
        else
          if symbolValue == 256 then
            blockDone = true
          else
            if symbolValue < 257 or symbolValue > 285 then return _error("deflate length symbol invalid") end if
            lengthIndex = symbolValue - 257
            length = LENGTH_BASE[lengthIndex] + _readBits(reader, LENGTH_EXTRA[lengthIndex])
            distanceSymbol = _decodeSymbol(reader, distanceTable)
            if distanceSymbol < 0 or distanceSymbol > 29 then return _error("deflate distance symbol invalid") end if
            distance = DISTANCE_BASE[distanceSymbol] + _readBits(reader, DISTANCE_EXTRA[distanceSymbol])
            if reader.failed or distance <= 0 or distance > maximumDistance or distance > outputPosition or length > maximumBytes - outputPosition then return _error("deflate back-reference invalid") end if
            if outputPosition + length > len(output) then output = _grow(output, outputPosition, outputPosition + length, maximumBytes) end if
            for index = 0 to length - 1
              output[outputPosition] = output[outputPosition - distance]
              outputPosition = outputPosition + 1
            end for
          end if
        end if
      end while
    end if
  end while
  if outputPosition < len(output) then output = slice(output, 0, outputPosition) end if
  return [output, reader.position - offset]
end function

/// Grow the output buffer geometrically, capped by the caller's limit.
/// @internal
function _grow(output, used, needed, limit)
  capacity = len(output) * 2
  if capacity < 256 then capacity = 256 end if
  if capacity < needed then capacity = needed end if
  if capacity > limit then capacity = limit end if
  grown = bytes(capacity, 0)
  if used > 0 then copyBytes(grown, 0, output, 0, used) end if
  return grown
end function

/// Decode one complete raw DEFLATE stream.
/// @param data Raw DEFLATE bytes.
/// @param maximumBytes Hard limit on decoded output.
function decode(data, maximumBytes)
  result = try(_inflateRaw(data, 0, maximumBytes, 32768))
  if typeof(result) == "error" then return result end if
  if result[1] != len(data) then return _error("trailing bytes after DEFLATE stream") end if
  return result[0]
end function

/// Encode input as raw DEFLATE using interoperable uncompressed blocks.
/// @param data Source bytes.
function encodeStored(data)
  if typeof(data) != "bytes" then return _error("expected bytes") end if
  length = len(data)
  blocks = (length - length % 65535) / 65535
  if blocks == 0 or length % 65535 != 0 then blocks = blocks + 1 end if
  if length + blocks * 5 > 0x7FFFFFFF then return _error("encoded stream is too large") end if
  output = bytes(length + blocks * 5, 0)
  offset = 0
  cursor = 0
  for block = 1 to blocks
    count = length - offset
    if count > 65535 then count = 65535 end if
    if block == blocks then output[cursor] = 1 end if
    by.writeU16LE(output, cursor + 1, count)
    by.writeU16LE(output, cursor + 3, 65535 ^ count)
    if count > 0 then copyBytes(output, cursor + 5, data, offset, count) end if
    offset = offset + count
    cursor = cursor + 5 + count
  end for
  return output
end function

/// Append low-order bits and flush completed bytes.
/// @internal
function _writeBits(writer, bits, count)
  writer.bits = writer.bits | (bits << writer.bitCount)
  writer.bitCount = writer.bitCount + count
  while writer.bitCount >= 8
    writer.data[writer.position] = writer.bits & 255
    writer.bits = writer.bits >> 8
    writer.bitCount = writer.bitCount - 8
    writer.position = writer.position + 1
  end while
end function

/// Write a canonical Huffman code in DEFLATE bit order.
/// @internal
function _writeCode(writer, code, count)
  reversed = 0
  for index = 1 to count
    reversed = (reversed << 1) | (code & 1)
    code = code >> 1
  end for
  _writeBits(writer, reversed, count)
end function

/// Write a literal, length symbol or end-of-block marker.
/// @internal
function _writeFixed(writer, symbolValue)
  if symbolValue <= 143 then
    _writeCode(writer, symbolValue + 0x30, 8)
  else if symbolValue <= 255 then
    _writeCode(writer, symbolValue + 0x100, 9)
  else if symbolValue <= 279 then
    _writeCode(writer, symbolValue - 256, 7)
  else
    _writeCode(writer, symbolValue - 0x58, 8)
  end if
end function

/// Emit one length/distance pair from the DEFLATE code tables.
/// @internal
function _writeMatch(writer, length, distance)
  lengthIndex = 0
  while lengthIndex + 1 < len(LENGTH_BASE) and LENGTH_BASE[lengthIndex + 1] <= length
    lengthIndex = lengthIndex + 1
  end while
  _writeFixed(writer, lengthIndex + 257)
  _writeBits(writer, length - LENGTH_BASE[lengthIndex], LENGTH_EXTRA[lengthIndex])
  distanceIndex = 0
  while distanceIndex + 1 < len(DISTANCE_BASE) and DISTANCE_BASE[distanceIndex + 1] <= distance
    distanceIndex = distanceIndex + 1
  end while
  _writeCode(writer, distanceIndex, 5)
  _writeBits(writer, distance - DISTANCE_BASE[distanceIndex], DISTANCE_EXTRA[distanceIndex])
end function

/// Encode a raw DEFLATE stream with a fixed tree and a 32 KiB match window.
/// Incompressible input falls back to stored blocks.
/// @param data Source bytes.
function encode(data)
  if typeof(data) != "bytes" then return _error("expected bytes") end if
  size = len(data)
  // Every literal uses at most nine bits, plus the block and end markers.
  worst = size + ((size - size % 8) / 8) + 3
  if worst > 0x7FFFFFFF then return encodeStored(data) end if
  writer = BitWriter(bytes(worst, 0), 0, 0, 0)
  _writeBits(writer, 3, 3)
  recent = array(4096, -1)
  offset = 0
  while offset < size
    candidate = -1
    if size - offset >= 3 then
      hash = ((data[offset] * 251 + data[offset + 1]) * 251 + data[offset + 2]) & 4095
      candidate = recent[hash]
      recent[hash] = offset
    end if
    distance = offset - candidate
    length = 0
    if candidate >= 0 and distance <= 32768 and data[offset] == data[candidate] and data[offset + 1] == data[candidate + 1] and data[offset + 2] == data[candidate + 2] then
      length = 3
      maximum = size - offset
      if maximum > 258 then maximum = 258 end if
      while length < maximum and data[offset + length] == data[candidate + length]
        length = length + 1
      end while
    end if
    // At long distances a three-byte match can cost as much as three literals.
    if length > 3 or (length == 3 and distance <= 2048) then
      _writeMatch(writer, length, distance)
      offset = offset + length
    else
      _writeFixed(writer, data[offset])
      offset = offset + 1
    end if
  end while
  _writeFixed(writer, 256)
  if writer.bitCount > 0 then _writeBits(writer, 0, 8 - writer.bitCount) end if
  blocks = (size - size % 65535) / 65535
  if blocks == 0 or size % 65535 != 0 then blocks = blocks + 1 end if
  if writer.position > size + blocks * 5 then return encodeStored(data) end if
  return slice(writer.data, 0, writer.position)
end function
