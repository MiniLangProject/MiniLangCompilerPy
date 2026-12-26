// SPDX-License-Identifier: Apache-2.0
//! Buffered sequential reads from files.
package std.io.buffered

import std.bytes as by
import std.encoding.utf8 as utf8
import std.io.file as file

/// An owned file and reusable buffer for sequential reads.
struct Reader
  /// File opened by openRead.
  source
  /// Reusable buffer for the next chunk.
  buffer
  /// Next file offset to fetch from.
  fileOffset
  /// Index of the first unread byte in the buffer.
  position
  /// Index after the last valid buffered byte.
  endPosition

  /// Read up to count bytes, returning the number of bytes read.
  /// @param destination Caller-provided byte buffer.
  /// @param offset First destination byte to overwrite.
  /// @param count Maximum number of bytes requested.
  function readInto(destination, offset, count)
    valid = try(file._validSlice(destination, offset, count, "reader.readInto"))
    if typeof(valid) == "error" then return valid end if
    if this.source.closed then return error(file.CLOSED_HANDLE, "reader is closed") end if
    total = 0
    while total < count
      available = try(_available(this))
      if typeof(available) == "error" then return available end if
      if available == 0 then break end if
      amount = count - total
      if amount > available then amount = available end if
      copyBytes(destination, offset + total, this.buffer, this.position, amount)
      this.position = this.position + amount
      total = total + amount
    end while
    return total
  end function

  /// Read a UTF-8 line, removing LF or CRLF. Return void at EOF.
  /// A line exceeding the limit can be retried with a larger limit.
  /// @param maximumBytes Limit on bytes before LF, including an optional CR.
  function readLine(maximumBytes)
    raw = try(this.readLineBytes(maximumBytes))
    if typeof(raw) != "bytes" then return raw end if
    return utf8.decodeBytes(raw)
  end function

  /// Read a line as bytes, removing LF or CRLF. Return void at EOF.
  /// @param maximumBytes Limit on bytes before LF, including an optional CR.
  function readLineBytes(maximumBytes)
    if typeof(maximumBytes) != "int" or maximumBytes < 0 or maximumBytes > file.MAX_IO_COUNT then
      return error(file.FILE_ERR, "invalid line length limit")
    end if
    if this.source.closed then return error(file.CLOSED_HANDLE, "reader is closed") end if
    lineOffset = this.fileOffset - (this.endPosition - this.position)
    output = bytes(0, 0)
    length = 0
    while true
      available = try(_available(this))
      if typeof(available) == "error" then return available end if
      if available == 0 then
        if length == 0 then return end if
        break
      end if
      newline = by.indexOf(this.buffer, bytes([10]), this.position)
      found = newline >= this.position and newline < this.endPosition
      amount = available
      if found then amount = newline - this.position end if
      if amount > maximumBytes - length then
        this.fileOffset = lineOffset
        this.position = 0
        this.endPosition = 0
        return error(file.FILE_ERR, "line exceeds configured byte limit")
      end if
      needed = length + amount
      if needed > len(output) then
        capacity = len(output) * 2
        if capacity < needed then capacity = needed end if
        if capacity > maximumBytes then capacity = maximumBytes end if
        grown = bytes(capacity, 0)
        if length > 0 then copyBytes(grown, 0, output, 0, length) end if
        output = grown
      end if
      if amount > 0 then copyBytes(output, length, this.buffer, this.position, amount) end if
      length = needed
      this.position = this.position + amount
      if found then
        this.position = this.position + 1
        if length > 0 and output[length - 1] == 13 then length = length - 1 end if
        break
      end if
    end while
    if length == len(output) then return output end if
    return slice(output, 0, length)
  end function

  /// Close the file owned by the reader. Repeated calls are harmless.
  function close()
    return this.source.close()
  end function
end struct

/// Return the remaining bytes, refilling the buffer when it is empty.
/// @internal
function _available(reader)
  if reader.position < reader.endPosition then return reader.endPosition - reader.position end if
  count = try(reader.source.readAt(reader.fileOffset, reader.buffer, 0, len(reader.buffer)))
  if typeof(count) == "error" then return count end if
  reader.position = 0
  reader.endPosition = count
  reader.fileOffset = reader.fileOffset + count
  return count
end function

/// Open a file for buffered sequential reads.
/// @param path File path to open.
/// @param bufferSize Number of reusable bytes to allocate.
function openRead(path, bufferSize = 16384)
  if typeof(bufferSize) != "int" or bufferSize < 1 or bufferSize > file.MAX_IO_COUNT then
    return error(file.FILE_ERR, "invalid reader buffer size")
  end if
  source = try(file.openRead(path))
  if typeof(source) == "error" then return source end if
  return Reader(source, bytes(bufferSize, 0), 0, 0, 0)
end function
