// SPDX-License-Identifier: Apache-2.0
//! CSV rows with quoting, doubled quotes and embedded line endings.
package std.encoding.csv

import std.ds.list as lists
import std.string_builder as builders

/// Invalid CSV structure or field value.
const CSV_ERR = 2751

/// Validate a one-byte field delimiter.
/// @internal
function _delimiter(value)
  if typeof(value) != "string" or len(value) != 1 then return false end if
  char = bytes(value)[0]
  return (char == 9 or (char >= 32 and char < 127)) and char != 34
end function

/// Parse a CSV string into arrays of string fields.
/// Accepts LF, CRLF or CR as record terminators. Empty input yields no rows.
/// @param text CSV text.
/// @param delimiter One-byte delimiter, normally comma.
function parse(text, delimiter = ",")
  if typeof(text) != "string" or not _delimiter(delimiter) then return error(CSV_ERR, "invalid CSV input or delimiter") end if
  raw = bytes(text)
  separator = bytes(delimiter)[0]
  rows = lists.List.new()
  row = lists.List.new()
  offset = 0
  while offset < len(raw)
    start = offset
    field = ""
    if raw[offset] == 34 then
      offset = offset + 1
      start = offset
      builder = builders.StringBuilder.new()
      while true
        if offset == len(raw) then return error(CSV_ERR, "unterminated quoted CSV field") end if
        if raw[offset] == 34 then
          builder.appendSlice(text, start, offset - start)
          offset = offset + 1
          if offset == len(raw) or raw[offset] != 34 then break end if
          builder.appendString("\"")
          offset = offset + 1
          start = offset
        else
          offset = offset + 1
        end if
      end while
      field = builder.toString()
    else
      while offset < len(raw)
        char = raw[offset]
        if char == separator or char == 10 or char == 13 then break end if
        if char == 34 then return error(CSV_ERR, "unexpected quote in CSV field") end if
        offset = offset + 1
      end while
      field = stringSlice(text, start, offset - start)
    end if
    row.add(field)
    if offset == len(raw) then break end if
    separatorByte = raw[offset]
    offset = offset + 1
    if separatorByte == separator then
      if offset == len(raw) then row.add("") end if
    else
      if separatorByte != 10 and separatorByte != 13 then return error(CSV_ERR, "unexpected byte after quoted CSV field") end if
      if separatorByte == 13 and offset < len(raw) and raw[offset] == 10 then offset = offset + 1 end if
      rows.add(row.toArray())
      row.clear()
    end if
  end while
  if row.len() > 0 then rows.add(row.toArray()) end if
  return rows.toArray()
end function

/// Write rows of string fields with CRLF record terminators.
/// @param rows Array of nonempty arrays of strings.
/// @param delimiter One-byte field delimiter, normally comma.
function stringify(rows, delimiter = ",")
  if typeof(rows) != "array" or not _delimiter(delimiter) then return error(CSV_ERR, "invalid CSV rows or delimiter") end if
  output = builders.StringBuilder.new()
  for each row in rows
    if typeof(row) != "array" or len(row) == 0 then return error(CSV_ERR, "CSV row must contain fields") end if
    for index = 0 to len(row) - 1
      field = row[index]
      if typeof(field) != "string" then return error(CSV_ERR, "CSV field must be a string") end if
      if index > 0 then output.appendString(delimiter) end if
      if stringIndexOf(field, delimiter, 0) >= 0 or stringIndexOf(field, "\"", 0) >= 0 or stringIndexOf(field, "\n", 0) >= 0 or stringIndexOf(field, "\r", 0) >= 0 then
        output.appendString("\"")
        previous = 0
        quote = stringIndexOf(field, "\"", previous)
        while quote >= 0
          output.appendSlice(field, previous, quote - previous)
          output.appendString("\"\"")
          previous = quote + 1
          quote = stringIndexOf(field, "\"", previous)
        end while
        output.appendSlice(field, previous, len(field) - previous)
        output.appendString("\"")
      else
        output.appendString(field)
      end if
    end for
    output.appendString("\r\n")
  end for
  return output.toString()
end function
