// SPDX-License-Identifier: Apache-2.0
//! TOML configuration reader for MiniLang values.
package std.encoding.toml

import std.ds.hashmap as maps
import std.ds.list as lists
import std.encoding.utf8 as utf8
import std.json as json
import std.string as strings
import std.string_builder as builders
import std.time as time
import std.time.rfc3339 as timestamps

/// Malformed or unrepresentable TOML data.
const TOML_ERR = 2754

/// A parsed TOML table.
struct Table
  /// Stored fields, keyed by their literal names.
  values
  /// Tracks how the parser created the table.
  kind

  /// Return the value for a literal key, or void if absent.
  /// @param key Field name, with dots treated as ordinary characters.
  function get(key)
    value = this.values.get(key)
    if value is TableSequence then return value.tables.toArray() end if
    return value
  end function

  /// Check whether a literal key exists.
  /// @param key Field name.
  function has(key) return this.values.has(key) end function

  /// Return the table's literal keys in unspecified order.
  function keys() return this.values.keysArray() end function
end struct

/// Internal list of appendable tables declared with double brackets.
/// @internal
struct TableSequence
  /// Tables in declaration order.
  tables
end struct

/// Cursor into validated source text.
/// @internal
struct Parser
  /// Original source text for extracting byte slices.
  text
  /// UTF-8 bytes.
  data
  /// Offset of the next byte.
  pos
end struct

/// Report a zero-based source byte offset.
/// @internal
function _error(state, message)
  return error(TOML_ERR, "invalid TOML at byte " + state.pos + ": " + message)
end function

/// Inspect the current byte, or -1 at the end of the source.
/// @internal
function _peek(state)
  if state.pos == len(state.data) then return -1 end if
  return state.data[state.pos]
end function

/// Consume the specified byte if it is present.
/// @internal
function _eat(state, byte)
  if _peek(state) != byte then return false end if
  state.pos = state.pos + 1
  return true
end function

/// Consume horizontal or multiline syntax whitespace and comments.
/// @internal
function _space(state, multiline)
  while state.pos < len(state.data)
    char = _peek(state)
    if char == 32 or char == 9 or (multiline and (char == 10 or char == 13)) then
      state.pos = state.pos + 1
    else if multiline and char == 35 then
      while state.pos < len(state.data) and _peek(state) != 10 and _peek(state) != 13
        state.pos = state.pos + 1
      end while
    else
      return
    end if
  end while
end function

/// Return an ASCII digit value, or -1.
/// @internal
function _digit(char)
  if char >= 48 and char <= 57 then return char - 48 end if
  char = char | 32
  if char >= 97 and char <= 102 then return char - 87 end if
  return -1
end function

/// Append a basic string escape or a continued line.
/// @internal
function _escape(state, output, multiline)
  char = _peek(state)
  if multiline and (char == 32 or char == 9 or char == 10 or char == 13) then
    _space(state, false)
    if _peek(state) != 10 and _peek(state) != 13 then return _error(state, "expected newline after continuation") end if
    char = _peek(state)
    while char == 32 or char == 9 or char == 10 or char == 13
      state.pos = state.pos + 1
      char = _peek(state)
    end while
    return true
  end if
  if char < 0 then return _error(state, "truncated string escape") end if
  state.pos = state.pos + 1
  if char == 34 or char == 92 then
    output.appendString(decode(bytes([char])))
  else if char == 98 then
    output.appendString(decode(bytes([8])))
  else if char == 116 then
    output.appendString("\t")
  else if char == 110 then
    output.appendString("\n")
  else if char == 102 then
    output.appendString(decode(bytes([12])))
  else if char == 114 then
    output.appendString("\r")
  else if char == 117 or char == 85 then
    count = 4
    if char == 85 then count = 8 end if
    scalar = 0
    for index = 1 to count
      digit = _digit(_peek(state))
      if digit < 0 then return _error(state, "invalid Unicode escape") end if
      state.pos = state.pos + 1
      scalar = (scalar << 4) | digit
    end for
    encoded = try(utf8.encode(scalar))
    if typeof(encoded) == "error" then return _error(state, "invalid Unicode scalar") end if
    output.appendString(encoded)
  else
    return _error(state, "unknown string escape")
  end if
  return true
end function

/// Parse a basic or literal string, with optional multiline delimiters.
/// @internal
function _string(state, allowMultiline)
  quote = _peek(state)
  state.pos = state.pos + 1
  multiline = allowMultiline and len(state.data) - state.pos >= 2 and state.data[state.pos] == quote and state.data[state.pos + 1] == quote
  if multiline then
    state.pos = state.pos + 2
    _eat(state, 13)
    _eat(state, 10)
  end if
  output = builders.StringBuilder.new()
  start = state.pos
  while state.pos < len(state.data)
    char = _peek(state)
    if char == quote then
      output.appendSlice(state.text, start, state.pos - start)
      state.pos = state.pos + 1
      if not multiline then return output.toString() end if
      first = state.pos - 1
      while _eat(state, quote)
      end while
      run = state.pos - first
      if run > 5 then return _error(state, "too many consecutive quotes") end if
      if run >= 3 then
        output.appendSlice(state.text, first, run - 3)
        return output.toString()
      end if
      output.appendSlice(state.text, first, run)
      start = state.pos
    else if char == 92 and quote == 34 then
      output.appendSlice(state.text, start, state.pos - start)
      state.pos = state.pos + 1
      status = try(_escape(state, output, multiline))
      if typeof(status) == "error" then return status end if
      start = state.pos
    else if char == 10 or char == 13 then
      if not multiline then return _error(state, "newline in single-line string") end if
      output.appendSlice(state.text, start, state.pos - start)
      output.appendString("\n")
      state.pos = state.pos + 1
      if char == 13 then _eat(state, 10) end if
      start = state.pos
    else
      state.pos = state.pos + 1
    end if
  end while
  return _error(state, "unterminated string")
end function

/// Parse a dotted path of bare or quoted keys.
/// @internal
function _keys(state)
  keys = lists.List.new()
  while true
    _space(state, false)
    char = _peek(state)
    key = ""
    if char == 34 or char == 39 then
      key = try(_string(state, false))
      if typeof(key) == "error" then return key end if
    else
      start = state.pos
      while (char >= 48 and char <= 57) or ((char | 32) >= 97 and (char | 32) <= 122) or char == 45 or char == 95
        state.pos = state.pos + 1
        char = _peek(state)
      end while
      if state.pos == start then return _error(state, "expected a key") end if
      key = stringSlice(state.text, start, state.pos - start)
    end if
    keys.add(key)
    if keys.len() > 128 then return _error(state, "key path is too deep") end if
    _space(state, false)
    if not _eat(state, 46) then return keys.toArray() end if
  end while
end function

/// Locate the parent table of a key or header, creating implicit parents.
/// @internal
function _parent(state, table, keys, header)
  index = 0
  while index + 1 < len(keys)
    key = keys[index]
    nested = table.values.get(key)
    if typeof(nested) == "void" then
      kind = "dotted"
      if header then kind = "implicit" end if
      nested = Table(maps.HashMap.new(), kind)
      table.values.set(key, nested)
    else if header and nested is TableSequence then
      nested = nested.tables.get(nested.tables.len() - 1)
    end if
    if nested is not Table or nested.kind == "inline" then return _error(state, "key cannot extend a value or inline table") end if
    if not header then
      if nested.kind == "explicit" or nested.kind == "array-item" then return _error(state, "dotted key redefines a table") end if
      nested.kind = "dotted"
    end if
    table = nested
    index = index + 1
  end while
  return table
end function

/// Add a scalar, array or inline table, rejecting duplicate keys.
/// @internal
function _put(state, table, keys, value)
  parent = try(_parent(state, table, keys, false))
  if typeof(parent) == "error" then return parent end if
  leaf = keys[len(keys) - 1]
  if parent.values.has(leaf) then return _error(state, "duplicate key") end if
  parent.values.set(leaf, value)
  return true
end function

/// Open a table or append an item to an array of tables.
/// @internal
function _header(state, root, keys, arrayTable)
  parent = try(_parent(state, root, keys, true))
  if typeof(parent) == "error" then return parent end if
  leaf = keys[len(keys) - 1]
  value = parent.values.get(leaf)
  if arrayTable then
    if typeof(value) == "void" then
      value = TableSequence(lists.List.new())
      parent.values.set(leaf, value)
    end if
    if value is not TableSequence then return _error(state, "table array conflicts with existing key") end if
    table = Table(maps.HashMap.new(), "array-item")
    value.tables.add(table)
    return table
  end if
  if typeof(value) == "void" then
    value = Table(maps.HashMap.new(), "explicit")
    parent.values.set(leaf, value)
  else
    if value is not Table or value.kind != "implicit" then return _error(state, "duplicate table") end if
    value.kind = "explicit"
  end if
  return value
end function

/// Parse a signed MiniLang integer without rounding out-of-range values.
/// @internal
function _integer(state, text, base, start, negative)
  raw = bytes(text)
  value = 0
  if start >= len(raw) then return _error(state, "missing integer digits") end if
  cutoff = 0
  if base == 10 then
    digits = len(raw) - start
    if digits > 1 and raw[start] == 48 then return _error(state, "leading zero in decimal integer") end if
    bound = bytes("1152921504606846975")
    if negative then bound[18] = 54 end if
    if digits > len(bound) then return _error(state, "integer is outside the MiniLang range") end if
    if digits == len(bound) then
      for index = 0 to digits - 1
        if raw[start + index] > bound[index] then return _error(state, "integer is outside the MiniLang range") end if
        if raw[start + index] < bound[index] then break end if
      end for
    end if
  else
    shift = 1
    if base == 8 then shift = 3 end if
    if base == 16 then shift = 4 end if
    cutoff = -(1152921504606846975 >> shift)
  end if
  for index = start to len(raw) - 1
    digit = _digit(raw[index])
    if digit < 0 or digit >= base then return _error(state, "invalid integer digit") end if
    if base != 10 and value < cutoff then return _error(state, "integer is outside the MiniLang range") end if
    value = value * base - digit
  end for
  if negative then return value end if
  return -value
end function

/// Parse finite numbers and validate underscore placement.
/// @internal
function _number(state, token)
  raw = bytes(token)
  base = 10
  start = 0
  negative = raw[0] == 45
  if negative or raw[0] == 43 then start = 1 end if
  if start == 0 and len(raw) > 1 and raw[0] == 48 then
    prefix = raw[1]
    if prefix == 120 then base = 16 end if
    if prefix == 111 then base = 8 end if
    if prefix == 98 then base = 2 end if
    if base != 10 then start = 2 end if
  end if
  cleaned = token
  if strings.contains(token, "_") then
    for index = 0 to len(raw) - 1
      if raw[index] == 95 then
        if index <= start or index + 1 >= len(raw) then return _error(state, "invalid numeric underscore") end if
        left = _digit(raw[index - 1])
        right = _digit(raw[index + 1])
        if left < 0 or left >= base or right < 0 or right >= base then return _error(state, "invalid numeric underscore") end if
      end if
    end for
    cleaned = strings.replaceAll(token, "_", "")
  end if
  if base != 10 or (not strings.contains(cleaned, ".") and not strings.contains(cleaned, "e") and not strings.contains(cleaned, "E")) then
    return _integer(state, cleaned, base, start, negative)
  end if
  if raw[0] == 43 then cleaned = stringSlice(cleaned, 1, len(cleaned) - 1) end if
  number = try(json.parse(cleaned))
  if typeof(number) != "int" and typeof(number) != "float" then return _error(state, "invalid finite number") end if
  return number
end function

/// Read a bare boolean, number or date/time value.
/// @internal
function _scalar(state)
  start = state.pos
  while state.pos < len(state.data)
    char = _peek(state)
    if char == 32 and state.pos - start == 10 and len(state.data) - state.pos > 3 and state.data[start + 4] == 45 and state.data[state.pos + 3] == 58 then
      state.pos = state.pos + 1
      continue
    end if
    if char == 32 or char == 9 or char == 10 or char == 13 or char == 35 or char == 44 or char == 93 or char == 125 then break end if
    state.pos = state.pos + 1
  end while
  if state.pos == start then return _error(state, "expected a value") end if
  token = stringSlice(state.text, start, state.pos - start)
  if token == "true" then return true end if
  if token == "false" then return false end if
  if len(token) >= 10 and token[4] == "-" and token[7] == "-" then
    if len(token) == 10 then
      parsed = try(time.date.parse(token))
      if typeof(parsed) == "error" then return _error(state, "invalid date") end if
      return parsed
    end if
    if token[10] == " " then token = stringSlice(token, 0, 10) + "T" + stringSlice(token, 11, len(token) - 11) end if
    if stringEndsWith(token, "Z") or stringEndsWith(token, "z") or stringIndexOf(token, "+", 19) >= 0 or stringIndexOf(token, "-", 19) >= 0 then
      parsed = try(timestamps.parse(token))
      if typeof(parsed) == "error" then return _error(state, "invalid offset date/time") end if
      return parsed
    end if
    parsed = try(timestamps.parse(token + "Z"))
    if typeof(parsed) == "error" then return _error(state, "invalid local date/time") end if
    return parsed.localTime
  end if
  if len(token) >= 8 and token[2] == ":" then
    parsed = try(timestamps.parse("2000-01-01T" + token + "Z"))
    if typeof(parsed) == "error" then return _error(state, "invalid local time") end if
    return parsed.localTime.time
  end if
  return _number(state, token)
end function

/// Parse a TOML value with a bounded nesting depth.
/// @internal
function _value(state, depth)
  if depth > 128 then return _error(state, "value nesting is too deep") end if
  char = _peek(state)
  if char == 34 or char == 39 then return _string(state, true) end if
  if _eat(state, 91) then
    items = lists.List.new()
    _space(state, true)
    while not _eat(state, 93)
      value = try(_value(state, depth + 1))
      if typeof(value) == "error" then return value end if
      items.add(value)
      _space(state, true)
      if _eat(state, 93) then break end if
      if not _eat(state, 44) then return _error(state, "expected array comma or closing bracket") end if
      _space(state, true)
    end while
    return items.toArray()
  end if
  if _eat(state, 123) then
    table = Table(maps.HashMap.new(), "inline")
    _space(state, false)
    if _eat(state, 125) then return table end if
    while true
      written = try(_assignment(state, table, depth + 1))
      if typeof(written) == "error" then return written end if
      _space(state, false)
      if _eat(state, 125) then return table end if
      if not _eat(state, 44) then return _error(state, "expected inline table comma or closing brace") end if
      _space(state, false)
    end while
  end if
  return _scalar(state)
end function

/// Parse a key/value assignment in the given table.
/// @internal
function _assignment(state, table, depth)
  keys = try(_keys(state))
  if typeof(keys) == "error" then return keys end if
  if not _eat(state, 61) then return _error(state, "expected equals sign") end if
  _space(state, false)
  value = try(_value(state, depth))
  if typeof(value) == "error" then return value end if
  return _put(state, table, keys, value)
end function

/// Parse TOML into a Table. Numbers and timestamps use MiniLang's native ranges.
/// @param text UTF-8 TOML document.
function parse(text)
  if typeof(text) != "string" then return error(TOML_ERR, "expected TOML text") end if
  raw = bytes(text)
  if not utf8.isValid(raw) then return error(TOML_ERR, "invalid UTF-8 in TOML document") end if
  offset = 0
  for each char in raw
    if (char < 32 and char != 9 and char != 10 and char != 13) or char == 127 then return error(TOML_ERR, "control character in TOML document") end if
    if char == 13 and (offset + 1 == len(raw) or raw[offset + 1] != 10) then return error(TOML_ERR, "bare carriage return in TOML document") end if
    offset = offset + 1
  end for
  state = Parser(text, raw, 0)
  root = Table(maps.HashMap.new(), "root")
  table = root
  _space(state, true)
  while state.pos < len(raw)
    if _eat(state, 91) then
      arrayTable = _eat(state, 91)
      keys = try(_keys(state))
      if typeof(keys) == "error" then return keys end if
      if not _eat(state, 93) or (arrayTable and not _eat(state, 93)) then return _error(state, "expected closing table bracket") end if
      table = try(_header(state, root, keys, arrayTable))
      if typeof(table) == "error" then return table end if
    else
      written = try(_assignment(state, table, 0))
      if typeof(written) == "error" then return written end if
    end if
    _space(state, false)
    char = _peek(state)
    if char >= 0 and char != 35 and char != 10 and char != 13 then return _error(state, "expected end of line") end if
    _space(state, true)
  end while
  return root
end function
