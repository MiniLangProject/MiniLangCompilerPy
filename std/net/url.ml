// SPDX-License-Identifier: Apache-2.0
//! HTTP URL parsing and percent encoding.
package std.net.url

import std.net._ipv6 as ipv6
import std.string as strings
import std.string_builder as builders

/// Invalid URL or percent escape.
const URL_ERR = 2740

/// Parsed HTTP or HTTPS URL.
struct Url
  /// Lowercase scheme.
  scheme
  /// Host name or IPv6 literal without brackets.
  host
  /// Explicit or default port.
  port
  /// Host authority as it should appear in an HTTP Host field.
  authority
  /// Origin-form request target, including an optional query.
  target
  /// Fragment text, or void if absent.
  fragment
end struct

/// Check whether a byte is an ASCII letter or digit.
/// @internal
function _alphanumeric(char)
  return (char >= 48 and char <= 57) or ((char | 32) >= 97 and (char | 32) <= 122)
end function

/// Convert an ASCII hexadecimal digit.
/// @internal
function _hex(char)
  if char >= 48 and char <= 57 then return char - 48 end if
  lower = char | 32
  if lower >= 97 and lower <= 102 then return lower - 87 end if
  return -1
end function

/// Parse a bounded nonnegative integer in base 10 or 16.
/// @internal
function _uint(text, base, maximum)
  if text == "" then return end if
  value = 0
  for each char in bytes(text)
    digit = _hex(char)
    if digit < 0 or digit >= base then return end if
    value = value * base + digit
    if value > maximum then return end if
  end for
  return value
end function

/// Percent-encode all bytes outside the URI unreserved set.
/// @param value String or bytes to encode as one component.
function percentEncode(value)
  if typeof(value) == "string" then value = bytes(value) end if
  if typeof(value) != "bytes" then return error(URL_ERR, "expected string or bytes") end if
  result = builders.StringBuilder.new()
  digits = "0123456789ABCDEF"
  for each char in value
    if _alphanumeric(char) or char == 45 or char == 46 or char == 95 or char == 126 then
      result.appendString(decode(bytes([char])))
    else
      result.appendString("%" + digits[char >> 4] + digits[char & 15])
    end if
  end for
  return result.toString()
end function

/// Decode percent escapes into bytes. A plus sign is an ordinary byte.
/// @param text Encoded component.
function percentDecode(text)
  if typeof(text) != "string" then return error(URL_ERR, "expected URL component string") end if
  raw = bytes(text)
  result = bytes(len(raw), 0)
  index = 0
  written = 0
  while index < len(raw)
    char = raw[index]
    index = index + 1
    if char == 37 then
      if len(raw) - index < 2 then return error(URL_ERR, "truncated percent escape") end if
      high = _hex(raw[index])
      low = _hex(raw[index + 1])
      if high < 0 or low < 0 then return error(URL_ERR, "invalid percent escape") end if
      char = (high << 4) | low
      index = index + 2
    end if
    result[written] = char
    written = written + 1
  end while
  if written == len(result) then return result end if
  return slice(result, 0, written)
end function

/// Check the request-target or fragment characters, including percent triplets.
/// @internal
function _validComponent(text)
  raw = bytes(text)
  index = 0
  while index < len(raw)
    char = raw[index]
    if char == 37 then
      if len(raw) - index < 3 or _hex(raw[index + 1]) < 0 or _hex(raw[index + 2]) < 0 then return false end if
      index = index + 3
    else
      if not _alphanumeric(char) and not strings.contains("-._~!$&'()*+,;=:@/?", text[index]) then return false end if
      index = index + 1
    end if
  end while
  return true
end function

/// Parse an absolute HTTP or HTTPS URL with an ASCII or punycoded host.
/// @param text URL; percent-encode non-ASCII path and query text before parsing.
function parse(text)
  if typeof(text) != "string" or len(text) > 65536 then return error(URL_ERR, "invalid HTTP URL") end if
  schemeEnd = stringIndexOf(text, "://", 0)
  if schemeEnd < 0 then return error(URL_ERR, "absolute HTTP URL required") end if
  scheme = strings.toLowerAscii(stringSlice(text, 0, schemeEnd))
  port = 80
  if scheme == "https" then port = 443 else if scheme != "http" then return error(URL_ERR, "expected HTTP or HTTPS") end if
  start = schemeEnd + 3
  endAuthority = start
  while endAuthority < len(text) and not strings.contains("/?#", text[endAuthority])
    endAuthority = endAuthority + 1
  end while
  authority = stringSlice(text, start, endAuthority - start)
  if authority == "" then return error(URL_ERR, "missing URL host") end if
  host = authority
  portStart = -1
  if authority[0] == "[" then
    bracket = stringIndexOf(authority, "]", 1)
    if bracket < 0 then return error(URL_ERR, "unclosed IPv6 literal") end if
    host = stringSlice(authority, 1, bracket - 1)
    if strings.contains(host, "%") or typeof(ipv6.parse(host)) != "bytes" then return error(URL_ERR, "invalid IPv6 literal") end if
    if bracket + 1 < len(authority) then
      if authority[bracket + 1] != ":" then return error(URL_ERR, "invalid IPv6 authority") end if
      portStart = bracket + 2
    end if
  else
    colon = stringIndexOf(authority, ":", 0)
    if colon >= 0 then
      portStart = colon + 1
      host = stringSlice(authority, 0, colon)
    end if
    if host == "" or len(host) > 254 then return error(URL_ERR, "invalid host name") end if
    for each char in bytes(host)
      if not _alphanumeric(char) and char != 45 and char != 46 then return error(URL_ERR, "invalid host name") end if
    end for
  end if
  if portStart >= 0 then
    rawPort = stringSlice(authority, portStart, len(authority) - portStart)
    port = _uint(rawPort, 10, 65535)
    if typeof(port) != "int" or port == 0 then return error(URL_ERR, "invalid URL port") end if
  end if
  endTarget = len(text)
  fragment = void
  hash = stringIndexOf(text, "#", endAuthority)
  if hash >= 0 then
    endTarget = hash
    fragment = stringSlice(text, hash + 1, len(text) - hash - 1)
    if not _validComponent(fragment) then return error(URL_ERR, "invalid URL fragment") end if
  end if
  target = stringSlice(text, endAuthority, endTarget - endAuthority)
  if not _validComponent(target) then return error(URL_ERR, "invalid HTTP request target") end if
  if not stringStartsWith(target, "/") then target = "/" + target end if
  return Url(scheme, host, port, authority, target, fragment)
end function
