// SPDX-License-Identifier: Apache-2.0
//! RFC 3339 timestamps with millisecond precision and explicit offsets.
package std.time.rfc3339

import std.fmt as fmt
import std.time as time

/// Invalid RFC 3339 timestamp.
const TIMESTAMP_ERR = 2752

/// Civil time and its UTC offset.
struct Timestamp
  /// DateTime in the supplied offset.
  localTime
  /// Signed minutes east of UTC.
  offsetMinutes
  /// False for the RFC 3339 unknown-local-offset marker -00:00.
  offsetKnown

  /// Return the corresponding Unix milliseconds.
  function unixMillis()
    value = time.datetime.toUnixMillis(this.localTime)
    if typeof(value) != "int" then return error(TIMESTAMP_ERR, "invalid timestamp date") end if
    return value - this.offsetMinutes * 60000
  end function

  /// Format the timestamp using milliseconds and an explicit offset.
  function toString()
    return format(this)
  end function
end struct

/// Parse fixed-width decimal digits.
/// @internal
function _digits(data, start, count)
  value = 0
  for index = start to start + count - 1
    char = data[index]
    if char < 48 or char > 57 then return -1 end if
    value = value * 10 + char - 48
  end for
  return value
end function

/// Parse a timestamp with Z or a signed hour/minute offset.
/// Extra fractional digits are truncated to milliseconds. Leap seconds are unsupported.
/// @param text RFC 3339 timestamp.
function parse(text)
  if typeof(text) != "string" or len(text) < 20 then return error(TIMESTAMP_ERR, "invalid RFC 3339 timestamp") end if
  data = bytes(text)
  if data[4] != 45 or data[7] != 45 or (data[10] | 32) != 116 or data[13] != 58 or data[16] != 58 then return error(TIMESTAMP_ERR, "invalid RFC 3339 date or clock") end if
  year = _digits(data, 0, 4)
  month = _digits(data, 5, 2)
  day = _digits(data, 8, 2)
  hour = _digits(data, 11, 2)
  minute = _digits(data, 14, 2)
  second = _digits(data, 17, 2)
  if not time.date.isValidYMD(year, month, day) or not time.clock.isValidHMSM(hour, minute, second, 0) then
    return error(TIMESTAMP_ERR, "invalid RFC 3339 date or clock")
  end if
  zone = 19
  fraction = 0
  if data[zone] == 46 then
    zone = zone + 1
    first = zone
    while zone < len(data) and data[zone] >= 48 and data[zone] <= 57
      if zone - first < 3 then fraction = fraction * 10 + data[zone] - 48 end if
      zone = zone + 1
    end while
    if zone == first then return error(TIMESTAMP_ERR, "missing RFC 3339 fractional digits") end if
    if zone - first == 1 then fraction = fraction * 100 end if
    if zone - first == 2 then fraction = fraction * 10 end if
  end if
  offset = 0
  known = true
  if zone == len(data) then return error(TIMESTAMP_ERR, "missing RFC 3339 offset") end if
  if len(data) - zone == 1 and (data[zone] | 32) == 122 then
    offset = 0
  else
    sign = data[zone]
    if len(data) - zone != 6 or (sign != 43 and sign != 45) or data[zone + 3] != 58 then return error(TIMESTAMP_ERR, "invalid RFC 3339 offset") end if
    hours = _digits(data, zone + 1, 2)
    minutes = _digits(data, zone + 4, 2)
    if hours < 0 or hours > 23 or minutes < 0 or minutes > 59 then return error(TIMESTAMP_ERR, "invalid RFC 3339 offset") end if
    offset = hours * 60 + minutes
    if sign == 45 then
      known = offset != 0
      offset = -offset
    end if
  end if
  return Timestamp(time.DateTime(time.Date(year, month, day), time.Time(hour, minute, second, fraction)), offset, known)
end function

/// Create a UTC timestamp from Unix milliseconds.
/// @param milliseconds Signed milliseconds since the Unix epoch.
function fromUnixMillis(milliseconds)
  if typeof(milliseconds) != "int" or milliseconds < -62135596800000 or milliseconds > 253402300799999 then
    return error(TIMESTAMP_ERR, "Unix milliseconds outside the calendar range")
  end if
  localTime = time.datetime.fromUnixMillis(milliseconds)
  if typeof(localTime) == "void" then return error(TIMESTAMP_ERR, "Unix milliseconds outside the calendar range") end if
  return Timestamp(localTime, 0, true)
end function

/// Format a Timestamp with a three-digit fraction and an explicit offset.
/// @param value Timestamp to format.
function format(value)
  if value is not Timestamp or typeof(value.offsetMinutes) != "int" or value.offsetMinutes < -1439 or value.offsetMinutes > 1439 or typeof(value.offsetKnown) != "bool" then return error(TIMESTAMP_ERR, "invalid timestamp") end if
  if not value.offsetKnown and value.offsetMinutes != 0 then return error(TIMESTAMP_ERR, "unknown offset must be zero") end if
  dateTime = time.datetime.toString(value.localTime)
  if typeof(dateTime) != "string" then return error(TIMESTAMP_ERR, "invalid timestamp date") end if
  result = stringSlice(dateTime, 0, 10) + "T" + stringSlice(dateTime, 11, len(dateTime) - 11)
  offset = value.offsetMinutes
  if offset == 0 then
    if value.offsetKnown then return result + "Z" end if
    return result + "-00:00"
  end if
  sign = "+"
  if offset < 0 then sign = "-"; offset = -offset end if
  minutes = offset % 60
  hours = (offset - minutes) / 60
  return result + sign + fmt.padLeft("" + hours, 2, "0") + ":" + fmt.padLeft("" + minutes, 2, "0")
end function
