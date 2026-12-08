/*
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

//! Provides the std time package.

package std.time
import std.string as s
import std.fmt as fmt

/// Monotonic timing, durations and calendar conversion on the selected OS target.
const TIME_ERR = 300
/// Track the max portable sleep ms value used by this standard-library module.
const MAX_PORTABLE_SLEEP_MS = 2147483647

/// Construct a consistent date/time validation error.
/// @internal
function _timeErr(msg)
  return error(TIME_ERR, msg)
end function

/*
std.time

Native platform time helpers plus a portable calendar/date/time library.
- ticks(): monotonic milliseconds since boot
- sleep(ms): sleep for a number of milliseconds
- date/clock/datetime: parsing, formatting, arithmetic
*/

/// SYSTEMTIME decoding helpers (used for WinAPI GetLocalTime/GetSystemTime).
const SYSTEMTIME_SIZE = 16

/// Managed wall-clock representation shared by the Win32 and POSIX adapters.
struct SystemTime
  /// Year associated with `SystemTime`.
  year,
  /// Month associated with `SystemTime`.
  month,
  /// Day of week associated with `SystemTime`.
  dayOfWeek,
  /// Day associated with `SystemTime`.
  day,
  /// Hour associated with `SystemTime`.
  hour,
  /// Minute associated with `SystemTime`.
  minute,
  /// Second associated with `SystemTime`.
  second,
  /// Millisecond associated with `SystemTime`.
  millisecond,
end struct

/// Decode one little-endian 16-bit field from a native structure buffer.
/// @internal
function _u16le(b, off)
  /*
  read an unsigned 16-bit little-endian value from a byte buffer
  input: bytes b, int off
  returns: int value
  */
  return b[off] + b[off + 1] * 256
end function

/// Convert a 16-byte SYSTEMTIME buffer into a managed value.
/// @internal
function _decodeSystemTime(buf)
  /*
  decode a native little-endian wall-clock buffer into a SystemTime struct
  input: bytes buf (length >= 16)
  returns: SystemTime value (or void on invalid input)
  */
  if typeof(buf) != "bytes" then
    return
  end if
  if len(buf) < 16 then
    return
  end if

  return std.time.SystemTime(
  std.time._u16le(buf, 0),
  std.time._u16le(buf, 2),
  std.time._u16le(buf, 4),
  std.time._u16le(buf, 6),
  std.time._u16le(buf, 8),
  std.time._u16le(buf, 10),
  std.time._u16le(buf, 12),
  std.time._u16le(buf, 14)
)
end function

// ------------------------------------------------------------
// Platform-native time helpers.
// ------------------------------------------------------------

#if TARGET_OS == "windows"
namespace win32
  // SYSTEMTIME layout for GetLocalTime/GetSystemTime
  extern struct SYSTEMTIME
    /// Year associated with `SYSTEMTIME`.
    year as u16
    /// Month associated with `SYSTEMTIME`.
    month as u16
    /// Day of week associated with `SYSTEMTIME`.
    dayOfWeek as u16
    /// Day associated with `SYSTEMTIME`.
    day as u16
    /// Hour associated with `SYSTEMTIME`.
    hour as u16
    /// Minute associated with `SYSTEMTIME`.
    minute as u16
    /// Second associated with `SYSTEMTIME`.
    second as u16
    /// Millisecond associated with `SYSTEMTIME`.
    millisecond as u16
  end struct

  /// Use the 64-bit tick counter to avoid 32-bit wrap-around.
  /// @internal
  extern function GetTickCount64() from "kernel32.dll" returns u64
  /// Provide sleep behavior for this standard-library module.
  /// @internal
  extern function Sleep(dwMilliseconds as u32) from "kernel32.dll" returns void

  /// Wall-clock (local / UTC) WinAPI uses an out-pointer. The MiniLang stdlib provides 0-arg wrappers that return a decoded std.time.SystemTime value.
  /// @internal
  extern function _GetLocalTime(outBuf as bytes) from "kernel32.dll" symbol "GetLocalTime" returns void
  /// Returns get system time.
  /// @internal
  extern function _GetSystemTime(outBuf as bytes) from "kernel32.dll" symbol "GetSystemTime" returns void

  /// Get local wall-clock time via Win32 GetLocalTime.
  function GetLocalTime()
    buf = bytes(std.time.SYSTEMTIME_SIZE)
    _GetLocalTime(buf)
    return std.time._decodeSystemTime(buf)
  end function

  /// Get UTC wall-clock time via Win32 GetSystemTime.
  function GetSystemTime()
    buf = bytes(std.time.SYSTEMTIME_SIZE)
    _GetSystemTime(buf)
    return std.time._decodeSystemTime(buf)
  end function
end namespace

/// Provide the native ticks operation for this standard-library module.
/// @internal
function _nativeTicks()
  return std.time.win32.GetTickCount64()
end function

/// Provide the native local time operation for this standard-library module.
/// @internal
function _nativeLocalTime()
  return std.time.win32.GetLocalTime()
end function

/// Provide the native utc time operation for this standard-library module.
/// @internal
function _nativeUtcTime()
  return std.time.win32.GetSystemTime()
end function
#else
namespace linux
  /// Current clock realtime used by this routine.
  const CLOCK_REALTIME = 0
  /// Current clock monotonic used by this routine.
  #if TARGET_OS == "macos"
const CLOCK_MONOTONIC = 6
#else
const CLOCK_MONOTONIC = 1
#endif
  /// Current timespec size used by this routine.
  const TIMESPEC_SIZE = 16
  /// Current tm size used by this routine.
  const TM_SIZE = 56

  /// Provide clock gettime behavior for this standard-library module.
  /// @internal
  #if TARGET_OS == "minux"
  extern function clock_gettime(clockId as int, output as bytes) from "libc.so.1" returns i32
  #else
  #if TARGET_OS == "macos"
  extern function clock_gettime(clockId as int, output as bytes) from "/usr/lib/libSystem.B.dylib" returns i32
  #else
  extern function clock_gettime(clockId as int, output as bytes) from "libc.so.6" returns i32
  #endif
  #endif
  /// Provide nanosleep behavior for this standard-library module.
  /// @internal
  #if TARGET_OS == "minux"
  extern function nanosleep(request as bytes, remaining as ptr) from "libc.so.1" returns i32
  #else
  #if TARGET_OS == "macos"
  extern function nanosleep(request as bytes, remaining as ptr) from "/usr/lib/libSystem.B.dylib" returns i32
  #else
  extern function nanosleep(request as bytes, remaining as ptr) from "libc.so.6" returns i32
  #endif
  #endif
  /// Provide localtime r behavior for this standard-library module.
  /// @internal
  #if TARGET_OS == "minux"
  extern function localtime_r(timeValue as bytes, output as bytes) from "libc.so.1" returns ptr
  #else
  #if TARGET_OS == "macos"
  extern function localtime_r(timeValue as bytes, output as bytes) from "/usr/lib/libSystem.B.dylib" returns ptr
  #else
  extern function localtime_r(timeValue as bytes, output as bytes) from "libc.so.6" returns ptr
  #endif
  #endif
  /// Provide gmtime r behavior for this standard-library module.
  /// @internal
  #if TARGET_OS == "minux"
  extern function gmtime_r(timeValue as bytes, output as bytes) from "libc.so.1" returns ptr
  #else
  #if TARGET_OS == "macos"
  extern function gmtime_r(timeValue as bytes, output as bytes) from "/usr/lib/libSystem.B.dylib" returns ptr
  #else
  extern function gmtime_r(timeValue as bytes, output as bytes) from "libc.so.6" returns ptr
  #endif
  #endif

  /// Provide i32le behavior for this standard-library module.
  /// @internal
  function _i32le(buffer, offset)
    value = buffer[offset] | (buffer[offset + 1] << 8) | (buffer[offset + 2] << 16) | (buffer[offset + 3] << 24)
    if (value & 0x80000000) != 0 then value = value - 0x100000000 end if
    return value
  end function

  /// Provide i64le behavior for this standard-library module.
  /// @internal
  function _i64le(buffer, offset)
#if TARGET_OS == "macos"
    value = buffer[offset + 7]
    if value >= 128 then value = value - 256 end if
    i = 6
    while i >= 0
      value = (value << 8) | buffer[offset + i]
      i = i - 1
    end while
    return value
#else
    upperOffset = offset + 4
    return asm unsafe x64(in buffer as bytes, in offset as int, in upperOffset as int, scratch upper as int) returns int
      mov result, dword [buffer.data + offset]
      mov upper, dword [buffer.data + upperOffset]
      shl upper, 32
      or result, upper
    end asm
#endif
  end function

  /// Provide put i64 behavior for this standard-library module.
  /// @internal
  function _putI64(buffer, offset, value)
#if TARGET_OS == "macos"
    i = 0
    while i < 8
      buffer[offset + i] = (value >> (i * 8)) & 255
      i = i + 1
    end while
#else
    upperOffset = offset + 4
    asm unsafe x64(inout buffer as bytes, in offset as int, in upperOffset as int, in value as int, scratch upper as int)
      mov dword [buffer.data + offset], value
      mov upper, value
      shr upper, 32
      mov dword [buffer.data + upperOffset], upper
    end asm
#endif
  end function

  /// Returns decode tm.
  /// @internal
  function _decodeTm(buffer, milliseconds)
    return std.time.SystemTime(
      _i32le(buffer, 20) + 1900,
      _i32le(buffer, 16) + 1,
      _i32le(buffer, 24),
      _i32le(buffer, 12),
      _i32le(buffer, 8),
      _i32le(buffer, 4),
      _i32le(buffer, 0),
      milliseconds
    )
  end function

  /// Provide wall clock behavior for this standard-library module.
  /// @internal
  function _wallClock(localTime)
    stamp = bytes(TIMESPEC_SIZE, 0)
    if clock_gettime(CLOCK_REALTIME, stamp) != 0 then return end if
    tm = bytes(TM_SIZE, 0)
    result = 0
    if localTime then
      result = localtime_r(stamp, tm)
    else
      result = gmtime_r(stamp, tm)
    end if
    if result == 0 then return end if
    nanoseconds = _i64le(stamp, 8)
    milliseconds = (nanoseconds - (nanoseconds % 1000000)) / 1000000
    return _decodeTm(tm, milliseconds)
  end function
end namespace

/// Provide the native ticks operation for this standard-library module.
/// @internal
function _nativeTicks()
  stamp = bytes(std.time.linux.TIMESPEC_SIZE, 0)
  if std.time.linux.clock_gettime(std.time.linux.CLOCK_MONOTONIC, stamp) != 0 then return 0 end if
  nanoseconds = std.time.linux._i64le(stamp, 8)
  return std.time.linux._i64le(stamp, 0) * 1000 + (nanoseconds - (nanoseconds % 1000000)) / 1000000
end function

/// Provide the native local time operation for this standard-library module.
/// @internal
function _nativeLocalTime()
  return std.time.linux._wallClock(true)
end function

/// Provide the native utc time operation for this standard-library module.
/// @internal
function _nativeUtcTime()
  return std.time.linux._wallClock(false)
end function
#endif

/// Read monotonic milliseconds since system start (no wall-clock).
function ticks()
  // Milliseconds since system start (monotonic). Returns an int-compatible u64.
  return std.time._nativeTicks()
end function

/// Sleep for a number of milliseconds.
/// @param ms Value supplied for `ms`.
function sleep(ms)
  // Sleeps for `ms` milliseconds. Native timeout widths differ, so values
  // outside the portable signed-32-bit range are rejected as a no-op.
  if typeof(ms) != "int" then
    return
  end if
  if ms < 0 or ms > MAX_PORTABLE_SLEEP_MS then
    return
  end if
#if TARGET_OS == "windows"
  std.time.win32.Sleep(ms)
#else
  request = bytes(std.time.linux.TIMESPEC_SIZE, 0)
  seconds = (ms - (ms % 1000)) / 1000
  nanoseconds = (ms % 1000) * 1000000
  i = 0
  while i < 8
    request[i] = (seconds >> (i * 8)) & 0xFF
    request[8 + i] = (nanoseconds >> (i * 8)) & 0xFF
    i = i + 1
  end while
  std.time.linux.nanosleep(request, 0)
#endif
end function

/// Compute elapsed milliseconds between two tick readings.
/// @param start_time Value supplied for `start_time`.
/// @param end_time Value supplied for `end_time`.
function elapsed(start_time, end_time)
  // Returns elapsed milliseconds between two tick readings.
  // With GetTickCount64, wrap-around is not a practical concern.
  if typeof(start_time) != "int" or typeof(end_time) != "int" then
    return
  end if
  if end_time < start_time then
    return
  end if
  return end_time - start_time
end function

/// Calendar date/time (proleptic Gregorian, year 1..9999).
struct Date
  /// Year associated with `Date`.
  year,
  /// Month associated with `Date`.
  month,
  /// Day associated with `Date`.
  day,
end struct

/// Time-of-day value with millisecond precision.
struct Time
  /// Hour associated with `Time`.
  hour,
  /// Minute associated with `Time`.
  minute,
  /// Second associated with `Time`.
  second,
  /// Millisecond associated with `Time`.
  millisecond,
end struct

/// Calendar date plus time-of-day with millisecond precision.
struct DateTime
  /// Date associated with `DateTime`.
  date,
  /// Time associated with `DateTime`.
  time,
end struct

/// Ordinal day count for 1970-01-01, with 0001-01-01 as day 0.
const UNIX_EPOCH_ORDINAL = 719162

/// Normalize integer-like values for calendar arithmetic.
/// @internal
function _toInt(x)
  /*
  convert a value to int if possible
  input: any x
  returns: int value (or void if conversion fails)
  */
  if typeof(x) == "int" then
    return x
  end if
  if typeof(x) == "string" then
    n = toNumber(x)
    if typeof(n) != "int" then
      return
    end if
    return n
  end if
  return
end function

/// Integer division that truncates toward zero.
/// @internal
function _idiv(a, b)
  /*
  integer floor division for ints (using '%' semantics)
  input: int a, int b
  returns: int q = floor(a/b) (or void on invalid input)
  */
  if typeof(a) != "int" or typeof(b) != "int" then
    return
  end if
  if b == 0 then
    return
  end if
  rem = a % b
  return (a - rem) / b
end function

/// Format an int as two digits (zero padded).
/// @internal
function _pad2(n)
  return fmt.padLeft("" + n, 2, "0")
end function

/// Format an int as three digits (zero padded).
/// @internal
function _pad3(n)
  return fmt.padLeft("" + n, 3, "0")
end function

/// Format an int as four digits (zero padded).
/// @internal
function _pad4(n)
  return fmt.padLeft("" + n, 4, "0")
end function

// Calendar-date construction, validation and arithmetic.
namespace date
  /// Check if a year is a leap year (Gregorian rules).
  /// @param year Value supplied for `year`.
  function isLeapYear(year)
    if typeof(year) != "int" then
      return false
    end if
    if (year % 4) != 0 then
      return false
    end if
    if (year % 100) != 0 then
      return true
    end if
    return (year % 400) == 0
  end function

  /// Number of days in a month for a given year.
  /// @param year Value supplied for `year`.
  /// @param month Value supplied for `month`.
  function daysInMonth(year, month)
    if typeof(year) != "int" or typeof(month) != "int" then
      return
    end if
    if month < 1 or month > 12 then
      return
    end if

    if month == 1 then return 31 end if
    if month == 2 then
      if std.time.date.isLeapYear(year) then return 29 end if
      return 28
    end if
    if month == 3 then return 31 end if
    if month == 4 then return 30 end if
    if month == 5 then return 31 end if
    if month == 6 then return 30 end if
    if month == 7 then return 31 end if
    if month == 8 then return 31 end if
    if month == 9 then return 30 end if
    if month == 10 then return 31 end if
    if month == 11 then return 30 end if
    return 31 // month == 12
  end function

  /// Validate a date triple (year, month, day).
  /// @param year Value supplied for `year`.
  /// @param month Value supplied for `month`.
  /// @param day Value supplied for `day`.
  function isValidYMD(year, month, day)
    if typeof(year) != "int" or typeof(month) != "int" or typeof(day) != "int" then
      return false
    end if
    if year < 1 or year > 9999 then
      return false
    end if

    dim = std.time.date.daysInMonth(year, month)
    if typeof(dim) == "void" then
      return false
    end if

    return day >= 1 and day <= dim
  end function

  /// Validate a Date struct.
  /// @param d Value supplied for `d`.
  function isValid(d)
    return std.time.date.isValidYMD(d.year, d.month, d.day)
  end function

  /// Convert a Date to an ordinal day count.
  /// @param d Value supplied for `d`.
  function toOrdinal(d)
    // Days since 0001-01-01 (day 0). Valid for year 1..9999.
    if not std.time.date.isValid(d) then
      return
    end if

    y = d.year
    m = d.month
    dd = d.day

    y1 = y - 1
    leap = std.time._idiv(y1, 4) - std.time._idiv(y1, 100) + std.time._idiv(y1, 400)
    days = y1 * 365 + leap

    // Days before month in a common year. idx: month-1
    cum =[0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    days = days + cum[m - 1]

    if m > 2 and std.time.date.isLeapYear(y) then
      days = days + 1
    end if

    return days +(dd - 1)
  end function

  /// Inverse of toOrdinal.
  /// @param days Value supplied for `days`.
  function fromOrdinal(days)
    // Inverse of toOrdinal. `days` is days since 0001-01-01 (day 0).
    if typeof(days) != "int" then
      return
    end if
    if days < 0 then
      return
    end if

    n = days
    y = 1

    // 400-year cycles
    n400 = std.time._idiv(n, 146097)
    y = y +(n400 * 400)
    n = n -(n400 * 146097)

    // 100-year cycles (max 3)
    n100 = std.time._idiv(n, 36524)
    if n100 == 4 then n100 = 3 end if
    y = y +(n100 * 100)
    n = n -(n100 * 36524)

    // 4-year cycles
    n4 = std.time._idiv(n, 1461)
    y = y +(n4 * 4)
    n = n -(n4 * 1461)

    // 1-year cycles (max 3)
    n1 = std.time._idiv(n, 365)
    if n1 == 4 then n1 = 3 end if
    y = y + n1
    n = n -(n1 * 365)

    if y < 1 or y > 9999 then
      return
    end if

    doy = n // 0..365
    m = 1
    while m <= 12
      dim = std.time.date.daysInMonth(y, m)
      if doy < dim then
        break
      end if
      doy = doy - dim
      m = m + 1
    end while

    return std.time.Date(y, m, doy + 1)
  end function

  /// Compare two dates.
  /// @param a First input value.
  /// @param b Second input value.
  function compare(a, b)
    if a.year < b.year then return -1 end if
    if a.year > b.year then return 1 end if
    if a.month < b.month then return -1 end if
    if a.month > b.month then return 1 end if
    if a.day < b.day then return -1 end if
    if a.day > b.day then return 1 end if
    return 0
  end function

  /// Add days to a date.
  /// @param d Value supplied for `d`.
  /// @param delta Value supplied for `delta`.
  function addDays(d, delta)
    if typeof(delta) != "int" then
      return
    end if
    ord = std.time.date.toOrdinal(d)
    if typeof(ord) == "void" then
      return
    end if
    return std.time.date.fromOrdinal(ord + delta)
  end function

  /// Difference in days between two dates.
  /// @param a First input value.
  /// @param b Second input value.
  function diffDays(a, b)
    oa = std.time.date.toOrdinal(a)
    ob = std.time.date.toOrdinal(b)
    if typeof(oa) == "void" or typeof(ob) == "void" then
      return
    end if
    return ob - oa
  end function

  /// Compute day of week for a date.
  /// @param d Value supplied for `d`.
  function dayOfWeek(d)
    // Monday=1 .. Sunday=7
    ord = std.time.date.toOrdinal(d)
    if typeof(ord) == "void" then
      return
    end if
    // 0001-01-01 is Monday => ord=0 => 1
    return ((ord % 7) + 1)
  end function

  /// Format date as YYYY-MM-DD.
  /// @param d Value supplied for `d`.
  function toString(d)
    if not std.time.date.isValid(d) then
      return
    end if
    return std.time._pad4(d.year) + "-" + std.time._pad2(d.month) + "-" + std.time._pad2(d.day)
  end function

  /// Parse a date in the form YYYY-MM-DD.
  /// @param text Text to process.
  function parse(text)
    // Returns Date OR error(...)
    if typeof(text) != "string" then
      return _timeErr("date.parse: expected string")
    end if

    s0 = s.trim(text)
    parts = s.split(s0, "-")
    if typeof(parts) == "void" or len(parts) != 3 then
      return _timeErr("date.parse: expected YYYY-MM-DD")
    end if

    yy = std.time._toInt(parts[0])
    mm = std.time._toInt(parts[1])
    dd = std.time._toInt(parts[2])

    if typeof(yy) == "void" or typeof(mm) == "void" or typeof(dd) == "void" then
      return _timeErr("date.parse: invalid number")
    end if

    if not std.time.date.isValidYMD(yy, mm, dd) then
      return _timeErr("date.parse: invalid date")
    end if

    return std.time.Date(yy, mm, dd)
  end function
end namespace

// Time-of-day construction, formatting and arithmetic.
namespace clock
  /// Validate a time quadruple (hour, minute, second, millisecond).
  /// @param h Value supplied for `h`.
  /// @param m Value supplied for `m`.
  /// @param s0 Value supplied for `s0`.
  /// @param ms Value supplied for `ms`.
  function isValidHMSM(h, m, s0, ms)
    if typeof(h) != "int" or typeof(m) != "int" or typeof(s0) != "int" or typeof(ms) != "int" then
      return false
    end if
    if h < 0 or h > 23 then return false end if
    if m < 0 or m > 59 then return false end if
    if s0 < 0 or s0 > 59 then return false end if
    if ms < 0 or ms > 999 then return false end if
    return true
  end function

  /// Validate a Time struct.
  /// @param t Value supplied for `t`.
  function isValid(t)
    return std.time.clock.isValidHMSM(t.hour, t.minute, t.second, t.millisecond)
  end function

  /// Compare two times.
  /// @param a First input value.
  /// @param b Second input value.
  function compare(a, b)
    if a.hour < b.hour then return -1 end if
    if a.hour > b.hour then return 1 end if
    if a.minute < b.minute then return -1 end if
    if a.minute > b.minute then return 1 end if
    if a.second < b.second then return -1 end if
    if a.second > b.second then return 1 end if
    if a.millisecond < b.millisecond then return -1 end if
    if a.millisecond > b.millisecond then return 1 end if
    return 0
  end function

  /// Convert a Time into milliseconds since 00:00:00.000.
  /// @param t Value supplied for `t`.
  function toMillis(t)
    if not std.time.clock.isValid(t) then
      return
    end if
    return (((t.hour * 60 + t.minute) * 60 + t.second) * 1000) + t.millisecond
  end function

  /// Convert milliseconds since 00:00 into a Time.
  /// @param ms Value supplied for `ms`.
  function fromMillis(ms)
    if typeof(ms) != "int" then
      return
    end if
    if ms < 0 or ms >= 86400000 then
      return
    end if

    h = std.time._idiv(ms, 3600000)
    rem = ms % 3600000
    mi = std.time._idiv(rem, 60000)
    rem2 = rem % 60000
    ss = std.time._idiv(rem2, 1000)
    mss = rem2 % 1000

    return std.time.Time(h, mi, ss, mss)
  end function

  /// Add milliseconds to a time (wraps within 24h).
  /// @param t Value supplied for `t`.
  /// @param delta Value supplied for `delta`.
  function addMillis(t, delta)
    if typeof(delta) != "int" then
      return
    end if
    base = std.time.clock.toMillis(t)
    if typeof(base) == "void" then
      return
    end if

    total = base + delta
    total = total % 86400000
    if total < 0 then
      total = total + 86400000
    end if

    return std.time.clock.fromMillis(total)
  end function

  /// Format time as HH:MM:SS.mmm.
  /// @param t Value supplied for `t`.
  function toString(t)
    if not std.time.clock.isValid(t) then
      return
    end if
    return std.time._pad2(t.hour) + ":" + std.time._pad2(t.minute) + ":" + std.time._pad2(t.second) + "." + std.time._pad3(t.millisecond)
  end function

  /// Parse time in the form HH:MM or HH:MM:SS[.mmm].
  /// @param text Text to process.
  function parse(text)
    // Returns Time OR error(...)
    if typeof(text) != "string" then
      return _timeErr("time.parse: expected string")
    end if

    s0 = s.trim(text)
    parts = s.split(s0, ":")
    if typeof(parts) == "void" or(len(parts) != 2 and len(parts) != 3) then
      return _timeErr("time.parse: expected HH:MM or HH:MM:SS[.mmm]")
    end if

    hh = std.time._toInt(parts[0])
    mm = std.time._toInt(parts[1])
    ss = 0
    ms = 0

    if typeof(hh) == "void" or typeof(mm) == "void" then
      return _timeErr("time.parse: invalid number")
    end if

    if len(parts) == 3 then
      secPart = parts[2]
      dot = s.indexOf(secPart, ".", 0)
      if typeof(dot) == "void" then
        return _timeErr("time.parse: internal error")
      end if

      if dot >= 0 then
        left = s.substr(secPart, 0, dot)
        right = s.substr(secPart, dot + 1, len(secPart) -(dot + 1))
        ss = std.time._toInt(left)
        ms = std.time._toInt(right)
        if typeof(ss) == "void" or typeof(ms) == "void" then
          return _timeErr("time.parse: invalid number")
        end if
      else
        ss = std.time._toInt(secPart)
        if typeof(ss) == "void" then
          return _timeErr("time.parse: invalid number")
        end if
      end if
    end if

    if not std.time.clock.isValidHMSM(hh, mm, ss, ms) then
      return _timeErr("time.parse: invalid time")
    end if

    return std.time.Time(hh, mm, ss, ms)
  end function
end namespace

// Combined local/UTC date-time conversion and arithmetic.
namespace datetime
  /// Validate a DateTime struct.
  /// @param dt Value supplied for `dt`.
  function isValid(dt)
    return std.time.date.isValid(dt.date) and std.time.clock.isValid(dt.time)
  end function

  /// Compare two date-times.
  /// @param a First input value.
  /// @param b Second input value.
  function compare(a, b)
    c = std.time.date.compare(a.date, b.date)
    if c != 0 then
      return c
    end if
    return std.time.clock.compare(a.time, b.time)
  end function

  /// Convert a DateTime to milliseconds since 0001-01-01 00:00:00.000.
  /// @param dt Value supplied for `dt`.
  function toMillis(dt)
    if not std.time.datetime.isValid(dt) then
      return
    end if

    day_ms = 86400000
    ord = std.time.date.toOrdinal(dt.date)
    ms = std.time.clock.toMillis(dt.time)

    if typeof(ord) == "void" or typeof(ms) == "void" then
      return
    end if

    return (ord * day_ms) + ms
  end function

  /// Add milliseconds to a DateTime.
  /// @param dt Value supplied for `dt`.
  /// @param delta Value supplied for `delta`.
  function addMillis(dt, delta)
    if typeof(delta) != "int" then
      return
    end if
    if not std.time.datetime.isValid(dt) then
      return
    end if

    day_ms = 86400000
    base = std.time.clock.toMillis(dt.time)
    if typeof(base) == "void" then
      return
    end if

    total = base + delta
    carry = std.time._idiv(total, day_ms)
    rem = total % day_ms
    if rem < 0 then
      rem = rem + day_ms
      carry = carry - 1
    end if

    nd = std.time.date.addDays(dt.date, carry)
    if typeof(nd) == "void" then
      return
    end if

    nt = std.time.clock.fromMillis(rem)
    return std.time.DateTime(nd, nt)
  end function

  /// Add whole days to a DateTime (keeps clock time).
  /// @param dt Value supplied for `dt`.
  /// @param deltaDays Value supplied for `deltaDays`.
  function addDays(dt, deltaDays)
    if typeof(deltaDays) != "int" then
      return
    end if
    if not std.time.datetime.isValid(dt) then
      return
    end if
    nd = std.time.date.addDays(dt.date, deltaDays)
    if typeof(nd) == "void" then
      return
    end if
    return std.time.DateTime(nd, dt.time)
  end function

  /// Format a DateTime as "YYYY-MM-DD HH:MM:SS.mmm".
  /// @param dt Value supplied for `dt`.
  function toString(dt)
    if not std.time.datetime.isValid(dt) then
      return
    end if
    return std.time.date.toString(dt.date) + " " + std.time.clock.toString(dt.time)
  end function

  /// Parse a DateTime in the form "YYYY-MM-DD HH:MM:SS[.mmm]" (also accepts 'T').
  /// @param text Text to process.
  function parse(text)
    // Returns DateTime OR error(...)
    if typeof(text) != "string" then
      return _timeErr("datetime.parse: expected string")
    end if

    s0 = s.trim(text)

    // Accept "YYYY-MM-DD HH:MM:SS" or "YYYY-MM-DDTHH:MM:SS"
    sep = " "
    if s.contains(s0, "T") then
      sep = "T"
    end if

    parts = s.split(s0, sep)
    if typeof(parts) == "void" or len(parts) != 2 then
      return _timeErr("datetime.parse: expected 'YYYY-MM-DD HH:MM:SS[.mmm]'")
    end if

    dr = std.time.date.parse(parts[0])
    if typeof(dr) == "error" then
      return _timeErr("datetime.parse: " + dr.message)
    end if

    tr = std.time.clock.parse(parts[1])
    if typeof(tr) == "error" then
      return _timeErr("datetime.parse: " + tr.message)
    end if

    return std.time.DateTime(dr, tr)
  end function

  /// Convert a native SystemTime value to a DateTime.
  /// @param st Value supplied for `st`.
  function fromSystemTime(st)
    // Convert the common native wall-clock value (returns void on invalid).
    if typeof(st) == "void" then
      return
    end if

    y = st.year
    mo = st.month
    da = st.day
    hh = st.hour
    mi = st.minute
    ss = st.second
    ms = st.millisecond

    if typeof(y) != "int" or typeof(mo) != "int" or typeof(da) != "int" then
      return
    end if
    if typeof(hh) != "int" or typeof(mi) != "int" or typeof(ss) != "int" or typeof(ms) != "int" then
      return
    end if

    d = std.time.Date(y, mo, da)
    t0 = std.time.Time(hh, mi, ss, ms)
    dt = std.time.DateTime(d, t0)

    if not std.time.datetime.isValid(dt) then
      return
    end if
    return dt
  end function

  /// Current local wall-clock DateTime.
  function nowLocal()
    st = std.time._nativeLocalTime()
    return std.time.datetime.fromSystemTime(st)
  end function

  /// Current UTC wall-clock DateTime.
  function nowUtc()
    st = std.time._nativeUtcTime()
    return std.time.datetime.fromSystemTime(st)
  end function

  /// Convert a DateTime to Unix milliseconds since 1970-01-01T00:00:00Z.
  /// @param dt Value supplied for `dt`.
  function toUnixMillis(dt)
    ms = std.time.datetime.toMillis(dt)
    if typeof(ms) == "void" then
      return
    end if
    return ms -(std.time.UNIX_EPOCH_ORDINAL * 86400000)
  end function

  /// Convert Unix milliseconds since 1970-01-01T00:00:00Z to a DateTime.
  /// @param unixMs Value supplied for `unixMs`.
  function fromUnixMillis(unixMs)
    if typeof(unixMs) != "int" then
      return
    end if

    total = unixMs +(std.time.UNIX_EPOCH_ORDINAL * 86400000)
    day_ms = 86400000
    days = std.time._idiv(total, day_ms)
    rem = total % day_ms
    if rem < 0 then
      rem = rem + day_ms
      days = days - 1
    end if

    if typeof(days) == "void" then
      return
    end if

    d = std.time.date.fromOrdinal(days)
    t0 = std.time.clock.fromMillis(rem)
    if typeof(d) == "void" or typeof(t0) == "void" then
      return
    end if
    return std.time.DateTime(d, t0)
  end function

  /// Current Unix milliseconds based on UTC time.
  function nowUnixMillisUtc()
    dt = std.time.datetime.nowUtc()
    if typeof(dt) == "void" then
      return
    end if
    return std.time.datetime.toUnixMillis(dt)
  end function
end namespace

/// Format a duration in milliseconds into a readable string.
/// @param ms Value supplied for `ms`.
function formatDuration(ms)
  if typeof(ms) != "int" then
    return
  end if

  sign = ""
  t = ms
  if t < 0 then
    sign = "-"
    t = -t
  end if

  if t < 1000 then
    return sign +("" + t) + "ms"
  end if

  sec = std.time._idiv(t, 1000)
  remMs = t % 1000
  if sec < 60 then
    return sign +("" + sec) + "s " +("" + remMs) + "ms"
  end if

  min = std.time._idiv(sec, 60)
  remSec = sec % 60
  if min < 60 then
    return sign +("" + min) + "m " + std.time._pad2(remSec) + "s"
  end if

  hr = std.time._idiv(min, 60)
  remMin = min % 60
  return sign +("" + hr) + "h " + std.time._pad2(remMin) + "m " + std.time._pad2(remSec) + "s"
end function

/// Format a Date as a string (YYYY-MM-DD).
/// @param d Value supplied for `d`.
function dateToString(d)
  return std.time.date.toString(d)
end function

/// Format a Time as a string (HH:MM:SS.mmm).
/// @param t Value supplied for `t`.
function clockToString(t)
  return std.time.clock.toString(t)
end function

/// Format a DateTime as a string (YYYY-MM-DD HH:MM:SS.mmm).
/// @param dt Value supplied for `dt`.
function datetimeToString(dt)
  return std.time.datetime.toString(dt)
end function
