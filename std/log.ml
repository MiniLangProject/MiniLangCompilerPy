// SPDX-License-Identifier: Apache-2.0
//! Level-filtered logging with per-logger output callbacks.
package std.log

import std.time as time
import std.time.rfc3339 as timestamps

/// Severity levels in ascending order.
enum Level
  DEBUG = 0
  INFO = 1
  WARNING = 2
  ERROR = 3
end enum

/// A log entry passed to a sink.
struct Record
  /// UTC timestamp in Unix milliseconds.
  unixMillis
  /// Logging severity.
  level
  /// Original log message.
  message
end struct

/// A level threshold and a callback for delivered messages.
struct Logger
  /// Lowest severity forwarded to the sink.
  minimumLevel
  /// Callback invoked with the log record.
  sink

  /// Emit a log record when it meets the configured threshold.
  /// @param level One of the Level constants.
  /// @param message Message text.
  function write(level, message)
    if not _validLevel(level) or typeof(message) != "string" then return error(2753, "invalid log level or message") end if
    if level < this.minimumLevel then return false end if
    callback = this.sink
    result = try(callback(Record(time.datetime.nowUnixMillisUtc(), level, message)))
    if typeof(result) == "error" then return result end if
    return true
  end function

  /// Write a debug entry.
  /// @param message Message text.
  function debug(message) return this.write(Level.DEBUG, message) end function
  /// Write an informational entry.
  /// @param message Message text.
  function info(message) return this.write(Level.INFO, message) end function
  /// Write a warning entry.
  /// @param message Message text.
  function warning(message) return this.write(Level.WARNING, message) end function
  /// Write an error entry.
  /// @param message Message text.
  function logError(message) return this.write(Level.ERROR, message) end function
end struct

/// Check the range of severity levels.
/// @internal
function _validLevel(value)
  return typeof(value) == "int" and value >= Level.DEBUG and value <= Level.ERROR
end function

/// Format one record as a timestamp, severity and message.
/// @param entry Log record received by a sink.
function format(entry)
  if entry is not Record or not _validLevel(entry.level) then return error(2753, "invalid log record") end if
  names = ["DEBUG", "INFO", "WARNING", "ERROR"]
  timestamp = timestamps.fromUnixMillis(entry.unixMillis)
  return timestamps.format(timestamp) + " " + names[entry.level] + " " + entry.message
end function

/// Send a formatted entry to the console.
/// @internal
function _console(entry)
  print format(entry)
end function

/// Create a logger with a minimum severity and optional custom output.
/// @param minimumLevel Lowest Level forwarded to the sink.
/// @param sink Callable receiving a Record, or void for console output.
function create(minimumLevel = Level.INFO, sink = void)
  if not _validLevel(minimumLevel) then return error(2753, "invalid log threshold") end if
  if typeof(sink) == "void" then sink = _console end if
  if typeof(sink) != "function" then return error(2753, "invalid log sink") end if
  return Logger(minimumLevel, sink)
end function
