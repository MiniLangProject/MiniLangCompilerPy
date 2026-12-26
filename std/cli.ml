// SPDX-License-Identifier: Apache-2.0
//! Portable command-line option parsing.
package std.cli

import std.ds.hashmap as maps
import std.ds.list as lists
import std.string as strings

/// Invalid command-line schema or arguments.
const CLI_ERR = 2750

/// Specification for one named option.
struct Option
  /// Long name without the double dash.
  name
  /// Optional one-character alias without the dash.
  shortName
  /// Whether this option consumes a string value.
  takesValue
end struct

/// Parsed options and positional arguments.
struct Arguments
  /// Map from long names to ordered lists of supplied values.
  options
  /// Positional arguments in input order.
  positional

  /// Report whether an option occurred.
  /// @param name Long option name.
  function has(name) return this.options.has(name) end function

  /// Return the last value, true for a flag, or void if absent.
  /// @param name Long option name.
  function get(name)
    if not this.options.has(name) then return end if
    values = this.options.get(name)
    return values.get(values.len() - 1)
  end function

  /// Return all values supplied for an option, in input order.
  /// @param name Long option name.
  function all(name)
    if not this.options.has(name) then return [] end if
    values = this.options.get(name)
    return values.toArray()
  end function
end struct

/// Add a parsed flag or value to one option's occurrence list.
/// @internal
function _add(values, name, value)
  if not values.has(name) then values.set(name, lists.List.new()) end if
  occurrences = values.get(name)
  occurrences.add(value)
end function

/// Parse named options. Handles --name=value, short flag groups, and --.
/// @param argv Arguments excluding the executable.
/// @param options Array of Option specifications.
function parse(argv, options)
  if typeof(argv) != "array" or typeof(options) != "array" then return error(CLI_ERR, "expected argument and option arrays") end if
  longNames = maps.HashMap.new()
  shortNames = maps.HashMap.new()
  for each option in options
    if option is not Option or typeof(option.name) != "string" or option.name == "" or typeof(option.takesValue) != "bool" then return error(CLI_ERR, "invalid option specification") end if
    for offset = 0 to len(option.name) - 1
      char = option.name[offset]
      if not strings.isAlnumAscii(char) and (char != "-" or offset == 0) then return error(CLI_ERR, "invalid long option name") end if
    end for
    if longNames.has(option.name) then return error(CLI_ERR, "duplicate option --" + option.name) end if
    longNames.set(option.name, option)
    short = option.shortName
    if typeof(short) != "void" and short != "" then
      if typeof(short) != "string" or len(short) != 1 or not strings.isAlnumAscii(short) then return error(CLI_ERR, "invalid short option alias") end if
      if shortNames.has(short) then return error(CLI_ERR, "duplicate option -" + short) end if
      shortNames.set(short, option)
    end if
  end for
  values = maps.HashMap.new()
  positional = lists.List.new()
  afterSeparator = false
  index = 0
  while index < len(argv)
    arg = argv[index]
    index = index + 1
    if typeof(arg) != "string" then return error(CLI_ERR, "argument must be a string") end if
    if afterSeparator or arg == "-" or not stringStartsWith(arg, "-") then
      positional.add(arg)
    else if arg == "--" then
      afterSeparator = true
    else if stringStartsWith(arg, "--") then
      equals = stringIndexOf(arg, "=", 2)
      endName = len(arg)
      if equals >= 0 then endName = equals end if
      name = stringSlice(arg, 2, endName - 2)
      if not longNames.has(name) then return error(CLI_ERR, "unknown option --" + name) end if
      option = longNames.get(name)
      value = true
      if option.takesValue then
        if equals >= 0 then
          value = stringSlice(arg, equals + 1, len(arg) - equals - 1)
        else
          if index >= len(argv) or argv[index] == "--" or typeof(argv[index]) != "string" then return error(CLI_ERR, "missing value for --" + name) end if
          value = argv[index]
          index = index + 1
        end if
      else if equals >= 0 then
        return error(CLI_ERR, "flag does not take a value: --" + name)
      end if
      _add(values, name, value)
    else
      offset = 1
      while offset < len(arg)
        alias = arg[offset]
        offset = offset + 1
        if not shortNames.has(alias) then return error(CLI_ERR, "unknown option -" + alias) end if
        option = shortNames.get(alias)
        value = true
        if option.takesValue then
          if offset < len(arg) then
            value = stringSlice(arg, offset, len(arg) - offset)
            offset = len(arg)
          else
            if index >= len(argv) or argv[index] == "--" or typeof(argv[index]) != "string" then return error(CLI_ERR, "missing value for -" + alias) end if
            value = argv[index]
            index = index + 1
          end if
        end if
        _add(values, option.name, value)
      end while
    end if
  end while
  return Arguments(values, positional.toArray())
end function
