// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Inspect native MiniLang libraries without loading executable code.
package std.reflect.discovery

import std.checksum.crc32 as crc32
import std.checksum.crc32c as crc32c
import std.ds.hashmap as maps
import std.ds.list as lists
import std.fs as fs
import std.reflect.resources as resourceReader
import std.reflect._module_image as image
import std.sort as order
import std.string as str

/// Metadata for one type declared inside a native library image.
struct LibraryType
  /// Qualified name recorded for the declared type.
  name as string
  /// Declaration form: struct, class, interface or enum.
  kind as string
  /// Module identity that contributed the declaration.
  moduleId as string
  /// Base type name for structs and classes, when declared.
  baseName as string?
  /// Interfaces or base interfaces listed by the declaration.
  declaredInterfaces as array
  /// True when the declaration is marked abstract.
  isAbstract as bool
  /// True when the declaration is a binary struct.
  isBinary as bool
  /// Attribute names attached to the type declaration.
  attributeNames as array
  /// Property names declared by the type.
  propertyNames as array
  /// Event names declared by the type.
  eventNames as array
end struct

/// ABI manifest decoded from one inspected native library file.
struct LibraryManifest
  /// File path the manifest was read from.
  path as string
  /// Image target reported by the module header.
  target as string
  /// Identity of the entry module inside the image.
  moduleId as string
  /// Entry package name, when the image declares one.
  packageName as string?
  /// CRC-32 and CRC-32C pair covering the module ABI.
  abiFingerprint as array
  /// Export name carrying the module descriptor.
  descriptorExport as string
  /// Runtime feature flags recorded for the module.
  runtimeFlags as int
  /// Number of package records stored in the image.
  sourceModuleCount as int
  /// Qualified names of parameterless integer entry functions.
  integerFunctions as array
  /// createPlugin factory qualified with the entry package.
  sharedFactory as string?
  /// File names of direct binary dependencies.
  dependencies as array
  /// Identities and fingerprints required from dependencies.
  dependencyRequirements as array
  /// All types declared across the image.
  types as array
  /// Attributed functions collected for plugin metadata.
  attributedFunctions as array = []
  /// Embedded resources listed in the image footer.
  resources as array = []
end struct

/// One named attribute with scalar arguments on a function.
struct FunctionAttribute
  /// Attribute name as written in the source.
  name as string
  /// String, int or bool arguments supplied to the attribute.
  arguments as array
end struct

/// A collected callable with its decoded attributes.
struct LibraryFunction
  /// Qualified name including namespace prefixes.
  name as string
  /// FunctionAttribute entries attached to the callable.
  attributes as array
end struct

/// One recorded dependency with the identity it must satisfy.
struct LibraryDependency
  /// File name expected for the dependency.
  fileName as string
  /// Module identity the provider must expose.
  moduleId as string
  /// ABI fingerprint pair recorded for the dependency.
  abiFingerprint as array
end struct

/// Outcome of scanning one directory for native libraries.
struct DiscoveryResult
  /// Manifests of libraries that inspected cleanly.
  libraries as array
  /// Per-file failures recorded during the scan.
  failures as array
end struct

/// One file that could not be inspected during a scan.
struct DiscoveryFailure
  /// Path of the rejected library file.
  path as string
  /// Error value produced while inspecting the file.
  failure,
end struct

/// @internal
/// Build the shared malformed-image error used across discovery.
function _malformed(message)
  return error(1661, message)
end function

/// @internal
/// Accept only non-empty strings without embedded NUL bytes.
function _name(value)
  return typeof(value) == "string" and value != "" and not str.contains(value, "\0")
end function

/// @internal
/// Unwrap the standard [tag, payload] declaration array pair.
function _array(value)
  if typeof(value) != "array" or len(value) != 2 or value[0] != "array" or typeof(value[1]) != "array" then
    return _malformed("Malformed MiniLang declaration array")
  end if
  return value[1]
end function

/// @internal
/// Decode one declaration node into a validated field map.
function _fields(node)
  if typeof(node) != "array" or len(node) != 3 or node[0] != "node" or typeof(node[1]) != "string" or typeof(node[2]) != "array" then
    return _malformed("Malformed MiniLang declaration")
  end if
  fields = maps.HashMap.new()
  for each item in node[2]
    if typeof(item) != "array" or len(item) != 2 or not _name(item[0]) or fields.has(item[0]) then
      return _malformed("Malformed or duplicate MiniLang declaration field")
    end if
    fields.set(item[0], item[1])
  end for
  return fields
end function

/// @internal
/// Validate and return an optional list of plain names.
function _names(value)
  if value is void then return [] end if
  names = _array(value)
  for each name in names
    if not _name(name) then return _malformed("Invalid MiniLang declaration name") end if
  end for
  return names
end function

/// @internal
/// Collect member names of one declaration kind from the manifest.
function _memberNames(value, kind)
  if value is void then return [] end if
  members = _array(value)
  names = lists.List.new()
  for each member in members
    name = member
    if typeof(member) == "array" then
      fields = _fields(member)
      if member[1] != kind then return _malformed("Invalid MiniLang member declaration") end if
      name = fields.get("name")
    end if
    if not _name(name) then return _malformed("Invalid MiniLang member declaration") end if
    names.add(name)
  end for
  return names.toArray()
end function

/// @internal
/// Extract attribute names from type attribute entries.
function _typeAttributeNames(value)
  if value is void then return [] end if
  names = lists.List.new()
  for each attribute in _array(value)
    entry = _array(attribute)
    if len(entry) != 3 or not _name(entry[0]) then return _malformed("Invalid MiniLang type attribute") end if
    names.add(entry[0])
  end for
  return names.toArray()
end function

/// @internal
/// Decode function attribute entries with scalar-only arguments.
function _attributes(value)
  if value is void then return [] end if
  attributes = _array(value)
  result = lists.List.new()
  for each attribute in attributes
    entry = _array(attribute)
    if len(entry) != 2 or not _name(entry[0]) then return _malformed("Invalid MiniLang function attribute") end if
    arguments = _array(entry[1])
    for each argument in arguments
      kind = typeof(argument)
      if kind != "string" and kind != "int" and kind != "bool" then
        return _malformed("Invalid MiniLang function attribute argument")
      end if
    end for
    result.add(FunctionAttribute(entry[0], arguments))
  end for
  return result.toArray()
end function

/// @internal
/// Record one attributed function under its qualified prefix.
function _collectFunction(fields, prefix, callables)
  name = fields.get("name")
  if not _name(name) then return _malformed("Missing MiniLang function name") end if
  attributes = _attributes(fields.get("attributes"))
  if len(attributes) > 0 then callables.add(LibraryFunction(prefix + name, attributes)) end if
end function

/// @internal
/// Recursively collect types and callables from declaration records.
function _collect(value, prefix, moduleId, types, seen, functions, factories, callables, entry)
  declarations = _array(value)
  for each declaration in declarations
    fields = _fields(declaration)
    kind = declaration[1]
    if kind == "FunctionDef" then _collectFunction(fields, prefix, callables) end if
    if kind == "FunctionDef" and entry then
      name = fields.get("name")
      parameters = _array(fields.get("params"))
      if _name(name) and len(parameters) == 0 and
         fields.get("is_async") != true and fields.get("is_iterator") != true then
        if fields.get("return_type") == "int" and fields.get("return_optional") != true then
          functions.add(prefix + name)
        end if
        if name == "createPlugin" then factories.add(prefix + name) end if
      end if
    end if
    if kind != "NamespaceDecl" and kind != "NamespaceDef" and kind != "StructDef" and
       kind != "InterfaceDef" and kind != "EnumDef" then continue end if

    name = fields.get("name")
    if not _name(name) then return _malformed("Missing MiniLang declaration name") end if
    if kind == "NamespaceDecl" then
      prefix = name + "."
      continue
    end if

    qualified = prefix + name
    if kind == "NamespaceDef" then
      _collect(fields.get("body"), qualified + ".", moduleId, types, seen, functions, factories, callables, entry)
      continue
    end if
    if seen.has(qualified) then return _malformed("Duplicate MiniLang type " + qualified) end if
    seen.set(qualified, true)

    typeKind = "enum"
    base = void
    interfaces = []
    abstractType = false
    binaryType = false
    if kind == "StructDef" then
      typeKind = "struct"
      if fields.get("is_class") == true then typeKind = "class" end if
      base = fields.get("base")
      if typeof(base) != "void" and not _name(base) then return _malformed("Invalid MiniLang base type") end if
      interfaces = _names(fields.get("interfaces"))
      abstractType = fields.get("is_abstract") == true
      binaryType = fields.get("is_binary") == true
    else if kind == "InterfaceDef" then
      typeKind = "interface"
      interfaces = _names(fields.get("bases"))
    end if
    if kind == "StructDef" or kind == "InterfaceDef" then
      for each method in _array(fields.get("methods"))
        methodFields = _fields(method)
        if method[1] != "FunctionDef" then return _malformed("Invalid MiniLang method declaration") end if
        _collectFunction(methodFields, qualified + ".", callables)
      end for
    end if
    types.add(LibraryType(qualified, typeKind, moduleId, base, interfaces, abstractType, binaryType,
      _typeAttributeNames(fields.get("attributes")),
      _memberNames(fields.get("properties"), "PropertyDef"),
      _memberNames(fields.get("events"), "EventDef")))
  end for
end function

/// @internal
/// Accept only values inside the unsigned 32-bit range.
function _crc(value)
  return typeof(value) == "int" and value >= 0 and value <= 0xFFFFFFFF
end function

/// @internal
/// Format one unsigned 32-bit value as eight lowercase hex digits.
function _hex32(value)
  digits = "0123456789abcdef"
  result = ""
  shift = 28
  while shift >= 0
    result = result + digits[(value >> shift) & 15]
    shift = shift - 4
  end while
  return result
end function

/// @internal
/// Derive the descriptor export name from the module identity CRCs.
function _descriptorExport(id)
  raw = bytes(id)
  return "__ml_native_" + _hex32(crc32.compute(raw)) + _hex32(crc32c.compute(raw)) + "_v1"
end function

/// Read one MiniLang library as data. Pass a target to require its image format.
/// @param path File path of the native library to inspect.
/// @param target Required image target; empty accepts any supported target.
function inspectLibrary(path as string, target as string = "")
  metadata = image.read_module(path, target)
  if len(metadata) != 7 or metadata[0] != "MiniLang-native-module" or metadata[1] != 1 then
    return _malformed("Unsupported MiniLang native module envelope")
  end if
  id = metadata[3]
  records = metadata[4]
  manifest = metadata[6]
  if not _name(id) or typeof(records) != "array" or len(records) == 0 or len(records) > 10000 or typeof(manifest) != "array" or len(manifest) != 6 then
    return _malformed("Malformed MiniLang module manifest")
  end if
  if manifest[0] != _descriptorExport(id) or not _crc(manifest[1]) or not _crc(manifest[2]) or
     not _crc(manifest[3]) or typeof(manifest[4]) != "array" then
    return _malformed("Invalid MiniLang module ABI manifest")
  end if

  functions = lists.List.new()
  factories = lists.List.new()
  callables = lists.List.new()
  types = lists.List.new()
  seenTypes = maps.HashMap.new()
  seenRecords = maps.HashMap.new()
  entryPackage = void
  for each record in records
    if typeof(record) != "array" or len(record) != 4 then return _malformed("Malformed MiniLang module package record") end if
    recordId = record[0]
    pkg = record[1]
    if not _name(recordId) or seenRecords.has(recordId) then return _malformed("Invalid or duplicate MiniLang module package") end if
    if pkg is void then
      if not str.startsWith(recordId, "f:") or len(recordId) <= 2 then return _malformed("Invalid MiniLang module file identity") end if
    else if not _name(pkg) or recordId != "p:" + pkg then
      return _malformed("Invalid MiniLang module package identity")
    end if
    seenRecords.set(recordId, true)
    if recordId == id then entryPackage = pkg end if
    _collect(record[2], "", recordId, types, seenTypes, functions, factories, callables, recordId == id)
  end for
  if not seenRecords.has(id) then return _malformed("Missing MiniLang entry module") end if

  dependencies = lists.List.new()
  requirements = lists.List.new()
  for each dependency in manifest[4]
    if typeof(dependency) != "array" or len(dependency) != 4 or not _name(dependency[0]) or not _name(dependency[1]) or
       dependency[0] == "." or dependency[0] == ".." or str.contains(dependency[0], "/") or str.contains(dependency[0], "\\") or
       not _crc(dependency[2]) or not _crc(dependency[3]) then
      return _malformed("Invalid MiniLang module dependency")
    end if
    dependencies.add(dependency[0])
    requirements.add(LibraryDependency(dependency[0], dependency[1], [dependency[2], dependency[3]]))
  end for
  factory = void
  if entryPackage is not void then
    expectedFactory = entryPackage + ".createPlugin"
    for each name in factories.toArray()
      if name == expectedFactory then factory = name; break end if
    end for
  end if
  return LibraryManifest(path, metadata[2], id, entryPackage, [manifest[1], manifest[2]],
    manifest[0], manifest[3], len(records), functions.toArray(), factory, dependencies.toArray(), requirements.toArray(), types.toArray(), callables.toArray(), resourceReader.list(path))
end function

/// @internal
/// Compare two file names byte-wise for deterministic ordering.
function _filenameLess(left, right)
  return bytesCompare(bytes(left), bytes(right)) < 0
end function

/// Inspect the immediate directory, preserving per-file errors in filename order.
/// @param directory Directory to enumerate for native library files.
function scan(directory as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
#if TARGET_OS == "windows"
  suffix = ".dll"
  target = "windows-x64"
#else
  suffix = ".so"
  target = "linux-x64"
#endif
  names = order.sortBy(fs.listDir(directory), _filenameLess)
  libraries = lists.List.new()
  failures = lists.List.new()
  for each name in names
    if not str.endsWith(str.toLowerAscii(name), suffix) then continue end if
    path = fs.joinPath(directory, name)
    if not fs.isFile(path) then continue end if
    result = try(inspectLibrary(path, target))
    if typeof(result) == "error" then
      failures.add(DiscoveryFailure(path, result))
    else
      libraries.add(result)
    end if
  end for
  return DiscoveryResult(libraries.toArray(), failures.toArray())
#else
  return _malformed("Native library discovery is unavailable on this target")
#endif
end function
