// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Scoped calls and shutdown for standalone native MiniLang modules.
package std.reflect.runtime

import std.ds.hashmap as maps
import std.reflect.discovery as discovery
import std.reflect._native_image as native
import std.string as str

#if TARGET_OS == "windows"
/// @internal
/// Copy count bytes between native buffers with memmove.
extern function _copy(output as bytes, source as ptr, count as u64) from "msvcrt.dll" symbol "memmove" returns ptr
#elif TARGET_OS == "linux"
extern function _copy(output as bytes, source as ptr, count as u64) from "libc.so.6" symbol "memmove" returns ptr
#endif

opened = maps.HashMap.new()

/// @internal
/// Reserve the module identity for the lifetime of one open image.
function synchronized _claim(id)
  if opened.has(id) then return error(1662, "Native module is already open " + id) end if
  opened.set(id, true)
end function

/// @internal
/// Drop the identity reservation after the image is closed.
function synchronized _release(id)
  opened.remove(id)
end function

#if TARGET_OS == "windows" or TARGET_OS == "linux"
/// @internal
/// Invoke a parameterless native entry point and return its status.
function _call(address)
  return __ml_native_call0(address)
end function

/// @internal
/// Assemble a little-endian 64-bit word from eight buffer bytes.
function _word(buffer, offset)
  value = 0
  for i = 0 to 7
    value = value | (buffer[offset + i] << (8 * i))
  end for
  return value
end function

/// @internal
/// Validate the descriptor header against the recorded ABI fingerprint.
function _checkDescriptor(entry, expected)
  descriptor = _call(entry)
  if descriptor == 0 then return error(1662, "Missing native module descriptor") end if
  header = bytes(40)
  _copy(header, descriptor, len(header))
  if _word(header, 0) != 0x4D4C4E41544956 or _word(header, 8) != 1 or
     _word(header, 16) != expected.runtimeFlags or
     _word(header, 24) != expected.abiFingerprint[0] or _word(header, 32) != expected.abiFingerprint[1] then
    return error(1662, "Native module descriptor does not match the recorded ABI")
  end if
  return descriptor
end function
#endif

/// A trusted native module with its own MiniLang runtime.
class RuntimeLibrary
  private module = void
  private image = void

  /// Discover the standalone module and map its verified image.
  /// @param path Absolute path to the trusted DLL or SO.
  function init(path as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
#if TARGET_OS == "windows"
    target = "windows-x64"
#else
    target = "linux-x64"
#endif
    manifest = discovery.inspectLibrary(path, target)
    if len(manifest.dependencies) != 0 then
      return error(1662, "Standalone loading requires a native module without MiniLang binary dependencies")
    end if
    _claim(manifest.moduleId)
    openedImage = try(native.NativeImage(path))
    if typeof(openedImage) == "error" then
      _release(manifest.moduleId)
      return openedImage
    end if
    validate = function(address) => _checkDescriptor(address, manifest)
    verified = try(openedImage.withSymbol(manifest.descriptorExport, validate))
    if typeof(verified) == "error" then
      closed = try(openedImage.close())
      if typeof(closed) == "error" then return closed end if
      _release(manifest.moduleId)
      return verified
    end if
    this.module = manifest
    this.image = openedImage
#else
    return error(1662, "Runtime native libraries are unavailable on this target")
#endif
  end function

  /// Return the type declarations recorded in the module manifest.
  function types()
    return this.module.types
  end function

  /// Invoke a declared top-level function with no parameters and an int return.
  /// @param name Qualified name of the parameterless integer function.
  function callInt0(name as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    for each qualified in this.module.integerFunctions
      if qualified == name then
        return this.image.withSymbol(str.replaceAll(qualified, ".", "__"), _call)
      end if
    end for
    return error(1662, "No native integer function with zero parameters named " + name)
#else
    return error(1662, "Runtime native libraries are unavailable on this target")
#endif
  end function

  /// Release the runtime and the native image after active calls have returned.
  function close()
    closed = this.image.closeModule()
    if closed then _release(this.module.moduleId) end if
    return closed
  end function
end class

/// Load a trusted MiniLang DLL or SO from its absolute path.
/// @param path Absolute path to the native library file.
function loadLibrary(path as string)
  return RuntimeLibrary(path)
end function
