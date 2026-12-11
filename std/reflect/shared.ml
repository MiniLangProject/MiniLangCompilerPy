// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Load compatible managed plugins into an executable's MiniLang runtime.
package std.reflect.shared

import std.reflect.discovery as discovery
import std.reflect._native_image as native
import std.reflect.runtime as runtimes
import std.string as str

#if TARGET_OS == "windows" or TARGET_OS == "linux"
function _hasImport(key)
  name = bytes(key + "\0")
  return __ml_native_shared("dependency", nativeBytesPtr(name), 0, 0) != 0
end function

function synchronized _bind(descriptor, fingerprint)
  return __ml_native_shared("bind", descriptor, fingerprint[0], fingerprint[1])
end function

function _verifyTypeSlots(address, manifest)
  for each declaration in manifest.types
    if declaration.isAbstract then continue end if
    name = bytes("v:struct:" + declaration.name + "\0")
    slot = try(__ml_native_shared("type", address, nativeBytesPtr(name), 0))
    if typeof(slot) == "error" then
      return error(1662, "Plugin class requires relocatable type metadata " + declaration.name)
    end if
  end for
end function

function _verifyDependencies(manifest)
  if _hasImport("n:" + manifest.moduleId) then
    return error(1662, "Plugin identity is already compiled into the host " + manifest.moduleId)
  end if
  for each dependency in manifest.dependencyRequirements
    id = dependency.moduleId
    fingerprint = dependency.abiFingerprint
    if not _hasImport("m:" + id + ":" + str(fingerprint[0]) + ":" + str(fingerprint[1])) then
      return error(1662, "Shared plugin dependency is missing or incompatible in the host " + id)
    end if
  end for
end function
#endif

/// A class declared by a dynamically attached plugin.
class TypeInfo
  private descriptor = 0
  private declaration = void

  function init(address, typeDeclaration)
    this.descriptor = address
    this.declaration = typeDeclaration
  end function

  function name()
    return this.declaration.name
  end function

  function isInstance(value)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if this.declaration.isAbstract or typeof(value) != "struct" then return false end if
    name = bytes("v:struct:" + this.declaration.name + "\0")
    id = __ml_native_shared("type", this.descriptor, nativeBytesPtr(name), 0)
    header = bytes(4)
    runtimes._copy(header, nativeRawValue(value) + 4, 4)
    return id == (header[0] | (header[1] << 8) | (header[2] << 16) | (header[3] << 24))
#else
    return false
#endif
  end function

  /// Use the plugin's method table to invoke a public parameterless method.
  function invoke0(receiver, methodName as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if not this.isInstance(receiver) then
      return error(1662, "Receiver has a different plugin class")
    end if
    if methodName == "" or str.contains(methodName, "\0") or str.contains(methodName, ":") or str.contains(methodName, "$") then
      return error(1662, "Invalid plugin method name")
    end if
    name = bytes("s:method:" + methodName + ":0\0")
    return __ml_native_shared("method", this.descriptor, nativeBytesPtr(name), receiver)
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function

  /// Construct a concrete class whose declared constructor accepts no arguments.
  function create()
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if this.declaration.isAbstract then
      return error(1662, "Cannot create an abstract plugin class " + this.declaration.name)
    end if
    name = bytes("f:__ml_ctor$" + this.declaration.name + "$0\0")
    return __ml_native_shared("factory", this.descriptor, nativeBytesPtr(name), 0)
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function
end class

/// Loaded plugin using the executable's managed heap.
class SharedLibrary
  private factoryKey = ""
  private declarations = void
  private descriptor = 0

  function init(path as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
#if TARGET_OS == "windows"
    target = "windows-x64"
#else
    target = "linux-x64"
#endif
    manifest = discovery.inspectLibrary(path, target)
    if manifest.packageName is void or manifest.sourceModuleCount != 1 then
      return error(1662, "Shared plugin must use a single entry package")
    end if
    for each declaration in manifest.types
      if declaration.kind != "class" or declaration.isBinary then
        return error(1662, "Shared plugin declarations require ordinary classes " + declaration.name)
      end if
      if _hasImport("t:struct:" + declaration.name) then
        return error(1662, "Plugin class collides with a compiled host type " + declaration.name)
      end if
    end for
    if manifest.sharedFactory is void and len(manifest.types) == 0 then
      return error(1662, "Shared plugin must declare a class or createPlugin()")
    end if
    _verifyDependencies(manifest)
    runtimes._claim(manifest.moduleId)
    image = try(native.NativeImage(path))
    if typeof(image) == "error" then
      runtimes._release(manifest.moduleId)
      return image
    end if
    verify = function(address) => runtimes._checkDescriptor(address, manifest)
    address = try(image.withSymbol(manifest.descriptorExport, verify))
    if typeof(address) != "error" then
      bound = try(_verifyTypeSlots(address, manifest))
      if typeof(bound) != "error" then bound = try(_bind(address, manifest.abiFingerprint)) end if
      if typeof(bound) != "error" then
        // Binding publishes roots into the host. The open OS reference is
        // permanent even on initializer failure, as with a compiled import.
        __ml_native_shared("initialize", address, 0, 0)
        if manifest.sharedFactory is not void then this.factoryKey = "f:" + manifest.sharedFactory end if
        this.declarations = manifest.types
        this.descriptor = address
        return
      end if
      address = bound
    end if
    closed = try(image.close())
    if typeof(closed) == "error" then return closed end if
    runtimes._release(manifest.moduleId)
    return address
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function

  function findType(qualifiedName as string)
    for each declaration in this.declarations
      if declaration.name == qualifiedName then return TypeInfo(this.descriptor, declaration) end if
    end for
    return error(1662, "Plugin class not found " + qualifiedName)
  end function

  /// Invoke the parameterless managed entry factory and return its host value.
  function create()
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if this.factoryKey == "" then return error(1662, "Plugin has no createPlugin() factory") end if
    name = bytes(this.factoryKey + "\0")
    return __ml_native_shared("factory", this.descriptor, nativeBytesPtr(name), 0)
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function
end class

function loadLibrary(path as string)
  return SharedLibrary(path)
end function
