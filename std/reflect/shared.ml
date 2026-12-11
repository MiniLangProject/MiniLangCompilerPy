// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Load compatible managed plugins into an executable's MiniLang runtime.
package std.reflect.shared

import std.reflect.discovery as discovery
import std.reflect._native_image as native
import std.reflect.runtime as runtimes

#if TARGET_OS == "windows" or TARGET_OS == "linux"
function _hasImport(key)
  name = bytes(key + "\0")
  return __ml_native_shared("dependency", nativeBytesPtr(name), 0, 0) != 0
end function

function synchronized _bind(descriptor, fingerprint)
  return __ml_native_shared("bind", descriptor, fingerprint[0], fingerprint[1])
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

/// Loaded plugin using pre-existing host type identities and the shared heap.
class SharedLibrary
  private factoryKey = ""
  private descriptor = 0

  function init(path as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
#if TARGET_OS == "windows"
    target = "windows-x64"
#else
    target = "linux-x64"
#endif
    manifest = discovery.inspectLibrary(path, target)
    if manifest.sharedFactory is void then
      return error(1662, "Shared plugin must declare createPlugin() in its entry package")
    end if
    if manifest.sourceModuleCount != 1 or len(manifest.types) != 0 then
      return error(1662, "Shared plugin may only use types supplied by compiled host dependencies")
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
      bound = try(_bind(address, manifest.abiFingerprint))
      if typeof(bound) != "error" then
        // Binding publishes roots into the host. The open OS reference is
        // permanent even on initializer failure, as with a compiled import.
        __ml_native_shared("initialize", address, 0, 0)
        this.factoryKey = "f:" + manifest.sharedFactory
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

  /// Invoke the parameterless managed entry factory and return its host value.
  function create()
#if TARGET_OS == "windows" or TARGET_OS == "linux"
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
