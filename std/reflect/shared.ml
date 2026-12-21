// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Load compatible managed plugins into an executable's MiniLang runtime.
package std.reflect.shared

import std.reflect.discovery as discovery
import std.reflect._native_image as native
import std.reflect.runtime as runtimes
import std.string as str

#if TARGET_OS == "windows" or TARGET_OS == "linux"
/// @internal
/// Ask the host runtime whether one dependency key is already imported.
function _hasImport(key)
  name = bytes(key + "\0")
  return __ml_native_shared("dependency", nativeBytesPtr(name), 0, 0) != 0
end function

/// @internal
/// Bind the plugin descriptor against its recorded ABI fingerprint.
function synchronized _bind(descriptor, fingerprint)
  return __ml_native_shared("bind", descriptor, fingerprint[0], fingerprint[1])
end function

/// @internal
/// Require relocatable type slots for every concrete plugin class.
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

/// @internal
/// Reject hosts that already contain the identity or miss a dependency.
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
  private attach = void
  private declaration = void

  /// Store the attach callback and the manifest declaration for later use.
  /// @param attach Callback returning the attached descriptor address.
  /// @param typeDeclaration LibraryType entry describing the class.
  function init(attach, typeDeclaration)
    this.attach = attach
    this.declaration = typeDeclaration
  end function

  /// @internal
  /// Invoke the attach callback to obtain the current descriptor address.
  private function _address()
    attach = this.attach
    return attach()
  end function

  /// Return the qualified class name recorded in the manifest.
  function name()
    return this.declaration.name
  end function

  /// Test whether a value carries this plugin class's type identifier.
  /// @param value Candidate struct value to test.
  function isInstance(value)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if this.declaration.isAbstract or typeof(value) != "struct" then return false end if
    address = this._address()
    name = bytes("v:struct:" + this.declaration.name + "\0")
    id = __ml_native_shared("type", address, nativeBytesPtr(name), 0)
    header = bytes(4)
    runtimes._copy(header, nativeRawValue(value) + 4, 4)
    return id == (header[0] | (header[1] << 8) | (header[2] << 16) | (header[3] << 24))
#else
    return false
#endif
  end function

  /// Use the plugin's method table to invoke a public parameterless method.
  /// @param receiver Instance previously reported by isInstance.
  /// @param methodName Public method name without arguments.
  function invoke0(receiver, methodName as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if not this.isInstance(receiver) then
      return error(1662, "Receiver has a different plugin class")
    end if
    if methodName == "" or str.contains(methodName, "\0") or str.contains(methodName, ":") or str.contains(methodName, "$") then
      return error(1662, "Invalid plugin method name")
    end if
    name = bytes("s:method:" + methodName + ":0\0")
    return __ml_native_shared("method", this._address(), nativeBytesPtr(name), receiver)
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
    return __ml_native_shared("factory", this._address(), nativeBytesPtr(name), 0)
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
  private module = void
  private image = void
  private phase = "opening"
  private attachFailure = void

  /// Discover, map and validate the plugin image before first use.
  /// @param path Absolute path to the plugin DLL or SO.
  /// @param deferred Skip runtime attachment until the first operation.
  function init(path as string, deferred as bool = false)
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
      verified = try(_verifyTypeSlots(address, manifest))
      if typeof(verified) != "error" then
        if manifest.sharedFactory is not void then this.factoryKey = "f:" + manifest.sharedFactory end if
        this.declarations = manifest.types
        this.module = manifest
        this.image = image
        this.descriptor = address
        this.phase = "open"
        if not deferred then
          attached = try(this._attachedAddress())
          if typeof(attached) == "error" then
            this.close()
            return attached
          end if
        end if
        return
      end if
      address = verified
    end if
    closed = try(image.close())
    if typeof(closed) == "error" then return closed end if
    runtimes._release(manifest.moduleId)
    return address
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function

  /// @internal
  /// Transition to attaching, returning readiness or the cached failure.
  private function synchronized beginAttach()
    if this.phase == "ready" then return false end if
    if this.phase == "failed" then return this.attachFailure end if
    if this.phase != "open" then return error(1662, "Shared plugin is closed or busy") end if
    this.phase = "attaching"
    return true
  end function

  /// @internal
  /// Record the attach outcome and update the lifecycle phase.
  private function synchronized finishAttach(result, pinned)
    if typeof(result) == "error" then
      if pinned then
        this.attachFailure = result
        this.phase = "failed"
      else
        this.phase = "open"
      end if
      return result
    end if
    this.phase = "ready"
  end function

  /// Internal entry gate for a factory or a TypeInfo handle. Binding pins the
  /// process image before any managed plugin instructions run.
  /// @internal
  /// Bind and initialize the runtime once, then return the descriptor address.
  private function _attachedAddress()
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if this.beginAttach() then
      bound = try(_bind(this.descriptor, this.module.abiFingerprint))
      if typeof(bound) == "error" then return this.finishAttach(bound, false) end if
      result = try(__ml_native_shared("initialize", this.descriptor, 0, 0))
      this.finishAttach(result, true)
    end if
    return this.descriptor
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function

  /// @internal
  /// Guard the close transition against busy or already finished states.
  private function synchronized beginClose()
    if this.phase == "closed" then return false end if
    if this.phase == "attaching" or this.phase == "closing" then
      return error(1662, "Shared plugin is busy")
    end if
    if this.phase == "ready" or this.phase == "failed" then
      // Code, static literals or callbacks may still be reachable on the shared heap.
      this.phase = "closed"
      return false
    end if
    this.phase = "closing"
    return true
  end function

  /// @internal
  /// Finalize the close phase and release the module claim on success.
  private function synchronized finishClose(result)
    if typeof(result) == "error" then
      this.phase = "open"
      return result
    end if
    this.phase = "closed"
    runtimes._release(this.module.moduleId)
    return true
  end function

  /// Close the loader handle. Return true when the OS reference is released.
  /// Objects and callbacks already issued by an attached plugin remain valid.
  function close()
    if not this.beginClose() then return false end if
    return this.finishClose(try(this.image.close()))
  end function

  /// Resolve a declared class by qualified name into a type handle.
  /// @param qualifiedName Name recorded for the class in the manifest.
  function synchronized findType(qualifiedName as string)
    if this.phase != "open" and this.phase != "ready" then
      return error(1662, "Shared plugin is closed or busy")
    end if
    for each declaration in this.declarations
      if declaration.name == qualifiedName then
        attach = function() => this._attachedAddress()
        return TypeInfo(attach, declaration)
      end if
    end for
    return error(1662, "Plugin class not found " + qualifiedName)
  end function

  /// Invoke the parameterless managed entry factory and return its host value.
  function create()
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if this.factoryKey == "" then return error(1662, "Plugin has no createPlugin() factory") end if
    address = this._attachedAddress()
    name = bytes(this.factoryKey + "\0")
    return __ml_native_shared("factory", address, nativeBytesPtr(name), 0)
#else
    return error(1662, "Shared native plugin loading is unavailable on this target")
#endif
  end function
end class

/// With deferred=true, inspect the library and keep it eligible for physical
/// unloading until the first operation that enters the shared runtime.
/// @param path Absolute path to the plugin DLL or SO.
/// @param deferred Attach the runtime lazily on first use.
function loadLibrary(path as string, deferred as bool = false)
  return SharedLibrary(path, deferred)
end function
