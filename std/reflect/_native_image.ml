// Copyright 2026 Nils Kopal. Licensed under the Apache License, Version 2.0.
//! Platform image ownership for the native MiniLang module loader.
package std.reflect._native_image

import std.string as str

#if TARGET_OS == "windows"
/// @internal
/// Map the DLL at path through LoadLibraryExW with dependency search flags.
extern function _load(path as wstr, file as ptr, flags as u32) from "kernel32.dll" symbol "LoadLibraryExW" returns ptr
/// @internal
/// Resolve the address of one export inside a mapped module.
extern function _find(handle as ptr, name as cstr) from "kernel32.dll" symbol "GetProcAddress" returns ptr
/// @internal
/// Release a module mapping obtained from _load.
extern function _free(handle as ptr) from "kernel32.dll" symbol "FreeLibrary" returns bool

/// @internal
/// Accept only drive-letter absolute paths or UNC paths.
function _absolutePath(path)
  if len(path) < 3 then return false end if
  name = bytes(path)
  drive = name[0]
  isLetter = (drive >= 65 and drive <= 90) or (drive >= 97 and drive <= 122)
  return (isLetter and name[1] == 58 and (name[2] == 92 or name[2] == 47)) or str.startsWith(path, "\\\\")
end function

/// @internal
/// Map the image with flags that search sibling and system paths.
function _open(path)
  // Search sibling DLLs, application and system paths for dependencies.
  return _load(path, void, 0x1100)
end function

/// @internal
/// Report whether the OS released the module mapping.
function _close(handle)
  return _free(handle)
end function
#elif TARGET_OS == "linux"
extern function _load(path as cstr, mode as int) from "libdl.so.2" symbol "dlopen" returns ptr
extern function _find(handle as ptr, name as cstr) from "libdl.so.2" symbol "dlsym" returns ptr
extern function _free(handle as ptr) from "libdl.so.2" symbol "dlclose" returns int

function _absolutePath(path)
  return str.startsWith(path, "/")
end function

function _open(path)
  // RTLD_NOW | RTLD_LOCAL.
  return _load(path, 2)
end function

function _close(handle)
  return _free(handle) == 0
end function
#else
function _absolutePath(path) return false end function
function _open(path) return 0 end function
function _find(handle, name) return 0 end function
function _close(handle) return false end function
#endif

/// Owns one OS reference to a trusted native module.
class NativeImage
  private handle = 0
  private closing as bool = false
  private stopped as bool = false
  private pins as int = 0

  /// Map the trusted image and keep its OS handle open for later use.
  /// @param path Absolute path to the native library file.
  function init(path as string)
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if not _absolutePath(path) or str.contains(path, "\0") then
      return error(1662, "Native image requires an absolute path")
    end if
    address = _open(path)
    if address == 0 then return error(1662, "Could not load native image " + path) end if
    this.handle = address
#else
    return error(1662, "Runtime native images are unavailable on this target")
#endif
  end function

  /// @internal
  /// Pin the image and return its handle, refusing closed or stopped states.
  private function synchronized beginUse()
    if this.handle == 0 or this.closing or this.stopped then
      return error(1662, "Native image is closed or closing")
    end if
    this.pins = this.pins + 1
    return this.handle
  end function

  /// @internal
  /// Clear one pin at most once and decrement the pin counter.
  private function synchronized releasePin(pin)
    if not pin[0] then return false end if
    pin[0] = false
    this.pins = this.pins - 1
    return true
  end function

  /// Retain the image for an object, callback or registered symbol. The
  /// returned function releases this reference at most once.
  function retain()
    pin = [true]
    release = function() => this.releasePin(pin)
    this.beginUse()
    return release
  end function

  /// Run handler while the export stays mapped. Internal handlers that keep a
  /// symbol beyond this call must explicitly retain the image first.
  /// @param name Exported symbol name to resolve in the image.
  /// @param handler Callback invoked with the export's address.
  function withSymbol(name as string, handler)
    if name == "" or str.contains(name, "\0") or typeof(handler) != "function" then
      return error(1662, "Invalid native export request")
    end if
    release = this.retain()
    defer release()
    address = _find(this.handle, name)
    if address == 0 then return error(1662, "Native export not found " + name) end if
    return handler(address)
  end function

  /// @internal
  /// Begin the close phase only while no pins are outstanding.
  private function synchronized beginClose()
    if this.handle == 0 then return 0 end if
    if this.closing or this.pins != 0 then
      return error(1662, "Native image is still in use")
    end if
    this.closing = true
    return this.handle
  end function

  /// @internal
  /// Store the close outcome and reset the closing flag.
  private function synchronized finishClose(success, stopped)
    if success then this.handle = 0 end if
    this.stopped = stopped
    this.closing = false
  end function

  /// Release the OS reference after all uses end. Return false on repeat close.
  function close()
    return this.closeExclusive(false)
  end function

  /// Require managed shutdown before releasing a standalone MiniLang module.
  function closeModule()
    return this.closeExclusive(true)
  end function

  /// @internal
  /// Shared close path used by close() and closeModule().
  private function closeExclusive(shutdown as bool)
    address = this.beginClose()
    if address == 0 then return false end if
    stopped = this.stopped
#if TARGET_OS == "windows" or TARGET_OS == "linux"
    if shutdown and not stopped then
      status = try(_shutdownModule(address))
      if typeof(status) == "error" then
        this.finishClose(false, false)
        return status
      end if
      stopped = true
    end if
#endif
    // Module finalizers may call back into the process. Do not hold the monitor.
    success = try(_close(address))
    closed = typeof(success) == "bool" and success
    this.finishClose(closed, stopped)
    if typeof(success) == "error" then return success end if
    if not closed then return error(1662, "Operating system could not release native image") end if
    return true
  end function
end class

#if TARGET_OS == "windows" or TARGET_OS == "linux"
/// @internal
/// Invoke the module's ml_library_shutdown export before unmapping.
function _shutdownModule(handle)
  entry = _find(handle, "ml_library_shutdown")
  if entry == 0 then return error(1662, "Missing MiniLang shutdown export") end if
  status = __ml_native_call0(entry)
  if status != 0 then return error(1662, "MiniLang runtime is busy or could not shut down") end if
end function
#endif
