import std.reflect._native_image as native
import std.reflect.discovery as discovery
import std.reflect.runtime as reflect
import std.threading as threading

#if TARGET_OS == "windows"
extern function _getLoaded(path as wstr) from "kernel32.dll" symbol "GetModuleHandleW" returns ptr

function isMapped(path)
  return _getLoaded(path) != 0
end function
#else
extern function _getLoaded(path as cstr, mode as int) from "libdl.so.2" symbol "dlopen" returns ptr
extern function _dropProbe(handle as ptr) from "libdl.so.2" symbol "dlclose" returns int

function isMapped(path)
  handle = _getLoaded(path, 6) // RTLD_NOW | RTLD_NOLOAD
  if handle == 0 then return false end if
  _dropProbe(handle)
  return true
end function
#endif

function acceptExport(address)
  return address != 0
end function

function failWithExport(address)
  return error(1, "handler failure")
end function

function useExportOnThread(state)
  use = function(address) => state[1].set() and state[2].waitFor(10000) and address != 0
  return state[0].withSymbol("answer", use)
end function

function main(args)
  path = args[0]
  if isMapped(path) then return 1 end if
  if args[1] == "absent" then
    missing = try(native.NativeImage(path))
    if typeof(missing) != "error" then return 2 end if
    return 0
  end if
  catalog = discovery.scan(args[2])
  if len(catalog.libraries) != 1 or len(catalog.failures) != 1 then return 17 end if
  library = discovery.inspectLibrary(path)
  if len(library.types) != 2 or isMapped(path) then return 18 end if
  contract = library.types[0]
  widget = library.types[1]
  if contract.name != "widgets.Component" or contract.kind != "interface" then return 19 end if
  if widget.name != "widgets.Widget" or widget.kind != "class" or widget.declaredInterfaces[0] != "Component" then return 20 end if
  image = native.NativeImage(path)
  if not isMapped(path) then return 3 end if
  absent = try(image.withSymbol("not_exported", acceptExport))
  if typeof(absent) != "error" then return 4 end if
  callback = try(image.withSymbol("answer", failWithExport))
  if typeof(callback) != "error" or callback.code != 1 then return 5 end if

  closeWhileActive = function(address) => image.close()
  busy = try(image.withSymbol("answer", closeWhileActive))
  if typeof(busy) != "error" or busy.code != 1662 then return 6 end if

  first = image.retain()
  second = image.retain()
  if not first() or first() then return 7 end if
  busy = try(image.close())
  if typeof(busy) != "error" or not isMapped(path) then return 8 end if
  if not image.withSymbol("answer", acceptExport) or not second() then return 9 end if

  entered = threading.Event.new(true, false)
  leave = threading.Event.new(true, false)
  worker = Thread(useExportOnThread)
  if not worker.Start([image, entered, leave]) or not entered.waitFor(10000) then return 13 end if
  busy = try(image.close())
  if typeof(busy) != "error" or not isMapped(path) then return 14 end if
  if not leave.set() or not worker.Join(10000) or worker.Result() != true then return 15 end if
  if not worker.Close() or not entered.close() or not leave.close() then return 16 end if

  if not image.close() or image.close() or isMapped(path) then return 10 end if
  stale = try(image.withSymbol("answer", acceptExport))
  if typeof(stale) != "error" then return 11 end if

  reopened = native.NativeImage(path)
  if not reopened.withSymbol("answer", acceptExport) or not reopened.close() or isMapped(path) then return 12 end if

  library = reflect.loadLibrary(path)
  if library.types()[1].name != "widgets.Widget" then return 21 end if
  duplicate = try(reflect.loadLibrary(path))
  if typeof(duplicate) != "error" then return 22 end if
  rejected = try(library.callInt0("ml_library_shutdown"))
  if typeof(rejected) != "error" then return 23 end if
  if library.callInt0("answer") != 42 then return 24 end if
  if library.callInt0("widgets.negative") != -42 then return 25 end if
  if not library.close() or library.close() or isMapped(path) then return 26 end if
  rejected = try(library.callInt0("answer"))
  if typeof(rejected) != "error" then return 27 end if
  again = reflect.loadLibrary(path)
  if again.callInt0("answer") != 42 or not again.close() then return 28 end if
  print "native image lifetime OK"
  return 0
end function
