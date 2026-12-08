// SPDX-License-Identifier: Apache-2.0
//! Native AppKit application, windows and a bounded main-thread event pump.
//! Requires macOS and a graphical login session. All public operations must
//! run on the process main thread. Native resources have explicit ownership.
package std.macos.application

const APPLICATION_ERROR = 274

extern function _mainThread() from "/usr/lib/libSystem.B.dylib" symbol "pthread_main_np" returns i32
extern function _dlopen(path as cstr, mode as i32) from "/usr/lib/libSystem.B.dylib" symbol "dlopen" returns ptr
extern function _dlsym(handle as ptr, name as cstr) from "/usr/lib/libSystem.B.dylib" symbol "dlsym" returns ptr
extern function _class(name as cstr) from "/usr/lib/libobjc.A.dylib" symbol "objc_getClass" returns ptr
extern function _selector(name as cstr) from "/usr/lib/libobjc.A.dylib" symbol "sel_registerName" returns ptr
extern function _allocateClass(parent as ptr, name as cstr, extra as u64) from "/usr/lib/libobjc.A.dylib" symbol "objc_allocateClassPair" returns ptr
extern function _registerClass(value as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_registerClassPair" returns void
extern function _disposeClass(value as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_disposeClassPair" returns void
extern function _addMethod(value as ptr, selector as ptr, implementation as ptr, encoding as cstr) from "/usr/lib/libobjc.A.dylib" symbol "class_addMethod" returns bool
extern function _protocol(name as cstr) from "/usr/lib/libobjc.A.dylib" symbol "objc_getProtocol" returns ptr
extern function _addProtocol(value as ptr, protocol as ptr) from "/usr/lib/libobjc.A.dylib" symbol "class_addProtocol" returns bool
extern function _object0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _object1(receiver as ptr, selector as ptr, value as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _object3(receiver as ptr, selector as ptr, first as ptr, second as ptr, third as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _stringObject(receiver as ptr, selector as ptr, value as cstr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _doubleObject(receiver as ptr, selector as ptr, value as double) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _integer0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns i64
extern function _integerBool(receiver as ptr, selector as ptr, value as i64) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns bool
extern function _void0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _void1(receiver as ptr, selector as ptr, value as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _booleanArg(receiver as ptr, selector as ptr, value as bool) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _invokeArgument(receiver as ptr, selector as ptr, value as ptr, index as i64) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _nextEvent(receiver as ptr, selector as ptr, mask as u64, expiration as ptr, mode as ptr, dequeue as bool) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _runLoop(mode as ptr, seconds as double, returnAfterSource as bool) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFRunLoopRunInMode" returns i32

binary struct _Rect
  x as f64
  y as f64
  width as f64
  height as f64
end struct
binary struct _Unsigned
  value as u64
end struct
binary struct _Bool
  value as u8
end struct

struct Application
  handle
  delegate
  menu
  name
  windows
  running
  pumping
  quitRequested
  closed
end struct

/// Owns one NSWindow; its contentView is borrowed until this window is closed.
struct Window
  handle
  view
  owner
  closed
  closePending

  function contentView() return std.macos.application.contentView(this) end function
  function close() return std.macos.application.close(this) end function
  function isOpen() return std.macos.application.isOpen(this) end function
  function show() return std.macos.application.show(this) end function
end struct

_framework = 0
_delegateClass = 0
_defaultMode = 0
_application = void
_launched = false

function _error(message) return error(APPLICATION_ERROR, message) end function
function isMainThread() return _mainThread() != 0 end function
function _pool() return _object0(_class("NSAutoreleasePool"), _selector("new")) end function
function _drain(value) if value != 0 then _void0(value, _selector("drain")) end if end function
function _retain(value) if value != 0 then _object0(value, _selector("retain")) end if end function
function _release(value) if value != 0 then _void0(value, _selector("release")) end if end function
function _string(value) return _stringObject(_class("NSString"), _selector("stringWithUTF8String:"), value) end function

// Delegate callbacks only publish state. Destruction happens after AppKit has
// returned from sendEvent:/close:, never while it still uses the closing window.
function _windowWillClose(receiver, selector, notification)
  global _application
  app = _application
  if app is not Application or app.closed then return end if
  handle = _object0(notification, _selector("object"))
  for each window in app.windows
    if window.handle == handle then window.closePending = true end if
  end for
end function

function _applicationShouldTerminate(receiver, selector, sender)
  global _application
  if _application is Application then _application.quitRequested = true end if
  // NSTerminateCancel: return control to the MiniLang loop for explicit cleanup.
  return 0
end function

function _prepareDelegate()
  global _delegateClass
  if _delegateClass != 0 then return true end if
  if _class("MiniLangAppKitDelegate_v1") != 0 then return _error("AppKit delegate class name is already in use") end if
  value = _allocateClass(_class("NSObject"), "MiniLangAppKitDelegate_v1", 0)
  if value == 0 then return _error("could not allocate the AppKit delegate class") end if
  closeCallback = nativeCallback(_windowWillClose, "c:ptr,ptr,ptr->void")
  quitCallback = nativeCallback(_applicationShouldTerminate, "c:ptr,ptr,ptr->u64")
  if not _addMethod(value, _selector("windowWillClose:"), closeCallback, "v@:@") then
    _disposeClass(value)
    return _error("could not register the AppKit window callback")
  end if
  if not _addMethod(value, _selector("applicationShouldTerminate:"), quitCallback, "Q@:@") then
    _disposeClass(value)
    return _error("could not register the AppKit quit callback")
  end if
  windowProtocol = _protocol("NSWindowDelegate")
  appProtocol = _protocol("NSApplicationDelegate")
  if windowProtocol == 0 or appProtocol == 0 then _disposeClass(value); return _error("AppKit delegate protocols are unavailable") end if
  if not _addProtocol(value, windowProtocol) or not _addProtocol(value, appProtocol) then
    _disposeClass(value)
    return _error("could not adopt the AppKit delegate protocols")
  end if
  _registerClass(value)
  _delegateClass = value
  return true
end function

function _makeMenu(app)
  // Respect an existing main menu. Our menu owns its submenus/items; the app
  // retains the installed menu and we keep one explicit ownership reference.
  if _object0(app.handle, _selector("mainMenu")) != 0 then return true end if
  menu = _object1(_object0(_class("NSMenu"), _selector("alloc")), _selector("initWithTitle:"), _string(app.name))
  item = _object3(_object0(_class("NSMenuItem"), _selector("alloc")), _selector("initWithTitle:action:keyEquivalent:"), _string(""), 0, _string(""))
  submenu = _object1(_object0(_class("NSMenu"), _selector("alloc")), _selector("initWithTitle:"), _string(app.name))
  quitItem = _object3(_object0(_class("NSMenuItem"), _selector("alloc")), _selector("initWithTitle:action:keyEquivalent:"), _string("Quit " + app.name), _selector("terminate:"), _string("q"))
  if menu == 0 or item == 0 or submenu == 0 or quitItem == 0 then
    _release(quitItem); _release(submenu); _release(item); _release(menu)
    return _error("could not create the AppKit application menu")
  end if
  _void1(quitItem, _selector("setTarget:"), app.handle)
  _void1(submenu, _selector("addItem:"), quitItem)
  _void1(item, _selector("setSubmenu:"), submenu)
  _void1(menu, _selector("addItem:"), item)
  _void1(app.handle, _selector("setMainMenu:"), menu)
  app.menu = menu
  _release(quitItem); _release(submenu); _release(item)
  return true
end function

/// Initialize a standalone AppKit application once, returning its state.
/// Does not replace another host's application delegate.
function initialize(name = "MiniLang")
  global _framework, _defaultMode, _application, _launched
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  if typeof(name) != "string" or len(name) == 0 then return _error("application name must be non-empty") end if
  if _application is Application and not _application.closed then return _application end if
  if _framework == 0 then _framework = _dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 5) end if
  if _framework == 0 then return _error("AppKit framework is unavailable") end if
  if _class("NSApplication") == 0 or _class("NSWindow") == 0 or _class("NSInvocation") == 0 then return _error("AppKit/Foundation classes are unavailable") end if
  modeAddress = _dlsym(_framework, "NSDefaultRunLoopMode")
  if modeAddress == 0 then return _error("the AppKit default run-loop mode is unavailable") end if
  _defaultMode = nativePointerRead(modeAddress)
  pool = _pool()
  prepared = _prepareDelegate()
  if typeof(prepared) == "error" then _drain(pool); return prepared end if
  handle = _object0(_class("NSApplication"), _selector("sharedApplication"))
  if handle == 0 then _drain(pool); return _error("could not create NSApplication") end if
  if _object0(handle, _selector("delegate")) != 0 then _drain(pool); return _error("the existing NSApplication delegate belongs to another host") end if
  if not _integerBool(handle, _selector("setActivationPolicy:"), 0) then _drain(pool); return _error("could not activate a regular AppKit application") end if
  delegate = _object0(_delegateClass, _selector("new"))
  if delegate == 0 then _drain(pool); return _error("could not create the AppKit delegate") end if
  _retain(handle)
  app = Application(handle, delegate, 0, name, [], false, false, false, false)
  _application = app
  _void1(handle, _selector("setDelegate:"), delegate)
  menu = _makeMenu(app)
  if typeof(menu) == "error" then
    _void1(handle, _selector("setDelegate:"), 0)
    _release(delegate); _release(handle)
    app.closed = true; _application = void
    _drain(pool)
    return menu
  end if
  if not _launched then
    _void0(handle, _selector("finishLaunching"))
    _launched = true
  end if
  _booleanArg(handle, _selector("activateIgnoringOtherApps:"), true)
  _drain(pool)
  return app
end function

function _initializeWindow(width, height)
  allocated = _object0(_class("NSWindow"), _selector("alloc"))
  if allocated == 0 then return 0 end if
  selector = _selector("initWithContentRect:styleMask:backing:defer:")
  signature = _object1(allocated, _selector("methodSignatureForSelector:"), selector)
  if signature == 0 then _release(allocated); return 0 end if
  if _integer0(signature, _selector("numberOfArguments")) != 6 or _integer0(signature, _selector("methodReturnLength")) != 8 then _release(allocated); return 0 end if
  invocation = _object1(_class("NSInvocation"), _selector("invocationWithMethodSignature:"), signature)
  if invocation == 0 then _release(allocated); return 0 end if
  rectangle = _Rect(0.0, 0.0, width + 0.0, height + 0.0)
  style = _Unsigned(15)
  backing = _Unsigned(2)
  deferred = _Bool(0)
  result = bytes(8, 0)
  _void1(invocation, _selector("setTarget:"), allocated)
  _void1(invocation, _selector("setSelector:"), selector)
  _invokeArgument(invocation, _selector("setArgument:atIndex:"), nativeBinaryPtr(rectangle), 2)
  _invokeArgument(invocation, _selector("setArgument:atIndex:"), nativeBinaryPtr(style), 3)
  _invokeArgument(invocation, _selector("setArgument:atIndex:"), nativeBinaryPtr(backing), 4)
  _invokeArgument(invocation, _selector("setArgument:atIndex:"), nativeBinaryPtr(deferred), 5)
  _void0(invocation, _selector("invoke"))
  _void1(invocation, _selector("getReturnValue:"), nativeBytesPtr(result))
  // init owns the original allocation and can consume it or replace its object.
  return nativePointerRead(nativeBytesPtr(result))
end function

/// Create and show a titled, closable, minimizable and resizable native window.
function createWindow(title, width, height)
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  if typeof(title) != "string" then return _error("window title must be a string") end if
  if typeof(width) != "int" or typeof(height) != "int" or width < 1 or height < 1 or width > 10000 or height > 10000 then return _error("window dimensions must be integers between 1 and 10000") end if
  app = initialize()
  if typeof(app) == "error" then return app end if
  if app.quitRequested then return _error("the application is quitting") end if
  pool = _pool()
  handle = _initializeWindow(width, height)
  if handle == 0 then _drain(pool); return _error("could not initialize NSWindow") end if
  _booleanArg(handle, _selector("setReleasedWhenClosed:"), false)
  view = _object0(handle, _selector("contentView"))
  if view == 0 then _void0(handle, _selector("close")); _release(handle); _drain(pool); return _error("NSWindow has no content view") end if
  window = Window(handle, view, app, false, false)
  app.windows = app.windows + [window]
  _void1(handle, _selector("setDelegate:"), app.delegate)
  _void1(handle, _selector("setTitle:"), _string(title))
  _void0(handle, _selector("center"))
  _void1(handle, _selector("makeKeyAndOrderFront:"), 0)
  _drain(pool)
  return window
end function

function _validWindow(window)
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  if window is not Window or window.closed or window.closePending then return _error("window is closed or invalid") end if
  return true
end function

/// Borrow the NSView pointer for std.video.Player.attach(); valid until close.
function contentView(window)
  valid = _validWindow(window)
  if typeof(valid) == "error" then return valid end if
  return window.view
end function

function isOpen(window)
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  return window is Window and not window.closed and not window.closePending
end function

function show(window)
  valid = _validWindow(window)
  if typeof(valid) == "error" then return valid end if
  pool = _pool()
  _void1(window.handle, _selector("makeKeyAndOrderFront:"), 0)
  _drain(pool)
  return true
end function

function _collectClosed(app)
  alive = []
  for each window in app.windows
    if window.closePending and not window.closed then
      _void1(window.handle, _selector("setDelegate:"), 0)
      handle = window.handle
      window.handle = 0; window.view = 0; window.closed = true
      _release(handle)
    end if
    if not window.closed then alive = alive + [window] end if
  end for
  app.windows = alive
end function

function _closeOwnedWindows(app)
  for each window in app.windows
    if not window.closed and not window.closePending then
      window.closePending = true
      _void0(window.handle, _selector("close"))
    end if
  end for
end function

/// Close once and release the owned NSWindow after its close notification.
function close(window)
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  if window is not Window then return _error("window is invalid") end if
  if window.closed then return true end if
  pool = _pool()
  if not window.closePending then
    window.closePending = true
    _void0(window.handle, _selector("close"))
  end if
  if not window.owner.pumping then _collectClosed(window.owner) end if
  _drain(pool)
  return true
end function

/// Process at most maximumEvents, waiting at most timeoutMilliseconds for the
/// first event. A fresh autorelease pool bounds temporary AppKit object lifetime.
function pumpEvents(timeoutMilliseconds = 0, maximumEvents = 64)
  global _application, _defaultMode
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  if typeof(timeoutMilliseconds) != "int" or timeoutMilliseconds < 0 or timeoutMilliseconds > 60000 then return _error("event timeout must be between 0 and 60000 milliseconds") end if
  if typeof(maximumEvents) != "int" or maximumEvents < 1 or maximumEvents > 4096 then return _error("event limit must be between 1 and 4096") end if
  app = _application
  if app is not Application or app.closed then return _error("application is not initialized") end if
  if app.pumping then return _error("recursive AppKit event pumps are not supported") end if
  app.pumping = true
  pool = _pool()
  _runLoop(_defaultMode, 0.0, true)
  expiration = 0
  if timeoutMilliseconds > 0 then expiration = _doubleObject(_class("NSDate"), _selector("dateWithTimeIntervalSinceNow:"), timeoutMilliseconds / 1000.0) end if
  count = 0
  while count < maximumEvents and not app.quitRequested
    event = _nextEvent(app.handle, _selector("nextEventMatchingMask:untilDate:inMode:dequeue:"), -1, expiration, _defaultMode, true)
    if event == 0 then break end if
    _void1(app.handle, _selector("sendEvent:"), event)
    count = count + 1
    expiration = 0
  end while
  if app.quitRequested then _closeOwnedWindows(app) end if
  _void0(app.handle, _selector("updateWindows"))
  _collectClosed(app)
  _drain(pool)
  app.pumping = false
  return count
end function

/// Run until quit() or the final window is closed; returns to MiniLang code.
function run()
  global _application
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  app = _application
  if app is not Application or app.closed then return _error("application is not initialized") end if
  if app.running or app.pumping then return _error("the application loop is already running") end if
  app.running = true
  while not app.quitRequested and len(app.windows) > 0
    result = pumpEvents(16)
    if typeof(result) == "error" then app.running = false; return result end if
  end while
  app.running = false
  return true
end function

/// Request loop termination and close every owned window. No process exit.
function quit()
  global _application
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  app = _application
  if app is not Application or app.closed then return true end if
  app.quitRequested = true
  pool = _pool()
  _closeOwnedWindows(app)
  if not app.pumping then _collectClosed(app) end if
  _drain(pool)
  return true
end function

/// Release owned application/menu/delegate references after run() returns.
function shutdown()
  global _application
  if not isMainThread() then return _error("AppKit operations require the process main thread") end if
  app = _application
  if app is not Application or app.closed then return true end if
  if app.running or app.pumping then return _error("quit first and shut down after the event loop returns") end if
  quit()
  pool = _pool()
  if _object0(app.handle, _selector("delegate")) == app.delegate then _void1(app.handle, _selector("setDelegate:"), 0) end if
  if app.menu != 0 and _object0(app.handle, _selector("mainMenu")) == app.menu then _void1(app.handle, _selector("setMainMenu:"), 0) end if
  _release(app.menu); _release(app.delegate); _release(app.handle)
  app.handle = 0; app.delegate = 0; app.menu = 0; app.closed = true
  _application = void
  _drain(pool)
  return true
end function
