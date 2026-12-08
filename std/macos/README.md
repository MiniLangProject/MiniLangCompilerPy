# Native AppKit applications

`std.macos.application` supplies the main-thread application and window context
needed by native macOS programs, including `std.video`. It uses public AppKit,
Foundation, CoreFoundation and Objective-C APIs. No helper dylib, nib file,
third-party GUI toolkit or C compiler is required.

The module is specific to macOS. A visible desktop login session is required
to open a window. All operations run on the process main thread; calls from a
worker return a MiniLang error before touching AppKit application state.

## Example

```minilang
import std.macos.application as app

function main(args)
  application = app.initialize("MiniLang")
  window = app.createWindow("Hello macOS", 800, 450)
  app.run()
  app.shutdown()
  return 0
end function
```

Build the included interactive demonstration:

```sh
python3 mlc_win64.py examples/macos_window.ml build/window \
  --target macos-arm64 -I .
```

On an Apple-Silicon Mac, `./build/window` opens an empty native window.
`./build/window /absolute/path/to/movie.mp4` opens the same window and attaches
the existing `std.video.Player` to its content view. A media file is optional.
Closing the final window or using the Quit menu returns to MiniLang code for
explicit cleanup. The media demonstration pumps events and polls the player
so that playback state and the video layer size follow the native view.

## API

| Function | Contract |
| --- | --- |
| `initialize(name = "MiniLang")` | Return the active `Application`, creating it if needed. Install a delegate and, when none exists, a Quit menu. Refuse to replace another host's application delegate. |
| `createWindow(title, width, height)` | Initialize the application if necessary. Return a visible, titled, closable, minimizable and resizable `Window`. Dimensions are integers from 1 to 10,000 points. |
| `contentView(window)` / `window.contentView()` | Borrow the native `NSView` pointer. Pass it to `std.video.Player.attach()`. The borrowed pointer is valid until the window closes; the video provider retains an attached view independently. |
| `isOpen(window)` / `window.isOpen()` | Report the actual close-notification state. A minimized or hidden window is not treated as closed merely because it is not visible. |
| `show(window)` / `window.show()` | Bring an open window to the front and make it key. |
| `pumpEvents(timeoutMilliseconds = 0, maximumEvents = 64)` | Dispatch at most the specified number of pending native events. Wait up to the timeout for the first event only. Return the number dispatched. Timeout range is 0–60,000 ms; event limit is 1–4,096. |
| `run()` | Pump events until Quit or the last owned window closes, then return to the caller. A recursive application loop is rejected. |
| `close(window)` / `window.close()` | Close once and release the owned `NSWindow` after AppKit has returned from its close notification. Repeated close calls succeed. |
| `quit()` | Request loop termination and close owned windows. This does not call `exit()`. |
| `shutdown()` | After the loop returns, close remaining windows and release owned application, menu and delegate references. Repeated shutdown calls succeed. |

`pumpEvents()` creates and drains an autorelease pool on each invocation. It
services the default CoreFoundation run loop as well as native AppKit events.
Framework event handlers can themselves enter native modal/tracking loops;
the timeout and count bound this API's own event retrieval, not arbitrary
work performed by AppKit while dispatching one event.

## Ownership and callbacks

The module owns one reference to each window and explicitly disables AppKit's
automatic `releasedWhenClosed` behavior. The native delegate receives actual
`windowWillClose:` notifications; release is deferred until the enclosing
`sendEvent:` or `close` call has returned. An application registry roots the
managed window wrappers until that release.

The Quit delegate returns `NSTerminateCancel` after publishing a quit request.
The MiniLang event pump then closes its windows and returns so program code can
close players and other resources before shutting down the application state.

`NSInvocation` supplies the exact `NSRect`, style-mask, backing-store and BOOL
bytes to the window initializer. The result is read with the lossless native
pointer operation, including references with high bits set. The initializer's
Objective-C ownership contract is preserved even if it returns a different
object or fails after consuming the original allocation.

The registered Objective-C delegate class and framework handle live for the
process lifetime. Application instances, menus, pools and windows have explicit
cleanup; unloading a dynamic library that supplies registered callback code is
not part of this standalone-application API.

## Validation and native acceptance

`tests/test_macos_application.py` runs actual emitted A64 from both compilers
against an independent selector/ownership model. It checks aggregate argument
bytes, high-bit references, typed delegate callbacks, bounded event retrieval,
main-thread and argument guards, close/quit behavior, reinitialization and
initializer failure without double release. Unknown selectors fail the model.

The model does not exercise Apple's WindowServer or prove native UI behavior.
On an actual Mac with a graphical login session, run:

```sh
python3 tests/run_macos_native.py --compiler ./mlc --appkit
```

The additional smoke fixture opens a real window briefly, pumps native events,
closes it and checks idempotent cleanup. The interactive demonstration remains
the native acceptance case for user-driven close/Quit and optional playback.

## Apple references

- [NSWindow initializer](https://developer.apple.com/documentation/appkit/nswindow/init(contentrect:stylemask:backing:defer:))
- [NSApplication event retrieval](https://developer.apple.com/documentation/appkit/nsapplication/nextevent(matching:until:inmode:dequeue:))
- [NSWindowDelegate close notification](https://developer.apple.com/documentation/appkit/nswindowdelegate/windowwillclose(_:))
- [NSApplication finishLaunching](https://developer.apple.com/documentation/appkit/nsapplication/finishlaunching())
