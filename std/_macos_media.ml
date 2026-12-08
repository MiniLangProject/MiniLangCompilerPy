// SPDX-License-Identifier: Apache-2.0
//! AVFoundation/AudioToolbox provider. No helper dylib or third-party codec.
// Calls run on the macOS main thread. The caller supplies an NSView* to attach;
// the provider owns one AVPlayerLayer sublayer, never the application's window.
// pollEvent services the main run loop without waiting and reports observed
// native status changes. AVPlayerLooper owns automatic playback looping.
package std._macos_media
import std._macos_security as cf
import std._macos_midi as midi
import std.string as strings

extern function _dlopen(path as cstr, mode as i32) from "/usr/lib/libSystem.B.dylib" symbol "dlopen" returns ptr
extern function _mainThread() from "/usr/lib/libSystem.B.dylib" symbol "pthread_main_np" returns i32
extern function _class(name as cstr) from "/usr/lib/libobjc.A.dylib" symbol "objc_getClass" returns ptr
extern function _selector(name as cstr) from "/usr/lib/libobjc.A.dylib" symbol "sel_registerName" returns ptr
// objc_msgSend is deliberately declared with each actual fixed signature.
// Apple ARM64 must not use a generic variadic or objc_msgSend_stret declaration.
extern function _object0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _object1(receiver as ptr, selector as ptr, value as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _object2(receiver as ptr, selector as ptr, first as ptr, second as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _stringObject(receiver as ptr, selector as ptr, value as cstr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns ptr
extern function _integer0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns i64
extern function _boolean0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns bool
extern function _text0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns cstr
extern function _void0(receiver as ptr, selector as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _void1(receiver as ptr, selector as ptr, value as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _void2(receiver as ptr, selector as ptr, first as ptr, second as ptr) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _integerArg(receiver as ptr, selector as ptr, value as i64) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _booleanArg(receiver as ptr, selector as ptr, value as bool) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _invokeArgument(receiver as ptr, selector as ptr, value as ptr, index as i64) from "/usr/lib/libobjc.A.dylib" symbol "objc_msgSend" returns void
extern function _runLoop(mode as ptr, seconds as double, returnAfterSource as bool) from "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" symbol "CFRunLoopRunInMode" returns i32

// NSInvocation copies exact native aggregate bytes. Binary structs expose the
// established MiniLang nativeBinaryPtr API and keep their backing memory rooted.
binary struct MediaTime
  value as i64
  timescale as i32
  flags as u32
  epoch as i64
end struct
binary struct MediaSize
  width as f64
  height as f64
end struct
binary struct MediaRect
  x as f64
  y as f64
  width as f64
  height as f64
end struct
binary struct MediaFloat
  value as f32
end struct

struct MediaState
  player
  item
  looper
  layer
  view
  loopEnabled
  wantsPlayback
  hasPlayed
  stopped
  playbackRate
  state
  width
  height
  events
  eventHead
  eventCount
  eventCode
  errorMessage
  closed
end struct

_frameworkHandle = 0
_frameworkReady = false
_lastError = ""

function isMainThread() return _mainThread() != 0 end function

function synchronized _frameworks()
  global _frameworkHandle, _frameworkReady, _lastError
  if _frameworkHandle != 0 then return _frameworkReady end if
  _frameworkHandle = _dlopen("/System/Library/Frameworks/AVFoundation.framework/AVFoundation", 5)
  if _frameworkHandle == 0 then _lastError = "AVFoundation framework is unavailable"; return false end if
  if _class("AVQueuePlayer") == 0 or _class("AVPlayerItem") == 0 or _class("NSInvocation") == 0 then
    _lastError = "AVFoundation/Foundation classes are unavailable"
    return false
  end if
  _frameworkReady = true
  return true
end function

function _pool() return _object0(_class("NSAutoreleasePool"), _selector("new")) end function
function _drain(pool) if pool != 0 then _void0(pool, _selector("drain")) end if end function
function _retain(value) if value != 0 then _object0(value, _selector("retain")) end if end function
function _release(value) if value != 0 then _void0(value, _selector("release")) end if end function
function _string(value) return _stringObject(_class("NSString"), _selector("stringWithUTF8String:"), value) end function

function _fail(state, message)
  global _lastError
  _lastError = message
  if state is MediaState then state.errorMessage = message end if
  return 0
end function

function _valid(state)
  if not isMainThread() then return _fail(state, "AVFoundation operations require the macOS main thread") != 0 end if
  if state is not MediaState or state.closed then return _fail(state, "media player is closed or invalid") != 0 end if
  return true
end function

function _writeText(output, capacity, text)
  if typeof(output) != "bytes" or capacity <= 0 or capacity > len(output) then return 0 end if
  raw = bytes(text)
  count = len(raw)
  if count >= capacity then count = capacity - 1 end if
  if count > 0 then copyBytes(output, 0, raw, 0, count) end if
  output[count] = 0
  return count
end function

function _invokeReturn(receiver, selectorName, result)
  selector = _selector(selectorName)
  signature = _object1(receiver, _selector("methodSignatureForSelector:"), selector)
  if signature == 0 then return false end if
  if _integer0(signature, _selector("methodReturnLength")) != nativeBinarySize(result) then return false end if
  invocation = _object1(_class("NSInvocation"), _selector("invocationWithMethodSignature:"), signature)
  if invocation == 0 then return false end if
  _void1(invocation, _selector("setTarget:"), receiver)
  _void1(invocation, _selector("setSelector:"), selector)
  _void0(invocation, _selector("invoke"))
  _void1(invocation, _selector("getReturnValue:"), nativeBinaryPtr(result))
  return true
end function

function _invokeValue(receiver, selectorName, value)
  selector = _selector(selectorName)
  signature = _object1(receiver, _selector("methodSignatureForSelector:"), selector)
  if signature == 0 or _integer0(signature, _selector("numberOfArguments")) != 3 then return false end if
  invocation = _object1(_class("NSInvocation"), _selector("invocationWithMethodSignature:"), signature)
  if invocation == 0 then return false end if
  _void1(invocation, _selector("setTarget:"), receiver)
  _void1(invocation, _selector("setSelector:"), selector)
  _invokeArgument(invocation, _selector("setArgument:atIndex:"), nativeBinaryPtr(value), 2)
  _void0(invocation, _selector("invoke"))
  return true
end function

function _milliseconds(time)
  if (time.flags & 1) == 0 or (time.flags & 28) != 0 or time.timescale <= 0 or time.value < 0 then return -1 end if
  return (time.value div time.timescale) * 1000 + ((time.value % time.timescale) * 1000 div time.timescale)
end function

function _currentItem(state)
  item = _object0(state.player, _selector("currentItem"))
  if item == 0 then return state.item end if
  return item
end function

function _position(state)
  time = MediaTime(0, 0, 0, 0)
  if not _invokeReturn(_currentItem(state), "currentTime", time) then return 0 end if
  result = _milliseconds(time)
  if result < 0 then return 0 end if
  return result
end function

function _duration(state)
  time = MediaTime(0, 0, 0, 0)
  if not _invokeReturn(_currentItem(state), "duration", time) then return -1 end if
  return _milliseconds(time)
end function

function _dimension(value)
  if value != value or value < 0 or value > 0x7FFFFFFF then return 0 end if
  return value - (value % 1)
end function

function _enqueue(state, kind, code, message)
  if state.eventCount == len(state.events) then
    state.eventHead = (state.eventHead + 1) % len(state.events)
    state.eventCount = state.eventCount - 1
  end if
  position = (state.eventHead + state.eventCount) % len(state.events)
  state.events[position] = [kind, code, message]
  state.eventCount = state.eventCount + 1
end function

function _transition(state, value)
  if state.state == value then return end if
  state.state = value
  kind = 0
  if value == 2 then kind = 1 end if
  if value == 3 then kind = 2 end if
  if value == 4 then kind = 3 end if
  if value == 5 then kind = 4 end if
  if value == 6 then kind = 5 end if
  if value == 7 then kind = 6 end if
  if value == 8 then kind = 8 end if
  if kind > 0 then _enqueue(state, kind, state.eventCode, state.errorMessage) end if
end function

function _nativeError(state, nativeError)
  message = "AVFoundation playback failed"
  if nativeError != 0 then
    description = _object0(nativeError, _selector("localizedDescription"))
    if description != 0 then message = _text0(description, _selector("UTF8String")) end if
    state.eventCode = _integer0(nativeError, _selector("code"))
  end if
  _fail(state, message)
  _transition(state, 8)
end function

function _resize(state)
  if state.view == 0 or state.layer == 0 then return true end if
  bounds = MediaRect(0.0, 0.0, 0.0, 0.0)
  if not _invokeReturn(state.view, "bounds", bounds) then return false end if
  return _invokeValue(state.layer, "setFrame:", bounds)
end function

function _refresh(state)
  item = _currentItem(state)
  itemStatus = _integer0(item, _selector("status"))
  playerStatus = _integer0(state.player, _selector("status"))
  if itemStatus == 2 or playerStatus == 2 then
    errorValue = _object0(item, _selector("error"))
    if errorValue == 0 then errorValue = _object0(state.player, _selector("error")) end if
    _nativeError(state, errorValue)
    return
  end if
  if state.looper != 0 and _integer0(state.looper, _selector("status")) == 2 then _nativeError(state, _object0(state.looper, _selector("error"))); return end if
  if itemStatus != 1 then _transition(state, 1); return end if
  if state.loopEnabled and state.looper == 0 then
    applied = _applyLoop(state, true)
    if applied == 0 then _transition(state, 8); return end if
    if applied == 2 then _transition(state, 1); return end if
    item = _currentItem(state)
  end if
  size = MediaSize(0.0, 0.0)
  if _invokeReturn(item, "presentationSize", size) then
    width = _dimension(size.width)
    height = _dimension(size.height)
    if width != state.width or height != state.height then
      state.width = width
      state.height = height
      _enqueue(state, 7, 0, "")
    end if
  end if
  if not _resize(state) then _fail(state, "could not resize AVPlayerLayer") end if
  control = _integer0(state.player, _selector("timeControlStatus"))
  if control == 2 then _transition(state, 3); return end if
  if control == 1 and state.wantsPlayback then _transition(state, 6); return end if
  duration = _duration(state)
  if state.wantsPlayback and state.hasPlayed and not state.loopEnabled and duration >= 0 and _position(state) >= duration then _transition(state, 7); return end if
  if state.stopped then _transition(state, 5); return end if
  if state.hasPlayed and not state.wantsPlayback then _transition(state, 4); return end if
  _transition(state, 2)
end function

function abiVersion()
  if not _frameworks() then return 0 end if
  return 1
end function
function backend(output, capacity) return _writeText(output, capacity, "Apple AVFoundation / AudioToolbox") end function

function open(source, windowHandle, allowNetwork)
  if not isMainThread() then return _fail(0, "AVFoundation operations require the macOS main thread") end if
  if not _frameworks() then return 0 end if
  pool = _pool()
  text = _string(source)
  url = 0
  colon = strings.indexOf(source, ":", 0)
  slash = strings.indexOf(source, "/", 0)
  hasScheme = colon > 0 and (slash < 0 or colon < slash)
  if hasScheme then url = _object1(_class("NSURL"), _selector("URLWithString:"), text) else url = _object1(_class("NSURL"), _selector("fileURLWithPath:"), text) end if
  if url == 0 then _drain(pool); return _fail(0, "invalid media path or URL") end if
  if not _boolean0(url, _selector("isFileURL")) and allowNetwork == 0 then _drain(pool); return _fail(0, "network media is disabled by PlayerOptions") end if
  extension = _object0(url, _selector("pathExtension"))
  extension = _object0(extension, _selector("lowercaseString"))
  suffix = _text0(extension, _selector("UTF8String"))
  if suffix == "mid" or suffix == "midi" or suffix == "rmi" then
    if not _boolean0(url, _selector("isFileURL")) then _drain(pool); return _fail(0, "MIDI input must be a local file") end if
    result = midi.open(url)
    _drain(pool)
    if result == 0 then return _fail(0, midi.errorMessage()) end if
    return result
  end if
  item = _object1(_class("AVPlayerItem"), _selector("playerItemWithURL:"), url)
  if item == 0 then _drain(pool); return _fail(0, "AVPlayerItem could not open source") end if
  items = _object1(_class("NSArray"), _selector("arrayWithObject:"), item)
  player = _object1(_class("AVQueuePlayer"), _selector("queuePlayerWithItems:"), items)
  if player == 0 then _drain(pool); return _fail(0, "AVQueuePlayer creation failed") end if
  _retain(item)
  _retain(player)
  _integerArg(player, _selector("setActionAtItemEnd:"), 1)
  state = MediaState(player, item, 0, 0, 0, false, false, false, false, 1.0, 1, 0, 0, array(32), 0, 0, 0, "", false)
  _refresh(state)
  _drain(pool)
  if state.state == 8 then close(state); return 0 end if
  if windowHandle != 0 and attach(state, windowHandle) == 0 then close(state); return 0 end if
  return state
end function

function attach(state, windowHandle)
  if state is midi.MidiState then state.errorMessage = "MIDI playback has no video layer"; return 0 end if
  if not _valid(state) then return 0 end if
  if (typeof(windowHandle) != "int" and typeof(windowHandle) != "pointer") or windowHandle == 0 then return _fail(state, "video target must be an NSView pointer") end if
  pool = _pool()
  signature = _object1(windowHandle, _selector("methodSignatureForSelector:"), _selector("setWantsLayer:"))
  if signature == 0 then _drain(pool); return _fail(state, "video target must be an NSView") end if
  if state.layer == 0 then
    state.layer = _object1(_class("AVPlayerLayer"), _selector("playerLayerWithPlayer:"), state.player)
    if state.layer == 0 then _drain(pool); return _fail(state, "AVPlayerLayer creation failed") end if
    _retain(state.layer)
  end if
  _void0(state.layer, _selector("removeFromSuperlayer"))
  // The incoming view may be the old view with only our retain remaining.
  _retain(windowHandle)
  _release(state.view)
  state.view = windowHandle
  _booleanArg(state.view, _selector("setWantsLayer:"), true)
  parent = _object0(state.view, _selector("layer"))
  if parent == 0 then _drain(pool); return _fail(state, "NSView has no backing layer") end if
  _void1(parent, _selector("addSublayer:"), state.layer)
  ok = _resize(state)
  _drain(pool)
  if not ok then return _fail(state, "could not size video layer") end if
  return 1
end function

function play(state)
  if state is midi.MidiState then return midi.play(state) end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  state.wantsPlayback = true
  state.hasPlayed = true
  state.stopped = false
  ok = _invokeValue(state.player, "setRate:", MediaFloat(state.playbackRate))
  _refresh(state)
  _drain(pool)
  if not ok then return _fail(state, "could not set playback rate") end if
  if state.state == 8 then return 0 end if
  return 1
end function

function pause(state)
  if state is midi.MidiState then return midi.pause(state) end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  _void0(state.player, _selector("pause"))
  state.wantsPlayback = false
  state.stopped = false
  _refresh(state)
  _drain(pool)
  return 1
end function

function seek(state, milliseconds)
  if state is midi.MidiState then return midi.seek(state, milliseconds) end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  ok = _invokeValue(state.player, "seekToTime:", MediaTime(milliseconds, 1000, 1, 0))
  _drain(pool)
  if not ok then return _fail(state, "AVPlayer seek invocation failed") end if
  return 1
end function

function stop(state)
  if state is midi.MidiState then return midi.stop(state) end if
  if pause(state) == 0 then return 0 end if
  if seek(state, 0) == 0 then return 0 end if
  state.stopped = true
  _transition(state, 5)
  return 1
end function

function setVolume(state, volume)
  if state is midi.MidiState then return midi.setVolume(state, volume) end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  ok = _invokeValue(state.player, "setVolume:", MediaFloat(volume))
  _drain(pool)
  if not ok then return _fail(state, "AVPlayer volume invocation failed") end if
  return 1
end function

function setMuted(state, muted)
  if state is midi.MidiState then return midi.setMuted(state, muted) end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  _booleanArg(state.player, _selector("setMuted:"), muted != 0)
  _drain(pool)
  return 1
end function

function setRate(state, rate)
  if state is midi.MidiState then return midi.setRate(state, rate) end if
  if not _valid(state) then return 0 end if
  state.playbackRate = rate
  if state.wantsPlayback then return play(state) end if
  return 1
end function

// Returns 1 when applied, 2 while a loading template is pending, or 0 on error.
// Both callers own an autorelease pool. This helper never calls _refresh.
function _applyLoop(state, wanted)
  if not wanted and state.looper == 0 then return 1 end if
  if wanted then
    // Unknown status is asynchronous loading. Keep the requested loop mode so
    // _refresh can activate it after Ready, without blocking the main thread.
    templateStatus = _integer0(state.item, _selector("status"))
    if templateStatus == 0 then return 2 end if
    // The factory raises an Objective-C exception for zero duration. Reject
    // an invalid/empty ready item before removing anything from the queue.
    templateDuration = MediaTime(0, 0, 0, 0)
    if templateStatus != 1 or not _invokeReturn(state.item, "duration", templateDuration) then
      return _fail(state, "looping requires a ready item with a positive finite duration")
    end if
    if (templateDuration.flags & 1) == 0 or (templateDuration.flags & 28) != 0 or templateDuration.timescale <= 0 or templateDuration.value <= 0 then
      return _fail(state, "looping requires a ready item with a positive finite duration")
    end if
  end if
  position = _position(state)
  if state.looper != 0 then
    _void0(state.looper, _selector("disableLooping"))
    _release(state.looper)
    state.looper = 0
  end if
  _void0(state.player, _selector("removeAllItems"))
  if wanted then
    _integerArg(state.player, _selector("setActionAtItemEnd:"), 0)
    state.looper = _object2(_class("AVPlayerLooper"), _selector("playerLooperWithPlayer:templateItem:"), state.player, state.item)
    if state.looper == 0 then
      _void2(state.player, _selector("insertItem:afterItem:"), state.item, 0)
      _integerArg(state.player, _selector("setActionAtItemEnd:"), 1)
      return _fail(state, "AVPlayerLooper creation failed")
    end if
    _retain(state.looper)
  else
    _void2(state.player, _selector("insertItem:afterItem:"), state.item, 0)
    _integerArg(state.player, _selector("setActionAtItemEnd:"), 1)
  end if
  _invokeValue(state.player, "seekToTime:", MediaTime(position, 1000, 1, 0))
  if state.wantsPlayback then _invokeValue(state.player, "setRate:", MediaFloat(state.playbackRate)) end if
  return 1
end function

function setLoop(state, enabled)
  if state is midi.MidiState then return midi.setLoop(state, enabled) end if
  if not _valid(state) then return 0 end if
  wanted = enabled != 0
  if state.loopEnabled == wanted and (not wanted or state.looper != 0) then return 1 end if
  pool = _pool()
  applied = _applyLoop(state, wanted)
  if applied != 0 then state.loopEnabled = wanted end if
  if applied == 1 then _refresh(state) end if
  _drain(pool)
  if applied == 0 then return 0 end if
  if state.state == 8 then return 0 end if
  return 1
end function

function state(state)
  if state is midi.MidiState then return midi.refresh(state) end if
  if not _valid(state) then return 8 end if
  pool = _pool()
  _refresh(state)
  value = state.state
  _drain(pool)
  return value
end function

function position(state)
  if state is midi.MidiState then return midi.position(state) end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  result = _position(state)
  _drain(pool)
  return result
end function

function duration(state)
  if state is midi.MidiState then return midi.duration(state) end if
  if not _valid(state) then return -1 end if
  pool = _pool()
  result = _duration(state)
  _drain(pool)
  return result
end function

function _hasTrack(state, mediaType)
  if state is midi.MidiState then
    if not midi._valid(state) then return 0 end if
    if mediaType == "soun" then return 1 end if
    return 0
  end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  asset = _object0(_currentItem(state), _selector("asset"))
  tracks = _object1(asset, _selector("tracksWithMediaType:"), _string(mediaType))
  count = _integer0(tracks, _selector("count"))
  _drain(pool)
  if count > 0 then return 1 end if
  return 0
end function
function hasAudio(state) return _hasTrack(state, "soun") end function
function hasVideo(state) return _hasTrack(state, "vide") end function

function width(state)
  if state is midi.MidiState then return 0 end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  _refresh(state)
  result = state.width
  _drain(pool)
  return result
end function
function height(state)
  if state is midi.MidiState then return 0 end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  _refresh(state)
  result = state.height
  _drain(pool)
  return result
end function

function pollEvent(state, message, capacity)
  if state is midi.MidiState then
    event = midi.pollEvent(state)
    if event is void then return 0 end if
    _writeText(message, capacity, event[2])
    return event[0]
  end if
  if not _valid(state) then return 0 end if
  pool = _pool()
  mode = cf.cfConstant("kCFRunLoopDefaultMode")
  if mode != 0 then _runLoop(mode, 0.0, true) end if
  _refresh(state)
  kind = 0
  if state.eventCount > 0 then
    event = state.events[state.eventHead]
    state.events[state.eventHead] = void
    state.eventHead = (state.eventHead + 1) % len(state.events)
    state.eventCount = state.eventCount - 1
    kind = event[0]
    state.eventCode = event[1]
    _writeText(message, capacity, event[2])
  end if
  _drain(pool)
  return kind
end function
function eventCode(state)
  if state is midi.MidiState then return state.eventCode end if
  if state is not MediaState then return 0 end if
  return state.eventCode
end function
function lastError(state, output, capacity)
  message = _lastError
  if state is MediaState or state is midi.MidiState then message = state.errorMessage end if
  return _writeText(output, capacity, message)
end function

function close(state)
  if state is midi.MidiState then return midi.close(state) end if
  if state is not MediaState or state.closed then return 1 end if
  if not isMainThread() then return _fail(state, "AVFoundation close requires the macOS main thread") end if
  pool = _pool()
  _void0(state.player, _selector("pause"))
  if state.looper != 0 then _void0(state.looper, _selector("disableLooping")); _release(state.looper) end if
  if state.layer != 0 then _void0(state.layer, _selector("removeFromSuperlayer")); _release(state.layer) end if
  _release(state.view)
  _release(state.player)
  _release(state.item)
  state.closed = true
  state.state = 9
  state.player = 0
  state.item = 0
  state.looper = 0
  state.layer = 0
  state.view = 0
  _drain(pool)
  return 1
end function
