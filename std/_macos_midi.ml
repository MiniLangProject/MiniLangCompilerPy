// SPDX-License-Identifier: Apache-2.0
//! Native MIDI playback through public AudioToolbox MusicPlayer services.
// The MusicSequence owns its default GM/GS synthesizer graph. We borrow that
// graph and its output AudioUnit; dispose the player before the sequence.
package std._macos_midi
import std._macos_security as cf

const TRACK_LOOP_INFO = 0
const TRACK_LENGTH = 5
const OUTPUT_TYPE = 0x61756f75 // 'auou'
const OUTPUT_VOLUME = 14

extern function _mainThread() from "/usr/lib/libSystem.B.dylib" symbol "pthread_main_np" returns i32
extern function _sequenceNew(output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "NewMusicSequence" returns i32
extern function _sequenceDispose(sequence as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "DisposeMusicSequence" returns i32
extern function _sequenceLoad(sequence as ptr, url as ptr, typeHint as u32, flags as u32) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceFileLoad" returns i32
extern function _sequenceGraph(sequence as ptr, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceGetAUGraph" returns i32
extern function _trackCount(sequence as ptr, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceGetTrackCount" returns i32
extern function _trackAt(sequence as ptr, index as u32, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceGetIndTrack" returns i32
extern function _tempoTrack(sequence as ptr, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceGetTempoTrack" returns i32
extern function _trackGet(track as ptr, property as u32, output as ptr, length as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicTrackGetProperty" returns i32
extern function _trackSet(track as ptr, property as u32, input as ptr, length as u32) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicTrackSetProperty" returns i32
extern function _secondsForBeats(sequence as ptr, beats as double, output as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceGetSecondsForBeats" returns i32
extern function _beatsForSeconds(sequence as ptr, seconds as double, output as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicSequenceGetBeatsForSeconds" returns i32
extern function _playerNew(output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "NewMusicPlayer" returns i32
extern function _playerDispose(player as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "DisposeMusicPlayer" returns i32
extern function _playerSequence(player as ptr, sequence as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerSetSequence" returns i32
extern function _playerPreroll(player as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerPreroll" returns i32
extern function _playerStart(player as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerStart" returns i32
extern function _playerStop(player as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerStop" returns i32
extern function _playerTime(player as ptr, output as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerGetTime" returns i32
extern function _playerSeek(player as ptr, beats as double) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerSetTime" returns i32
extern function _playerRate(player as ptr, rate as double) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "MusicPlayerSetPlayRateScalar" returns i32
extern function _graphOpen(graph as ptr) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "AUGraphOpen" returns i32
extern function _graphIsOpen(graph as ptr, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "AUGraphIsOpen" returns i32
extern function _nodeCount(graph as ptr, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "AUGraphGetNodeCount" returns i32
extern function _nodeAt(graph as ptr, index as u32, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "AUGraphGetIndNode" returns i32
extern function _nodeInfo(graph as ptr, node as i32, description as ptr, output as bytes) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "AUGraphNodeInfo" returns i32
extern function _unitParameter(unit as ptr, parameter as u32, scope as u32, element as u32, value as f32, frameOffset as u32) from "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox" symbol "AudioUnitSetParameter" returns i32

binary struct MidiDouble
  value as f64
end struct
binary struct MidiLoopInfo
  duration as f64
  numberOfLoops as i32
  padding as i32
end struct
binary struct MidiComponentDescription
  componentType as u32
  componentSubType as u32
  manufacturer as u32
  flags as u32
  mask as u32
end struct

struct MidiState
  player
  sequence
  graph
  outputUnit
  tracks
  endBeat
  durationMilliseconds
  positionBeat
  playbackRate
  volume
  muted
  loopEnabled
  state
  events
  eventHead
  eventCount
  eventCode
  errorMessage
  closed
end struct

_lastError = ""

function _u32(value)
  return value[0] | (value[1] << 8) | (value[2] << 16) | (value[3] << 24)
end function
function _size32(value)
  output = bytes(4, 0)
  for i = 0 to 3
    output[i] = (value >> (8 * i)) & 255
  end for
  return output
end function
function _milliseconds(seconds)
  if seconds != seconds or seconds < 0 or seconds > 9223372036.854 then return -1 end if
  value = seconds * 1000
  return value - (value % 1)
end function
function _enqueue(state, kind, code, message)
  if state.eventCount == len(state.events) then
    state.eventHead = (state.eventHead + 1) % len(state.events)
    state.eventCount = state.eventCount - 1
  end if
  state.events[(state.eventHead + state.eventCount) % len(state.events)] = [kind, code, message]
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
  if value == 7 then kind = 6 end if
  if value == 8 then kind = 8 end if
  if kind != 0 then _enqueue(state, kind, state.eventCode, state.errorMessage) end if
end function
function _fail(state, operation, status)
  global _lastError
  _lastError = "AudioToolbox " + operation + " failed, OSStatus " + status
  if state is MidiState then
    state.errorMessage = _lastError
    state.eventCode = status
    _transition(state, 8)
  end if
  return 0
end function
function _valid(state, allowError = false)
  if _mainThread() == 0 then return _fail(state, "main-thread requirement", -1) != 0 end if
  if state is not MidiState or state.closed then return _fail(state, "closed player", -1) != 0 end if
  if state.state == 8 and not allowError then return false end if
  return true
end function
function errorMessage() return _lastError end function

function _readTracks(state)
  countOut = bytes(4, 0)
  status = _trackCount(state.sequence, countOut)
  if status != 0 then return _fail(state, "track count", status) end if
  count = _u32(countOut)
  if count == 0 or count > 65535 then return _fail(state, "track count outside MIDI range", -1) end if
  state.tracks = array(count + 1)
  trackOut = bytes(8, 0)
  i = 0
  while i <= count
    if i == count then status = _tempoTrack(state.sequence, trackOut) else status = _trackAt(state.sequence, i, trackOut) end if
    if status != 0 then return _fail(state, "track lookup", status) end if
    track = nativePointerRead(nativeBytesPtr(trackOut))
    if track == 0 then return _fail(state, "null track", -1) end if
    state.tracks[i] = track
    length = MidiDouble(0.0)
    actual = _size32(8)
    status = _trackGet(track, TRACK_LENGTH, nativeBinaryPtr(length), actual)
    if status != 0 or _u32(actual) != 8 then return _fail(state, "track length", status) end if
    if length.value != length.value or length.value < 0 or length.value > 1000000000.0 then return _fail(state, "invalid track length", -1) end if
    if length.value > state.endBeat then state.endBeat = length.value end if
    i = i + 1
  end while
  seconds = MidiDouble(0.0)
  status = _secondsForBeats(state.sequence, state.endBeat, nativeBinaryPtr(seconds))
  if status != 0 then return _fail(state, "duration conversion", status) end if
  state.durationMilliseconds = _milliseconds(seconds.value)
  if state.durationMilliseconds < 0 then return _fail(state, "duration outside std range", -1) end if
  return 1
end function

function _findOutput(state)
  graphOut = bytes(8, 0)
  status = _sequenceGraph(state.sequence, graphOut)
  if status != 0 then return _fail(state, "default synthesizer graph", status) end if
  state.graph = nativePointerRead(nativeBytesPtr(graphOut))
  opened = bytes(1, 0)
  status = _graphIsOpen(state.graph, opened)
  if status != 0 then return _fail(state, "graph state", status) end if
  if opened[0] == 0 then
    status = _graphOpen(state.graph)
    if status != 0 then return _fail(state, "graph open", status) end if
  end if
  countOut = bytes(4, 0)
  status = _nodeCount(state.graph, countOut)
  if status != 0 then return _fail(state, "graph node count", status) end if
  count = _u32(countOut)
  if count > 1024 then return _fail(state, "unexpected graph node count", -1) end if
  nodeOut = bytes(4, 0)
  unitOut = bytes(8, 0)
  description = MidiComponentDescription(0, 0, 0, 0, 0)
  i = 0
  while i < count
    status = _nodeAt(state.graph, i, nodeOut)
    if status != 0 then return _fail(state, "graph node lookup", status) end if
    status = _nodeInfo(state.graph, _u32(nodeOut), nativeBinaryPtr(description), unitOut)
    if status != 0 then return _fail(state, "graph node information", status) end if
    if description.componentType == OUTPUT_TYPE then
      state.outputUnit = nativePointerRead(nativeBytesPtr(unitOut))
      if state.outputUnit == 0 then return _fail(state, "null graph output unit", -1) end if
      return 1
    end if
    i = i + 1
  end while
  return _fail(state, "default graph has no output unit", -1)
end function

function open(url)
  if _mainThread() == 0 then return _fail(0, "main-thread requirement", -1) end if
  result = bytes(8, 0)
  status = _sequenceNew(result)
  if status != 0 then return _fail(0, "sequence creation", status) end if
  sequence = nativePointerRead(nativeBytesPtr(result))
  if sequence == 0 then return _fail(0, "null sequence", -1) end if
  state = MidiState(0, sequence, 0, 0, [], 0.0, 0, 0.0, 1.0, 1.0, false, false, 1, array(32), 0, 0, 0, "", false)
  status = _sequenceLoad(sequence, url, 0, 0)
  if status != 0 then _fail(state, "MIDI file load", status); close(state); return 0 end if
  if _readTracks(state) == 0 or _findOutput(state) == 0 then close(state); return 0 end if
  fillBytes(result, 0, 8, 0)
  status = _playerNew(result)
  if status != 0 then _fail(state, "player creation", status); close(state); return 0 end if
  state.player = nativePointerRead(nativeBytesPtr(result))
  if state.player == 0 then _fail(state, "null player", -1); close(state); return 0 end if
  status = _playerSequence(state.player, sequence)
  if status == 0 then status = _playerPreroll(state.player) end if
  if status != 0 then _fail(state, "player preparation", status); close(state); return 0 end if
  if setVolume(state, 1.0) == 0 then close(state); return 0 end if
  _transition(state, 2)
  return state
end function

function _currentBeat(state)
  value = MidiDouble(0.0)
  status = _playerTime(state.player, nativeBinaryPtr(value))
  if status != 0 then _fail(state, "playback position", status); return -1 end if
  if value.value != value.value or value.value < 0 then _fail(state, "invalid playback position", -1); return -1 end if
  return value.value
end function

function refresh(state)
  if not _valid(state) then return 8 end if
  if state.state == 3 then
    beat = _currentBeat(state)
    if beat < 0 then return 8 end if
    if state.loopEnabled and state.endBeat > 0 then
      state.positionBeat = beat % state.endBeat
    else
      state.positionBeat = beat
      if beat >= state.endBeat then
        status = _playerStop(state.player)
        if status != 0 then _fail(state, "stop at end", status); return 8 end if
        state.positionBeat = state.endBeat
        _transition(state, 7)
      end if
    end if
  end if
  return state.state
end function

function play(state)
  if not _valid(state) then return 0 end if
  if state.state == 7 then
    status = _playerSeek(state.player, 0.0)
    if status != 0 then return _fail(state, "restart", status) end if
    state.positionBeat = 0.0
  end if
  status = _playerStart(state.player)
  if status != 0 then return _fail(state, "play", status) end if
  _transition(state, 3)
  return 1
end function
function pause(state)
  if not _valid(state) then return 0 end if
  beat = _currentBeat(state)
  if beat < 0 then return 0 end if
  status = _playerStop(state.player)
  if status != 0 then return _fail(state, "pause", status) end if
  if state.loopEnabled and state.endBeat > 0 then beat = beat % state.endBeat end if
  state.positionBeat = beat
  _transition(state, 4)
  return 1
end function
function seek(state, milliseconds)
  if not _valid(state) then return 0 end if
  if milliseconds > state.durationMilliseconds then milliseconds = state.durationMilliseconds end if
  beats = MidiDouble(0.0)
  status = _beatsForSeconds(state.sequence, milliseconds / 1000, nativeBinaryPtr(beats))
  if status == 0 then status = _playerSeek(state.player, beats.value) end if
  if status != 0 then return _fail(state, "seek", status) end if
  state.positionBeat = beats.value
  if state.state == 7 then _transition(state, 4) end if
  return 1
end function
function stop(state)
  if not _valid(state) then return 0 end if
  status = _playerStop(state.player)
  if status == 0 then status = _playerSeek(state.player, 0.0) end if
  if status != 0 then return _fail(state, "stop", status) end if
  state.positionBeat = 0.0
  _transition(state, 5)
  return 1
end function
function position(state)
  if refresh(state) == 8 then return 0 end if
  seconds = MidiDouble(0.0)
  status = _secondsForBeats(state.sequence, state.positionBeat, nativeBinaryPtr(seconds))
  if status != 0 then _fail(state, "position conversion", status); return 0 end if
  return _milliseconds(seconds.value)
end function
function duration(state)
  if not _valid(state) then return -1 end if
  return state.durationMilliseconds
end function
function setRate(state, rate)
  if not _valid(state) then return 0 end if
  status = _playerRate(state.player, rate)
  if status != 0 then return _fail(state, "playback rate", status) end if
  state.playbackRate = rate
  return 1
end function
function _applyVolume(state, volume, muted)
  effective = volume
  if muted then effective = 0.0 end if
  // This is the private graph's output-unit gain, not the global device volume.
  return _unitParameter(state.outputUnit, OUTPUT_VOLUME, 0, 0, effective, 0)
end function
function setVolume(state, volume)
  if not _valid(state) then return 0 end if
  status = _applyVolume(state, volume, state.muted)
  if status != 0 then return _fail(state, "output volume", status) end if
  state.volume = volume
  return 1
end function
function setMuted(state, muted)
  if not _valid(state) then return 0 end if
  value = muted != 0
  status = _applyVolume(state, state.volume, value)
  if status != 0 then return _fail(state, "output mute", status) end if
  state.muted = value
  return 1
end function
function setLoop(state, enabled)
  if not _valid(state) then return 0 end if
  value = enabled != 0
  if state.loopEnabled == value then return 1 end if
  if value and state.endBeat <= 0 then return _fail(state, "cannot loop an empty MIDI sequence", -1) end if
  wasPlaying = state.state == 3
  if wasPlaying then
    if refresh(state) == 8 then return 0 end if
    status = _playerStop(state.player)
    if status != 0 then return _fail(state, "stop before loop edit", status) end if
  end if
  duration = 0.0
  if value then duration = state.endBeat end if
  loopInfo = MidiLoopInfo(duration, 0, 0)
  length = MidiDouble(state.endBeat)
  i = 0
  while i < len(state.tracks)
    // All tracks, including the tempo track, share one period. Short tracks
    // must not wrap earlier and lose synchronization with the rest of the song.
    status = _trackSet(state.tracks[i], TRACK_LENGTH, nativeBinaryPtr(length), 8)
    if status == 0 then status = _trackSet(state.tracks[i], TRACK_LOOP_INFO, nativeBinaryPtr(loopInfo), 16) end if
    if status != 0 then return _fail(state, "track loop configuration", status) end if
    i = i + 1
  end while
  state.loopEnabled = value
  status = _playerSeek(state.player, state.positionBeat)
  if status == 0 then status = _playerPreroll(state.player) end if
  if status == 0 and wasPlaying then status = _playerStart(state.player) end if
  if status != 0 then return _fail(state, "resume after loop edit", status) end if
  return 1
end function
function pollEvent(state)
  // An operation failure is terminal for playback, but its queued Error event
  // must remain observable until the caller closes this player.
  if not _valid(state, true) then return end if
  if state.state != 8 then refresh(state) end if
  if state.eventCount == 0 then return end if
  event = state.events[state.eventHead]
  state.events[state.eventHead] = void
  state.eventHead = (state.eventHead + 1) % len(state.events)
  state.eventCount = state.eventCount - 1
  state.eventCode = event[1]
  return event
end function
function close(state)
  if state is not MidiState or state.closed then return 1 end if
  if _mainThread() == 0 then return _fail(state, "close main-thread requirement", -1) end if
  if state.player != 0 then
    _playerStop(state.player)
    status = _playerDispose(state.player)
    if status != 0 then return _fail(state, "player disposal", status) end if
    state.player = 0
  end if
  if state.sequence != 0 then
    status = _sequenceDispose(state.sequence)
    if status != 0 then return _fail(state, "sequence disposal", status) end if
    state.sequence = 0
  end if
  // The sequence owned the default graph. Do not separately dispose it.
  state.graph = 0
  state.outputUnit = 0
  state.tracks = []
  state.closed = true
  state.state = 9
  return 1
end function
