/*
   Copyright 2026 Nils Kopal

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0
*/

//! Provides the std threading package.

package std.threading

#if TARGET_OS == "linux" or TARGET_OS == "minux" or TARGET_OS == "macos"
import std.time as time
#endif

/// Native timeout/count parameters are signed 32-bit values on at least one supported target. Keeping the shared API inside this range avoids truncation and platform-dependent interpretations of the high bit.
const MAX_PORTABLE_TIMEOUT_MS = 2147483647
/// Track the max native semaphore count value used by this standard-library module.
const MAX_NATIVE_SEMAPHORE_COUNT = 2147483647

#if TARGET_OS == "windows"

/// Native Win32 synchronization primitives. All MiniLang objects live in the process-wide managed heap; these handles serialize access between the OS threads and their private stacks. Close only after users/waiters have stopped.
const WAIT_OBJECT_0 = 0
/// Track the wait abandoned value used by this standard-library module.
const WAIT_ABANDONED = 0x80
/// Track the wait timeout value used by this standard-library module.
const WAIT_TIMEOUT = 0x102
/// Track the infinite value used by this standard-library module.
const INFINITE = 0xFFFFFFFF

/// Creates create mutex w.
/// @internal
extern function CreateMutexW(security as ptr, initialOwner as bool, name as ptr) from "kernel32.dll" returns ptr
/// Releases or resets release mutex.
/// @internal
extern function ReleaseMutex(handle as ptr) from "kernel32.dll" returns bool
/// Creates create semaphore w.
/// @internal
extern function CreateSemaphoreW(security as ptr, initialCount as int, maximumCount as int, name as ptr) from "kernel32.dll" returns ptr
/// Releases or resets release semaphore.
/// @internal
extern function ReleaseSemaphore(handle as ptr, releaseCount as int, previousCount as ptr) from "kernel32.dll" returns bool
/// Creates create event w.
/// @internal
extern function CreateEventW(security as ptr, manualReset as bool, initialState as bool, name as ptr) from "kernel32.dll" returns ptr
/// Updates set event.
/// @internal
extern function SetEvent(handle as ptr) from "kernel32.dll" returns bool
/// Releases or resets reset event.
/// @internal
extern function ResetEvent(handle as ptr) from "kernel32.dll" returns bool
/// Provide the wait for single object operation for this standard-library module.
/// @internal
extern function WaitForSingleObject(handle as ptr, milliseconds as u32) from "kernel32.dll" returns u32
/// Releases or resets close handle.
/// @internal
extern function CloseHandle(handle as ptr) from "kernel32.dll" returns bool

/// Treat an abandoned mutex as acquired, matching Win32 ownership semantics.
/// @internal
function _waitSucceeded(result)
  return result == WAIT_OBJECT_0 or result == WAIT_ABANDONED
end function

/// Re-entrant native mutex. Every successful acquire must be released.
struct Lock
  /// Handle associated with `Lock`.
  handle
  /// Closed associated with `Lock`.
  closed

  /// Create an initially unowned native mutex.
  static function new()
    h = CreateMutexW(void, false, void)
    if h == 0 then
      return error(1600, "could not create native lock")
    end if
    return Lock(h, false)
  end function

  /// Block until the current thread owns the mutex.
  function acquire()
    if this.closed then return false end if
    return _waitSucceeded(WaitForSingleObject(this.handle, INFINITE))
  end function

  /// Wait at most the requested number of milliseconds for ownership.
  /// @param milliseconds Maximum duration in milliseconds.
  function acquireFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then
      return false
    end if
    return _waitSucceeded(WaitForSingleObject(this.handle, milliseconds))
  end function

  /// Attempt immediate acquisition without blocking.
  function tryAcquire()
    return this.acquireFor(0)
  end function

  /// Release one acquisition held by the current thread.
  function release()
    if this.closed then return false end if
    return ReleaseMutex(this.handle)
  end function

  /// Reports whether this Windows lock handle has been closed.
  function isClosed()
    return this.closed
  end function

  /// Close the mutex handle after all users have stopped accessing it.
  function close()
    if this.closed then return false end if
    ok = CloseHandle(this.handle)
    if ok then
      this.closed = true
      this.handle = 0
    end if
    return ok
  end function

  /// PascalCase aliases match the native Thread API.
  function Acquire() return this.acquire() end function
  /// Provide acquire for behavior for this standard-library module.
  /// @param milliseconds Maximum duration in milliseconds.
  function AcquireFor(milliseconds) return this.acquireFor(milliseconds) end function
  /// Provide try acquire behavior for this standard-library module.
  function TryAcquire() return this.tryAcquire() end function
  /// Releases or resets release.
  function Release() return this.release() end function
  /// Exposes the Windows lock closed state through a PascalCase alias.
  function IsClosed() return this.isClosed() end function
end struct

/// Counting semaphore with a fixed maximum permit count.
struct Semaphore
  /// Handle associated with `Semaphore`.
  handle
  /// Maximum count associated with `Semaphore`.
  maximumCount
  /// Closed associated with `Semaphore`.
  closed

  /// Create a semaphore with validated initial and maximum permit counts.
  /// @param initialCount Value supplied for `initialCount`.
  /// @param maximumCount Value supplied for `maximumCount`.
  static function new(initialCount, maximumCount)
    if typeof(initialCount) != "int" or typeof(maximumCount) != "int" then
      return error(1601, "semaphore counts must be integers")
    end if
    if initialCount < 0 or maximumCount <= 0 or initialCount > maximumCount or maximumCount > MAX_NATIVE_SEMAPHORE_COUNT then
      return error(1601, "invalid semaphore counts")
    end if
    h = CreateSemaphoreW(void, initialCount, maximumCount, void)
    if h == 0 then
      return error(1601, "could not create native semaphore")
    end if
    return Semaphore(h, maximumCount, false)
  end function

  /// Block until one permit can be consumed.
  function acquire()
    if this.closed then return false end if
    return _waitSucceeded(WaitForSingleObject(this.handle, INFINITE))
  end function

  /// Consume one permit within the requested timeout.
  /// @param milliseconds Maximum duration in milliseconds.
  function acquireFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then
      return false
    end if
    return _waitSucceeded(WaitForSingleObject(this.handle, milliseconds))
  end function

  /// Attempt to consume one permit without blocking.
  function tryAcquire()
    return this.acquireFor(0)
  end function

  /// Return one permit to the semaphore.
  function release()
    return this.releaseMany(1)
  end function

  /// Return multiple permits in one native operation.
  /// @param count Number of items to process.
  function releaseMany(count)
    if this.closed or typeof(count) != "int" or count <= 0 or count > this.maximumCount then
      return false
    end if
    return ReleaseSemaphore(this.handle, count, void)
  end function

  /// Reports whether this Windows semaphore handle has been closed.
  function isClosed()
    return this.closed
  end function

  /// Close the handle after no thread can wait on it again.
  function close()
    if this.closed then return false end if
    ok = CloseHandle(this.handle)
    if ok then
      this.closed = true
      this.handle = 0
    end if
    return ok
  end function

  /// PascalCase aliases mirror the native Thread API.
  function Acquire() return this.acquire() end function
  /// Provide acquire for behavior for this standard-library module.
  /// @param milliseconds Maximum duration in milliseconds.
  function AcquireFor(milliseconds) return this.acquireFor(milliseconds) end function
  /// Provide try acquire behavior for this standard-library module.
  function TryAcquire() return this.tryAcquire() end function
  /// Releases or resets release.
  function Release() return this.release() end function
  /// Releases or resets release many.
  /// @param count Number of items to process.
  function ReleaseMany(count) return this.releaseMany(count) end function
  /// Exposes the Windows semaphore closed state through a PascalCase alias.
  function IsClosed() return this.isClosed() end function
end struct

/// Win32 manual- or auto-reset event for one-to-many notifications.
struct Event
  /// Handle associated with `Event`.
  handle
  /// Manual reset associated with `Event`.
  manualReset
  /// Closed associated with `Event`.
  closed

  /// Create an event with explicit reset mode and initial signal state.
  /// @param manualReset Value supplied for `manualReset`.
  /// @param initialState Value supplied for `initialState`.
  static function new(manualReset, initialState)
    if typeof(manualReset) != "bool" or typeof(initialState) != "bool" then
      return error(1602, "event flags must be booleans")
    end if
    h = CreateEventW(void, manualReset, initialState, void)
    if h == 0 then
      return error(1602, "could not create native event")
    end if
    return Event(h, manualReset, false)
  end function

  /// Wait indefinitely until the event is signaled.
  function wait()
    if this.closed then return false end if
    return _waitSucceeded(WaitForSingleObject(this.handle, INFINITE))
  end function

  /// Wait until signaled or until the timeout expires.
  /// @param milliseconds Maximum duration in milliseconds.
  function waitFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then
      return false
    end if
    return _waitSucceeded(WaitForSingleObject(this.handle, milliseconds))
  end function

  /// Test the signal state without blocking.
  function tryWait()
    return this.waitFor(0)
  end function

  /// Signal the event and release the applicable waiters.
  function set()
    if this.closed then return false end if
    return SetEvent(this.handle)
  end function

  /// Return a manual-reset event to the nonsignaled state.
  function reset()
    if this.closed then return false end if
    return ResetEvent(this.handle)
  end function

  /// Reports whether this Windows event handle has been closed.
  function isClosed()
    return this.closed
  end function

  /// Close the event after no thread can wait on it again.
  function close()
    if this.closed then return false end if
    ok = CloseHandle(this.handle)
    if ok then
      this.closed = true
      this.handle = 0
    end if
    return ok
  end function

  /// PascalCase aliases mirror the native Thread API.
  function Wait() return this.wait() end function
  /// Exposes the Windows event timed wait through a PascalCase alias.
  /// @param milliseconds Maximum duration in milliseconds.
  function WaitFor(milliseconds) return this.waitFor(milliseconds) end function
  /// Provide try wait behavior for this standard-library module.
  function TryWait() return this.tryWait() end function
  /// Updates set.
  function Set() return this.set() end function
  /// Releases or resets reset.
  function Reset() return this.reset() end function
  /// Exposes the Windows event closed state through a PascalCase alias.
  function IsClosed() return this.isClosed() end function
end struct
#else

// Native storage follows each platform ABI. Darwin LP64 pthread.h plus
// sys/_pthread/_pthread_types.h: an 8-byte signature precedes opaque storage.
// Mutex 8+56, condition 8+40, attributes 8+8. The non-moving managed heap
// keeps these buffers stable while the native primitive references them.
#if TARGET_OS == "minux"
const PTHREAD_MUTEX_SIZE = 24
#else
#if TARGET_OS == "macos"
const PTHREAD_MUTEX_SIZE = 64
#else
const PTHREAD_MUTEX_SIZE = 40
#endif
#endif
/// Track the pthread mutexattr size value used by this standard-library module.
#if TARGET_OS == "macos"
const PTHREAD_MUTEXATTR_SIZE = 16
#else
const PTHREAD_MUTEXATTR_SIZE = 4
#endif
/// Track the pthread cond size value used by this standard-library module.
#if TARGET_OS == "minux"
const PTHREAD_COND_SIZE = 8
#else
#if TARGET_OS == "macos"
const PTHREAD_COND_SIZE = 48
#else
const PTHREAD_COND_SIZE = 48
#endif
#endif
/// glibc x86-64 pthread_condattr_t storage size.
#if TARGET_OS == "macos"
const PTHREAD_CONDATTR_SIZE = 16
#else
const PTHREAD_CONDATTR_SIZE = 4
#endif
/// Linux clock id used for deadline-based condition waits.
#if TARGET_OS == "macos"
const CLOCK_MONOTONIC = 6
#else
const CLOCK_MONOTONIC = 1
#endif
/// Track the semaphore size value used by this standard-library module.
const SEMAPHORE_SIZE = 32
/// Track the pthread mutex recursive value used by this standard-library module.
#if TARGET_OS == "macos"
const PTHREAD_MUTEX_RECURSIVE = 2
#else
const PTHREAD_MUTEX_RECURSIVE = 1
#endif

/// Provide the mutex attr init operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexAttrInit(attribute as ptr) from "libc.so.1" symbol "pthread_mutexattr_init" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexAttrInit(attribute as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutexattr_init" returns i32
#else
extern function _mutexAttrInit(attribute as ptr) from "libc.so.6" symbol "pthread_mutexattr_init" returns i32
#endif
#endif
/// Provide the mutex attr set type operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexAttrSetType(attribute as ptr, kind as int) from "libc.so.1" symbol "pthread_mutexattr_settype" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexAttrSetType(attribute as ptr, kind as int) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutexattr_settype" returns i32
#else
extern function _mutexAttrSetType(attribute as ptr, kind as int) from "libc.so.6" symbol "pthread_mutexattr_settype" returns i32
#endif
#endif
/// Provide the mutex attr destroy operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexAttrDestroy(attribute as ptr) from "libc.so.1" symbol "pthread_mutexattr_destroy" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexAttrDestroy(attribute as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutexattr_destroy" returns i32
#else
extern function _mutexAttrDestroy(attribute as ptr) from "libc.so.6" symbol "pthread_mutexattr_destroy" returns i32
#endif
#endif
/// Provide the mutex init operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexInit(mutex as ptr, attribute as ptr) from "libc.so.1" symbol "pthread_mutex_init" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexInit(mutex as ptr, attribute as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_init" returns i32
#else
extern function _mutexInit(mutex as ptr, attribute as ptr) from "libc.so.6" symbol "pthread_mutex_init" returns i32
#endif
#endif
/// Provide the mutex lock operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexLock(mutex as ptr) from "libc.so.1" symbol "pthread_mutex_lock" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexLock(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_lock" returns i32
#else
extern function _mutexLock(mutex as ptr) from "libc.so.6" symbol "pthread_mutex_lock" returns i32
#endif
#endif
/// Provide the mutex try lock operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexTryLock(mutex as ptr) from "libc.so.1" symbol "pthread_mutex_trylock" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexTryLock(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_trylock" returns i32
#else
extern function _mutexTryLock(mutex as ptr) from "libc.so.6" symbol "pthread_mutex_trylock" returns i32
#endif
#endif
/// Provide the mutex unlock operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexUnlock(mutex as ptr) from "libc.so.1" symbol "pthread_mutex_unlock" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexUnlock(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_unlock" returns i32
#else
extern function _mutexUnlock(mutex as ptr) from "libc.so.6" symbol "pthread_mutex_unlock" returns i32
#endif
#endif
/// Provide the mutex destroy operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _mutexDestroy(mutex as ptr) from "libc.so.1" symbol "pthread_mutex_destroy" returns i32
#else
#if TARGET_OS == "macos"
extern function _mutexDestroy(mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_mutex_destroy" returns i32
#else
extern function _mutexDestroy(mutex as ptr) from "libc.so.6" symbol "pthread_mutex_destroy" returns i32
#endif
#endif
/// Provide the cond init operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _condInit(condition as ptr, attribute as ptr) from "libc.so.1" symbol "pthread_cond_init" returns i32
#else
#if TARGET_OS == "macos"
extern function _condInit(condition as ptr, attribute as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_cond_init" returns i32
#else
extern function _condInit(condition as ptr, attribute as ptr) from "libc.so.6" symbol "pthread_cond_init" returns i32
#endif
#endif
/// @internal
#if TARGET_OS == "minux"
extern function _condAttrInit(attribute as ptr) from "libc.so.1" symbol "pthread_condattr_init" returns i32
#else
#if TARGET_OS == "macos"
extern function _condAttrInit(attribute as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_condattr_init" returns i32
#else
extern function _condAttrInit(attribute as ptr) from "libc.so.6" symbol "pthread_condattr_init" returns i32
#endif
#endif
/// @internal
#if TARGET_OS == "minux"
extern function _condAttrSetClock(attribute as ptr, clockId as int) from "libc.so.1" symbol "pthread_condattr_setclock" returns i32
#else
#if TARGET_OS == "macos"
// Darwin uses pthread_cond_timedwait_relative_np; no setclock import.
#else
extern function _condAttrSetClock(attribute as ptr, clockId as int) from "libc.so.6" symbol "pthread_condattr_setclock" returns i32
#endif
#endif
/// @internal
#if TARGET_OS == "minux"
extern function _condAttrDestroy(attribute as ptr) from "libc.so.1" symbol "pthread_condattr_destroy" returns i32
#else
#if TARGET_OS == "macos"
extern function _condAttrDestroy(attribute as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_condattr_destroy" returns i32
#else
extern function _condAttrDestroy(attribute as ptr) from "libc.so.6" symbol "pthread_condattr_destroy" returns i32
#endif
#endif
/// Provide the cond wait operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _condWait(condition as ptr, mutex as ptr) from "libc.so.1" symbol "pthread_cond_wait" returns i32
#else
#if TARGET_OS == "macos"
extern function _condWait(condition as ptr, mutex as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_cond_wait" returns i32
#else
extern function _condWait(condition as ptr, mutex as ptr) from "libc.so.6" symbol "pthread_cond_wait" returns i32
#endif
#endif
/// @internal
#if TARGET_OS == "minux"
extern function _condTimedWait(condition as ptr, mutex as ptr, deadline as ptr) from "libc.so.1" symbol "pthread_cond_timedwait" returns i32
#else
#if TARGET_OS == "macos"
// Darwin exposes relative monotonic waits instead of pthread_condattr_setclock.
extern function _condTimedWait(condition as ptr, mutex as ptr, deadline as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_cond_timedwait_relative_np" returns i32
#else
extern function _condTimedWait(condition as ptr, mutex as ptr, deadline as ptr) from "libc.so.6" symbol "pthread_cond_timedwait" returns i32
#endif
#endif
/// Provide the cond signal operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _condSignal(condition as ptr) from "libc.so.1" symbol "pthread_cond_signal" returns i32
#else
#if TARGET_OS == "macos"
extern function _condSignal(condition as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_cond_signal" returns i32
#else
extern function _condSignal(condition as ptr) from "libc.so.6" symbol "pthread_cond_signal" returns i32
#endif
#endif
/// Provide the cond broadcast operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _condBroadcast(condition as ptr) from "libc.so.1" symbol "pthread_cond_broadcast" returns i32
#else
#if TARGET_OS == "macos"
extern function _condBroadcast(condition as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_cond_broadcast" returns i32
#else
extern function _condBroadcast(condition as ptr) from "libc.so.6" symbol "pthread_cond_broadcast" returns i32
#endif
#endif
/// Provide the cond destroy operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _condDestroy(condition as ptr) from "libc.so.1" symbol "pthread_cond_destroy" returns i32
#else
#if TARGET_OS == "macos"
extern function _condDestroy(condition as ptr) from "/usr/lib/libSystem.B.dylib" symbol "pthread_cond_destroy" returns i32
#else
extern function _condDestroy(condition as ptr) from "libc.so.6" symbol "pthread_cond_destroy" returns i32
#endif
#endif
#if TARGET_OS != "macos"
/// Provide the sem init operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _semInit(semaphore as ptr, shared as int, value as u32) from "__minilang_minux_runtime" symbol "minux_sem_init" returns i32
#else
#if TARGET_OS == "macos"
extern function _semInit(semaphore as ptr, shared as int, value as u32) from "/usr/lib/libSystem.B.dylib" symbol "sem_init" returns i32
#else
extern function _semInit(semaphore as ptr, shared as int, value as u32) from "libc.so.6" symbol "sem_init" returns i32
#endif
#endif
/// Provide the sem wait operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _semWait(semaphore as ptr) from "__minilang_minux_runtime" symbol "minux_sem_wait" returns i32
#else
#if TARGET_OS == "macos"
extern function _semWait(semaphore as ptr) from "/usr/lib/libSystem.B.dylib" symbol "sem_wait" returns i32
#else
extern function _semWait(semaphore as ptr) from "libc.so.6" symbol "sem_wait" returns i32
#endif
#endif
/// Provide the sem try wait operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _semTryWait(semaphore as ptr) from "__minilang_minux_runtime" symbol "minux_sem_trywait" returns i32
#else
#if TARGET_OS == "macos"
extern function _semTryWait(semaphore as ptr) from "/usr/lib/libSystem.B.dylib" symbol "sem_trywait" returns i32
#else
extern function _semTryWait(semaphore as ptr) from "libc.so.6" symbol "sem_trywait" returns i32
#endif
#endif
/// Provide the sem post operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _semPost(semaphore as ptr) from "__minilang_minux_runtime" symbol "minux_sem_post" returns i32
#else
#if TARGET_OS == "macos"
extern function _semPost(semaphore as ptr) from "/usr/lib/libSystem.B.dylib" symbol "sem_post" returns i32
#else
extern function _semPost(semaphore as ptr) from "libc.so.6" symbol "sem_post" returns i32
#endif
#endif
/// Provide the sem get value operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _semGetValue(semaphore as ptr, value as ptr) from "__minilang_minux_runtime" symbol "minux_sem_getvalue" returns i32
#else
#if TARGET_OS == "macos"
extern function _semGetValue(semaphore as ptr, value as ptr) from "/usr/lib/libSystem.B.dylib" symbol "sem_getvalue" returns i32
#else
extern function _semGetValue(semaphore as ptr, value as ptr) from "libc.so.6" symbol "sem_getvalue" returns i32
#endif
#endif
/// Provide the sem destroy operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _semDestroy(semaphore as ptr) from "__minilang_minux_runtime" symbol "minux_sem_destroy" returns i32
#else
#if TARGET_OS == "macos"
extern function _semDestroy(semaphore as ptr) from "/usr/lib/libSystem.B.dylib" symbol "sem_destroy" returns i32
#else
extern function _semDestroy(semaphore as ptr) from "libc.so.6" symbol "sem_destroy" returns i32
#endif
#endif
#endif
/// Provide the sleep micros operation for this standard-library module.
/// @internal
#if TARGET_OS == "minux"
extern function _sleepMicros(microseconds as u32) from "libc.so.1" symbol "usleep" returns i32
#else
#if TARGET_OS == "macos"
extern function _sleepMicros(microseconds as u32) from "/usr/lib/libSystem.B.dylib" symbol "usleep" returns i32
#else
extern function _sleepMicros(microseconds as u32) from "libc.so.6" symbol "usleep" returns i32
#endif
#endif

/// Write a nonnegative 64-bit timespec field in native little-endian order.
/// @internal
function _putTimespecField(buffer, offset, value)
#if TARGET_OS == "macos"
  i = 0
  while i < 8
    buffer[offset + i] = (value >> (i * 8)) & 255
    i = i + 1
  end while
#else
  upperOffset = offset + 4
  asm unsafe x64(inout buffer as bytes, in offset as int, in upperOffset as int, in value as int, scratch upper as int)
    mov dword [buffer.data + offset], value
    mov upper, value
    shr upper, 32
    mov dword [buffer.data + upperOffset], upper
  end asm
#endif
end function

/// Creates new recursive mutex.
/// @internal
function _newRecursiveMutex()
  mutex = bytes(PTHREAD_MUTEX_SIZE, 0)
  attribute = bytes(PTHREAD_MUTEXATTR_SIZE, 0)
  if _mutexAttrInit(nativeBytesPtr(attribute)) != 0 then return end if
  if _mutexAttrSetType(nativeBytesPtr(attribute), PTHREAD_MUTEX_RECURSIVE) != 0 then
    _mutexAttrDestroy(nativeBytesPtr(attribute))
    return
  end if
  result = _mutexInit(nativeBytesPtr(mutex), nativeBytesPtr(attribute))
  _mutexAttrDestroy(nativeBytesPtr(attribute))
  if result != 0 then return end if
  return mutex
end function

/// Provide the acquire for operation for this standard-library module.
/// @internal
function _acquireFor(mutex, milliseconds)
  deadline = time.ticks() + milliseconds
  while true
    if _mutexTryLock(nativeBytesPtr(mutex)) == 0 then return true end if
    if time.ticks() >= deadline then return false end if
    _sleepMicros(1000)
  end while
end function

/// POSIX recursive mutex with the same public contract as the Win32 Lock.
struct Lock
  /// Handle associated with `Lock`.
  handle
  /// Closed associated with `Lock`.
  closed

  /// Allocate and initialize stable native mutex storage.
  static function new()
    mutex = _newRecursiveMutex()
    if typeof(mutex) != "bytes" then return error(1600, "could not create native lock") end if
    return Lock(mutex, false)
  end function

  /// Block until the current thread owns the recursive mutex.
  function acquire()
    if this.closed then return false end if
    return _mutexLock(nativeBytesPtr(this.handle)) == 0
  end function

  /// Poll for ownership until the requested timeout expires.
  /// @param milliseconds Maximum duration in milliseconds.
  function acquireFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then return false end if
    return _acquireFor(this.handle, milliseconds)
  end function

  /// Attempt immediate acquisition without blocking.
  function tryAcquire() return this.acquireFor(0) end function

  /// Release one acquisition held by the current thread.
  function release()
    if this.closed then return false end if
    return _mutexUnlock(nativeBytesPtr(this.handle)) == 0
  end function

  /// Reports whether this POSIX lock has been closed.
  function isClosed() return this.closed end function

  /// Destroy native storage after all users have stopped accessing the lock.
  function close()
    if this.closed then return false end if
    ok = _mutexDestroy(nativeBytesPtr(this.handle)) == 0
    if ok then
      this.closed = true
      this.handle = void
    end if
    return ok
  end function

  /// Provide acquire behavior for this standard-library module.
  function Acquire() return this.acquire() end function
  /// Provide acquire for behavior for this standard-library module.
  /// @param milliseconds Maximum duration in milliseconds.
  function AcquireFor(milliseconds) return this.acquireFor(milliseconds) end function
  /// Provide try acquire behavior for this standard-library module.
  function TryAcquire() return this.tryAcquire() end function
  /// Releases or resets release.
  function Release() return this.release() end function
  /// Exposes the POSIX lock closed state through a PascalCase alias.
  function IsClosed() return this.isClosed() end function
end struct

#if TARGET_OS == "macos"
/// Darwin counting semaphore built from a mutex and condition variable.
/// Unnamed POSIX sem_init is unavailable on macOS. Count changes and wakeups
/// share one mutex, so releases cannot lose permits or exceed maximumCount.
struct Semaphore
  handle
  countGuard
  countValue
  maximumCount
  closed

  static function new(initialCount, maximumCount)
    if typeof(initialCount) != "int" or typeof(maximumCount) != "int" then return error(1601, "semaphore counts must be integers") end if
    if initialCount < 0 or maximumCount <= 0 or initialCount > maximumCount or maximumCount > MAX_NATIVE_SEMAPHORE_COUNT then return error(1601, "invalid semaphore counts") end if
    guard = _newRecursiveMutex()
    if typeof(guard) != "bytes" then return error(1601, "could not create semaphore guard") end if
    condition = bytes(PTHREAD_COND_SIZE, 0)
    if _condInit(nativeBytesPtr(condition), 0) != 0 then
      _mutexDestroy(nativeBytesPtr(guard))
      return error(1601, "could not create semaphore condition")
    end if
    return Semaphore(condition, guard, initialCount, maximumCount, false)
  end function

  function acquire()
    if this.closed then return false end if
    if _mutexLock(nativeBytesPtr(this.countGuard)) != 0 then return false end if
    while this.countValue == 0
      if _condWait(nativeBytesPtr(this.handle), nativeBytesPtr(this.countGuard)) != 0 then
        _mutexUnlock(nativeBytesPtr(this.countGuard))
        return false
      end if
    end while
    this.countValue = this.countValue - 1
    _mutexUnlock(nativeBytesPtr(this.countGuard))
    return true
  end function

  function acquireFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then return false end if
    deadline = time.ticks() + milliseconds
    relative = bytes(16, 0)
    if _mutexLock(nativeBytesPtr(this.countGuard)) != 0 then return false end if
    while this.countValue == 0
      remaining = deadline - time.ticks()
      if remaining <= 0 then _mutexUnlock(nativeBytesPtr(this.countGuard)); return false end if
      _putTimespecField(relative, 0, remaining div 1000)
      _putTimespecField(relative, 8, (remaining % 1000) * 1000000)
      result = _condTimedWait(nativeBytesPtr(this.handle), nativeBytesPtr(this.countGuard), nativeBytesPtr(relative))
      if result != 0 and result != 60 then _mutexUnlock(nativeBytesPtr(this.countGuard)); return false end if
    end while
    this.countValue = this.countValue - 1
    _mutexUnlock(nativeBytesPtr(this.countGuard))
    return true
  end function

  function tryAcquire() return this.acquireFor(0) end function
  function release() return this.releaseMany(1) end function

  function releaseMany(count)
    if this.closed or typeof(count) != "int" or count <= 0 or count > this.maximumCount then return false end if
    if _mutexLock(nativeBytesPtr(this.countGuard)) != 0 then return false end if
    if this.countValue > this.maximumCount - count then
      _mutexUnlock(nativeBytesPtr(this.countGuard))
      return false
    end if
    this.countValue = this.countValue + count
    result = _condBroadcast(nativeBytesPtr(this.handle))
    _mutexUnlock(nativeBytesPtr(this.countGuard))
    return result == 0
  end function

  function isClosed() return this.closed end function

  /// As with the other targets, close only after every user/waiter has stopped.
  function close()
    if this.closed then return false end if
    if _condDestroy(nativeBytesPtr(this.handle)) != 0 then return false end if
    if _mutexDestroy(nativeBytesPtr(this.countGuard)) != 0 then return false end if
    this.closed = true
    this.handle = void
    this.countGuard = void
    this.countValue = 0
    return true
  end function

  function Acquire() return this.acquire() end function
  function AcquireFor(milliseconds) return this.acquireFor(milliseconds) end function
  function TryAcquire() return this.tryAcquire() end function
  function Release() return this.release() end function
  function ReleaseMany(count) return this.releaseMany(count) end function
  function IsClosed() return this.isClosed() end function
end struct
#else
/// POSIX counting semaphore. Releases are serialized and inspect the native count while holding the release guard, so an acquire cannot leave stale bookkeeping that spuriously rejects a valid handoff.
struct Semaphore
  /// Handle associated with `Semaphore`.
  handle
  /// Count guard associated with `Semaphore`.
  countGuard
  /// Count value associated with `Semaphore`.
  countValue
  /// Maximum count associated with `Semaphore`.
  maximumCount
  /// Closed associated with `Semaphore`.
  closed

  /// Create a semaphore with validated initial and maximum permit counts.
  /// @param initialCount Value supplied for `initialCount`.
  /// @param maximumCount Value supplied for `maximumCount`.
  static function new(initialCount, maximumCount)
    if typeof(initialCount) != "int" or typeof(maximumCount) != "int" then return error(1601, "semaphore counts must be integers") end if
    if initialCount < 0 or maximumCount <= 0 or initialCount > maximumCount or maximumCount > MAX_NATIVE_SEMAPHORE_COUNT then return error(1601, "invalid semaphore counts") end if
    semaphore = bytes(SEMAPHORE_SIZE, 0)
    guard = _newRecursiveMutex()
    if typeof(guard) != "bytes" then return error(1601, "could not create semaphore guard") end if
    if _semInit(nativeBytesPtr(semaphore), 0, initialCount) != 0 then
      _mutexDestroy(nativeBytesPtr(guard))
      return error(1601, "could not create native semaphore")
    end if
    return Semaphore(semaphore, guard, bytes(4, 0), maximumCount, false)
  end function

  /// Block until one permit can be consumed.
  function acquire()
    if this.closed then return false end if
    result = _semWait(nativeBytesPtr(this.handle))
    return result == 0
  end function

  /// Poll for one permit until the requested timeout expires.
  /// @param milliseconds Maximum duration in milliseconds.
  function acquireFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then return false end if
    deadline = time.ticks() + milliseconds
    while true
      if _semTryWait(nativeBytesPtr(this.handle)) == 0 then
        return true
      end if
      if time.ticks() >= deadline then return false end if
      _sleepMicros(1000)
    end while
  end function

  /// Provide try acquire behavior for this standard-library module.
  function tryAcquire() return this.acquireFor(0) end function
  /// Releases or resets release.
  function release() return this.releaseMany(1) end function

  /// Validate and return multiple permits without exceeding the maximum.
  /// @param count Number of items to process.
  function releaseMany(count)
    if this.closed or typeof(count) != "int" or count <= 0 or count > this.maximumCount then return false end if
    _mutexLock(nativeBytesPtr(this.countGuard))
    if _semGetValue(nativeBytesPtr(this.handle), nativeBytesPtr(this.countValue)) != 0 then
      _mutexUnlock(nativeBytesPtr(this.countGuard))
      return false
    end if
    nativeCount = this.countValue[0] | (this.countValue[1] << 8) | (this.countValue[2] << 16) | (this.countValue[3] << 24)
    if nativeCount + count > this.maximumCount then
      _mutexUnlock(nativeBytesPtr(this.countGuard))
      return false
    end if
    i = 0
    while i < count
      if _semPost(nativeBytesPtr(this.handle)) != 0 then
        _mutexUnlock(nativeBytesPtr(this.countGuard))
        return false
      end if
      i = i + 1
    end while
    _mutexUnlock(nativeBytesPtr(this.countGuard))
    return true
  end function

  /// Reports whether this POSIX semaphore has been closed.
  function isClosed() return this.closed end function

  /// Destroy both native primitives after all users have stopped accessing them.
  function close()
    if this.closed then return false end if
    ok = _semDestroy(nativeBytesPtr(this.handle)) == 0
    if ok then ok = _mutexDestroy(nativeBytesPtr(this.countGuard)) == 0 end if
    if ok then
      this.closed = true
      this.handle = void
      this.countGuard = void
      this.countValue = void
    end if
    return ok
  end function

  /// Provide acquire behavior for this standard-library module.
  function Acquire() return this.acquire() end function
  /// Provide acquire for behavior for this standard-library module.
  /// @param milliseconds Maximum duration in milliseconds.
  function AcquireFor(milliseconds) return this.acquireFor(milliseconds) end function
  /// Provide try acquire behavior for this standard-library module.
  function TryAcquire() return this.tryAcquire() end function
  /// Releases or resets release.
  function Release() return this.release() end function
  /// Releases or resets release many.
  /// @param count Number of items to process.
  function ReleaseMany(count) return this.releaseMany(count) end function
  /// Exposes the POSIX semaphore closed state through a PascalCase alias.
  function IsClosed() return this.isClosed() end function
end struct

#endif

/// POSIX condition-variable implementation of manual- and auto-reset events.
struct Event
  /// Mutex associated with `Event`.
  mutex
  /// Condition associated with `Event`.
  condition
  /// Manual reset associated with `Event`.
  manualReset
  /// Signaled associated with `Event`.
  signaled
  /// Closed associated with `Event`.
  closed

  /// Allocate stable mutex/condition storage and set the initial signal state.
  /// @param manualReset Value supplied for `manualReset`.
  /// @param initialState Value supplied for `initialState`.
  static function new(manualReset, initialState)
    if typeof(manualReset) != "bool" or typeof(initialState) != "bool" then return error(1602, "event flags must be booleans") end if
    mutex = _newRecursiveMutex()
    condition = bytes(PTHREAD_COND_SIZE, 0)
    if typeof(mutex) != "bytes" then return error(1602, "could not create native event") end if
    attribute = bytes(PTHREAD_CONDATTR_SIZE, 0)
    if _condAttrInit(nativeBytesPtr(attribute)) != 0 then
      _mutexDestroy(nativeBytesPtr(mutex))
      return error(1602, "could not create condition attributes")
    end if
#if TARGET_OS != "minux" and TARGET_OS != "macos"
    if _condAttrSetClock(nativeBytesPtr(attribute), CLOCK_MONOTONIC) != 0 then
      _condAttrDestroy(nativeBytesPtr(attribute))
      _mutexDestroy(nativeBytesPtr(mutex))
      return error(1602, "could not select monotonic event clock")
    end if
#endif
    initialized = _condInit(nativeBytesPtr(condition), nativeBytesPtr(attribute)) == 0
    _condAttrDestroy(nativeBytesPtr(attribute))
    if not initialized then
      _mutexDestroy(nativeBytesPtr(mutex))
      return error(1602, "could not create native event")
    end if
    return Event(mutex, condition, manualReset, initialState, false)
  end function

  /// Wait indefinitely, consuming an auto-reset signal exactly once.
  function wait()
    if this.closed then return false end if
    _mutexLock(nativeBytesPtr(this.mutex))
    while not this.signaled
      if _condWait(nativeBytesPtr(this.condition), nativeBytesPtr(this.mutex)) != 0 then
        _mutexUnlock(nativeBytesPtr(this.mutex))
        return false
      end if
    end while
    if not this.manualReset then this.signaled = false end if
    _mutexUnlock(nativeBytesPtr(this.mutex))
    return true
  end function

  /// Block on the monotonic condition until signaled or the deadline expires.
  /// @param milliseconds Maximum duration in milliseconds.
  function waitFor(milliseconds)
    if this.closed or typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then return false end if
#if TARGET_OS == "minux"
    // MinUX pthread conditions use realtime only. Poll the atomic signal state
    // under its mutex against a monotonic deadline, preserving timeout semantics.
    deadline = time.ticks() + milliseconds
    while true
      if this.tryWait() then return true end if
      if time.ticks() >= deadline then return false end if
      _sleepMicros(1000)
    end while
#elif TARGET_OS == "macos"
    deadline = time.ticks() + milliseconds
    relative = bytes(16, 0)
    _mutexLock(nativeBytesPtr(this.mutex))
    while not this.signaled
      remaining = deadline - time.ticks()
      if remaining <= 0 then _mutexUnlock(nativeBytesPtr(this.mutex)); return false end if
      _putTimespecField(relative, 0, remaining div 1000)
      _putTimespecField(relative, 8, (remaining % 1000) * 1000000)
      result = _condTimedWait(nativeBytesPtr(this.condition), nativeBytesPtr(this.mutex), nativeBytesPtr(relative))
      // Darwin ETIMEDOUT is 60. Recheck signaled under the mutex: an event
      // racing the timeout can already have made the predicate true.
      if result != 0 and result != 60 then _mutexUnlock(nativeBytesPtr(this.mutex)); return false end if
    end while
    if not this.manualReset then this.signaled = false end if
    _mutexUnlock(nativeBytesPtr(this.mutex))
    return true
#else
    deadline = time.ticks() + milliseconds
    seconds = (deadline - (deadline % 1000)) / 1000
    nanoseconds = (deadline % 1000) * 1000000
    absolute = bytes(16, 0)
    _putTimespecField(absolute, 0, seconds)
    _putTimespecField(absolute, 8, nanoseconds)
    _mutexLock(nativeBytesPtr(this.mutex))
    while not this.signaled
      result = _condTimedWait(nativeBytesPtr(this.condition), nativeBytesPtr(this.mutex), nativeBytesPtr(absolute))
      if result != 0 then
        _mutexUnlock(nativeBytesPtr(this.mutex))
        return false
      end if
    end while
    if not this.manualReset then this.signaled = false end if
    _mutexUnlock(nativeBytesPtr(this.mutex))
    return true
#endif
  end function

  /// Test the signal state without allocating a timed-wait buffer.
  function tryWait()
    if this.closed then return false end if
    _mutexLock(nativeBytesPtr(this.mutex))
    ready = this.signaled
    if ready and not this.manualReset then this.signaled = false end if
    _mutexUnlock(nativeBytesPtr(this.mutex))
    return ready
  end function

  /// Updates set.
  function set()
    if this.closed then return false end if
    _mutexLock(nativeBytesPtr(this.mutex))
    this.signaled = true
    result = 0
    if this.manualReset then
      result = _condBroadcast(nativeBytesPtr(this.condition))
    else
      result = _condSignal(nativeBytesPtr(this.condition))
    end if
    _mutexUnlock(nativeBytesPtr(this.mutex))
    return result == 0
  end function

  /// Releases or resets reset.
  function reset()
    if this.closed then return false end if
    _mutexLock(nativeBytesPtr(this.mutex))
    this.signaled = false
    _mutexUnlock(nativeBytesPtr(this.mutex))
    return true
  end function

  /// Reports whether this POSIX event has been closed.
  function isClosed() return this.closed end function

  /// Closes this POSIX event after all waiters have stopped.
  function close()
    if this.closed then return false end if
    ok = _condDestroy(nativeBytesPtr(this.condition)) == 0
    if ok then ok = _mutexDestroy(nativeBytesPtr(this.mutex)) == 0 end if
    if ok then
      this.closed = true
      this.mutex = void
      this.condition = void
    end if
    return ok
  end function

  /// Exposes the POSIX event wait through a PascalCase alias.
  function Wait() return this.wait() end function
  /// Exposes the POSIX event timed wait through a PascalCase alias.
  /// @param milliseconds Maximum duration in milliseconds.
  function WaitFor(milliseconds) return this.waitFor(milliseconds) end function
  /// Provide try wait behavior for this standard-library module.
  function TryWait() return this.tryWait() end function
  /// Updates set.
  function Set() return this.set() end function
  /// Releases or resets reset.
  function Reset() return this.reset() end function
  /// Exposes the POSIX event closed state through a PascalCase alias.
  function IsClosed() return this.isClosed() end function
end struct
#endif
