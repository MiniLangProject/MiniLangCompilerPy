/*
   Copyright 2026 Nils Kopal
   Licensed under the Apache License, Version 2.0.
*/

//! Provides the std concurrent thread_pool package.

package std.concurrent.thread_pool

import std.threading as threading

// Managed worker pool with optional queue backpressure. Jobs, callbacks and
// results stay in the process-wide GC heap; the native workers only own stacks.

/// Job states are stable strings so callers can persist and compare them.
const JOB_QUEUED = "Queued"
/// Track the job running value used by this standard-library module.
const JOB_RUNNING = "Running"
/// Track the job completed value used by this standard-library module.
const JOB_COMPLETED = "Completed"
/// Track the job failed value used by this standard-library module.
const JOB_FAILED = "Failed"
/// Track the job cancelled value used by this standard-library module.
const JOB_CANCELLED = "Cancelled"

/// Track the max workers value used by this standard-library module.
const MAX_WORKERS = 256
/// Track the signal maximum value used by this standard-library module.
const SIGNAL_MAXIMUM = 0x7FFFFFFF
/// Track the max portable timeout ms value used by this standard-library module.
const MAX_PORTABLE_TIMEOUT_MS = 0x7FFFFFFF

// Observer operations and disposal take the same outer guard before touching
// the job's native mutex. The outer guards stay valid after any one job closes.
const _WATCH_GUARD_COUNT = 32

/// Allocate the fixed set of locks that guard observer registration and disposal.
/// @internal
function _newWatchGuards()
  guards = array(_WATCH_GUARD_COUNT)
  for i = 0 to _WATCH_GUARD_COUNT - 1
    guards[i] = threading.Lock.new()
  end for
  return guards
end function

_watchGuards = _newWatchGuards()

/// Map one job to the guard lock protecting its observer registrations.
/// @internal
function _watchGuard(job)
  identity = nativeRawValue(job)
  return _watchGuards[((identity >> 4) ^ (identity >> 12)) & (_WATCH_GUARD_COUNT - 1)]
end function

/// A stable registration in the job's circular list, protected by its guard.
/// @internal
struct _JobListener
  job
  event
  previous
  next
end struct

/// Handle for one submitted callback and its eventual result.
struct ThreadPoolJob
  /// Guard associated with `ThreadPoolJob`.
  guard
  /// Done associated with `ThreadPoolJob`.
  done
  /// Callback associated with `ThreadPoolJob`.
  callback
  /// Backing data owned by `ThreadPoolJob`.
  data
  /// Status associated with `ThreadPoolJob`.
  status
  /// Result associated with `ThreadPoolJob`.
  result
  /// Closed associated with `ThreadPoolJob`.
  closed
  /// First active completion registration, or void if there are none.
  /// @internal
  listeners

  /// Create a queued job owned by the pool until it reaches a terminal state.
  /// @param callback Value supplied for `callback`.
  /// @param data Data to process.
  static function new(callback, data)
    guard = threading.Lock.new()
    done = threading.Event.new(true, false)
    return ThreadPoolJob(
      guard,
      done,
      callback,
      data,
      JOB_QUEUED,
      void,
      false,
      void
    )
  end function

  /// Register a completion event and return its stable removal token.
  /// @internal
  function _watch(event)
    synchronized(_watchGuard(this))
      if this.closed then event.set(); return end if
      if not this.guard.acquire() then return end if
      terminal = this.status == JOB_COMPLETED or this.status == JOB_FAILED or this.status == JOB_CANCELLED
      if terminal then
        event.set()
        this.guard.release()
        return
      end if
      first = this.listeners
      listener = _JobListener(this, event, void, void)
      if first is _JobListener then
        tail = first.previous
        tail.next = listener
        first.previous = listener
        listener.previous = tail
        listener.next = first
      else
        listener.previous = listener
        listener.next = listener
        this.listeners = listener
      end if
      this.guard.release()
      return listener
    end synchronized
  end function

  /// Remove one event before its owner closes the native handle.
  /// @internal
  function _unwatch(listener)
    if listener is not _JobListener then return true end if
    synchronized(_watchGuard(this))
      if this.closed then return true end if
      if not this.guard.acquire() then return false end if
      if listener.job == this then
        previous = listener.previous
        next = listener.next
        if next == listener then
          this.listeners = void
        else
          previous.next = next
          next.previous = previous
          if this.listeners == listener then this.listeners = next end if
        end if
        listener.job = void
        listener.event = void
        listener.previous = void
        listener.next = void
      end if
      this.guard.release()
      return true
    end synchronized
  end function

  /// Poll completion while keeping the native mutex alive for the observer.
  /// @internal
  function _watchReady()
    synchronized(_watchGuard(this))
      if this.closed then return true end if
      return this.isDone()
    end synchronized
  end function

  /// Publish completion to every currently registered observer under guard.
  /// @internal
  function _signalCompletionLocked()
    this.done.set()
    first = this.listeners
    this.listeners = void
    listener = first
    while listener is _JobListener
      listener.event.set()
      next = listener.next
      listener.job = void
      listener.event = void
      listener.previous = void
      listener.next = void
      if next == first then break end if
      listener = next
    end while
  end function

  /// Atomically claim a queued job for exactly one worker.
  /// @internal
  function _begin()
    if not this.guard.acquire() then return false end if
    ok = false
    if not this.closed and this.status == JOB_QUEUED then
      this.status = JOB_RUNNING
      ok = true
    end if
    this.guard.release()
    return ok
  end function

  /// Run the callback and publish either its value or captured error.
  /// @internal
  function _execute()
    callback = this.callback
    data = this.data
    value = try(callback(data))
    if not this.guard.acquire() then return false end if
    if this.closed or this.status != JOB_RUNNING then
      this.guard.release()
      return false
    end if
    this.result = value
    if typeof(value) == "error" then
      this.status = JOB_FAILED
    else
      this.status = JOB_COMPLETED
    end if
    this.callback = void
    this.data = void
    this._signalCompletionLocked()
    this.guard.release()
    return true
  end function

  /// Cancel a job only while it is still queued.
  function cancel()
    if not this.guard.acquire() then return false end if
    if this.closed or this.status != JOB_QUEUED then
      this.guard.release()
      return false
    end if
    this.status = JOB_CANCELLED
    this.callback = void
    this.data = void
    this._signalCompletionLocked()
    this.guard.release()
    return true
  end function

  /// Wait indefinitely for a terminal job state.
  function wait()
    if this.closed then return false end if
    return this.done.wait()
  end function

  /// Wait up to the requested number of milliseconds.
  /// @param milliseconds Maximum duration in milliseconds.
  function waitFor(milliseconds)
    if this.closed then return false end if
    return this.done.waitFor(milliseconds)
  end function

  /// Return a stable JOB_* status snapshot under the job lock.
  function getStatus()
    if not this.guard.acquire() then return JOB_FAILED end if
    value = this.status
    this.guard.release()
    return value
  end function

  /// Return the callback result; failures are represented as error values.
  function getResult()
    if not this.guard.acquire() then return end if
    value = this.result
    this.guard.release()
    return value
  end function

  /// Report whether the job reached any terminal state.
  function isDone()
    value = this.getStatus()
    return value == JOB_COMPLETED or value == JOB_FAILED or value == JOB_CANCELLED
  end function

  /// Report whether cancellation won before execution started.
  function isCancelled()
    return this.getStatus() == JOB_CANCELLED
  end function

  /// Release synchronization handles after the job has finished.
  function close()
    synchronized(_watchGuard(this))
      if this.closed or not this.guard.acquire() then return false end if
      terminal = this.status == JOB_COMPLETED or this.status == JOB_FAILED or this.status == JOB_CANCELLED
      if not terminal then
        this.guard.release()
        return false
      end if
      this.closed = true
      this.callback = void
      this.data = void
      this.result = void
      this.guard.release()
      doneOk = this.done.close()
      guardOk = this.guard.close()
      return doneOk and guardOk
    end synchronized
  end function

  /// PascalCase aliases mirror the native Thread API naming style.
  function Cancel() return this.cancel() end function
  /// Provide wait behavior for this standard-library module.
  function Wait() return this.wait() end function
  /// Provide wait for behavior for this standard-library module.
  /// @param milliseconds Maximum duration in milliseconds.
  function WaitFor(milliseconds) return this.waitFor(milliseconds) end function
  /// Returns get status.
  function GetStatus() return this.getStatus() end function
  /// Returns get result.
  function GetResult() return this.getResult() end function
  /// Reports whether is done.
  function IsDone() return this.isDone() end function
  /// Reports whether is cancelled.
  function IsCancelled() return this.isCancelled() end function
  /// Provide dispose behavior for this standard-library module.
  function Dispose() return this.close() end function
end struct

/// Workers exit only after shutdown was requested and the queue is drained.
/// @internal
function _poolIsStopping(pool)
  if not pool.guard.acquire() then return true end if
  value = pool.stopping and pool.queuedCount == 0
  pool.guard.release()
  return value
end function

/// Grow the locked circular queue geometrically. Submitting N queued jobs now performs O(N) total copying instead of copying the complete queue per job.
/// @internal
function _poolEnsureQueueSpaceLocked(pool)
  if pool.queuedCount < len(pool.queue) then return true end if
  newCapacity = len(pool.queue) * 2
  if newCapacity < 64 then newCapacity = 64 end if
  if pool.queueCapacity > 0 and newCapacity > pool.queueCapacity then newCapacity = pool.queueCapacity end if
  if newCapacity <= pool.queuedCount then return false end if
  grown = array(newCapacity, 0)
  if pool.queuedCount > 0 then
    oldLength = len(pool.queue)
    first = oldLength - pool.queueHead
    if first > pool.queuedCount then first = pool.queuedCount end if
    copyArray(grown, 0, pool.queue, pool.queueHead, first)
    if first < pool.queuedCount then copyArray(grown, first, pool.queue, 0, pool.queuedCount - first) end if
  end if
  pool.queue = grown
  pool.queueHead = 0
  pool.queueTail = pool.queuedCount
  return true
end function

/// Remove and return one queued job while preserving FIFO order.
/// @internal
function _poolTake(pool)
  if not pool.guard.acquire() then return end if
  job = void
  if pool.queuedCount > 0 then
    job = pool.queue[pool.queueHead]
    pool.queue[pool.queueHead] = 0
    pool.queueHead = (pool.queueHead + 1) % len(pool.queue)
    pool.queuedCount = pool.queuedCount - 1
    if pool.queuedCount == 0 then
      pool.queueHead = 0
      pool.queueTail = 0
    end if
  end if
  pool.guard.release()
  return job
end function

/// Native worker entrypoint shared by all threads in a pool.
/// @internal
function _threadPoolWorker(pool)
  while true
    if not pool.signal.acquire() then return end if
    job = _poolTake(pool)
    if typeof(job) == "void" then
      if _poolIsStopping(pool) then return end if
    else
      if job._begin() then
        job._execute()
      end if
    end if
    // An idle worker must not retain the previous job/result while waiting
    // for the next semaphore token. The submitter owns completed job handles.
    job = void
  end while
end function

/// Fixed-size worker set backed by an optionally bounded FIFO queue.
struct ThreadPool
  /// Guard associated with `ThreadPool`.
  guard
  /// Signal associated with `ThreadPool`.
  signal
  /// Workers associated with `ThreadPool`.
  workers
  /// Queue associated with `ThreadPool`.
  queue
  /// Queue head associated with `ThreadPool`.
  queueHead
  /// Queue tail associated with `ThreadPool`.
  queueTail
  /// Queued count associated with `ThreadPool`.
  queuedCount
  /// Queue capacity associated with `ThreadPool`.
  queueCapacity
  /// Accepting associated with `ThreadPool`.
  accepting
  /// Stopping associated with `ThreadPool`.
  stopping
  /// Stopped associated with `ThreadPool`.
  stopped
  /// Closed associated with `ThreadPool`.
  closed

  /// Create an unbounded pool with workerCount native workers.
  /// @param workerCount Value supplied for `workerCount`.
  static function new(workerCount)
    return ThreadPool.withQueueCapacity(workerCount, 0)
  end function

  /// Create a pool whose zero capacity means an unbounded pending queue.
  /// @param workerCount Value supplied for `workerCount`.
  /// @param queueCapacity Value supplied for `queueCapacity`.
  static function withQueueCapacity(workerCount, queueCapacity)
    if typeof(workerCount) != "int" or workerCount <= 0 or workerCount > MAX_WORKERS then
      return error(1630, "thread-pool worker count must be between 1 and 256")
    end if
    if typeof(queueCapacity) != "int" or queueCapacity < 0 then
      return error(1630, "thread-pool queue capacity must be a non-negative integer")
    end if

    pool = ThreadPool(
      threading.Lock.new(),
      threading.Semaphore.new(0, SIGNAL_MAXIMUM),
      [],
      [],
      0,
      0,
      0,
      queueCapacity,
      true,
      false,
      false,
      false
    )

    i = 0
    while i < workerCount
      worker = Thread(_threadPoolWorker, "thread-pool-" + i)
      pool.workers = pool.workers + [worker]
      if not worker.Start(pool) then
        pool.accepting = false
        pool.stopping = true
        pool.signal.releaseMany(len(pool.workers))
        j = 0
        while j < len(pool.workers)
          pool.workers[j].Join(5000)
          pool.workers[j].Close()
          j = j + 1
        end while
        pool.signal.close()
        pool.guard.close()
        return error(1630, "could not start a thread-pool worker")
      end if
      i = i + 1
    end while
    return pool
  end function

  /// Queue a callback and return its job handle, or void when rejected.
  /// @param callback Value supplied for `callback`.
  /// @param data Data to process.
  function submit(callback, data)
    job = ThreadPoolJob.new(callback, data)
    if not this.guard.acquire() then return end if
    if this.closed or not this.accepting then
      this.guard.release()
      job.cancel()
      job.close()
      return
    end if
    if this.queueCapacity > 0 and this.queuedCount >= this.queueCapacity then
      this.guard.release()
      job.cancel()
      job.close()
      return
    end if
    if not _poolEnsureQueueSpaceLocked(this) then
      this.guard.release()
      job.cancel()
      job.close()
      return
    end if
    this.queue[this.queueTail] = job
    this.queueTail = (this.queueTail + 1) % len(this.queue)
    this.queuedCount = this.queuedCount + 1
    this.guard.release()
    if not this.signal.release() then
      job.cancel()
      return
    end if
    return job
  end function

  /// Return the number of jobs that have not yet been claimed by workers.
  function pendingCount()
    if not this.guard.acquire() then return 0 end if
    value = this.queuedCount
    this.guard.release()
    return value
  end function

  /// Return the fixed number of native workers created with this pool.
  function workerCount()
    return len(this.workers)
  end function

  /// Report whether the pool has stopped accepting new jobs.
  function isShutdown()
    if not this.guard.acquire() then return true end if
    value = not this.accepting
    this.guard.release()
    return value
  end function

  /// Stop accepting jobs and drain the existing queue before worker exit.
  function shutdown()
    if not this.guard.acquire() then return false end if
    if this.closed or this.stopping then
      this.guard.release()
      return false
    end if
    this.accepting = false
    this.stopping = true
    count = len(this.workers)
    this.guard.release()
    return this.signal.releaseMany(count)
  end function

  /// Stop accepting jobs and cancel every job that is still queued.
  function stop()
    if not this.guard.acquire() then return false end if
    if this.closed or this.stopping then
      this.guard.release()
      return false
    end if
    this.accepting = false
    this.stopping = true
    remaining = this.queuedCount
    i = 0
    while i < remaining
      queueIndex = (this.queueHead + i) % len(this.queue)
      job = this.queue[queueIndex]
      if typeof(job) != "void" then job.cancel() end if
      this.queue[queueIndex] = 0
      i = i + 1
    end while
    this.queueHead = 0
    this.queueTail = 0
    this.queuedCount = 0
    count = len(this.workers)
    this.guard.release()
    return this.signal.releaseMany(count)
  end function

  /// Wait indefinitely for all workers after shutdown has begun.
  function join()
    if not this.isShutdown() then return false end if
    i = 0
    while i < len(this.workers)
      if not this.workers[i].Join() then return false end if
      i = i + 1
    end while
    if not this.guard.acquire() then return false end if
    this.stopped = true
    this.guard.release()
    return true
  end function

  /// Wait for each worker with the supplied per-worker timeout.
  /// @param milliseconds Maximum duration in milliseconds.
  function joinFor(milliseconds)
    if typeof(milliseconds) != "int" or milliseconds < 0 or milliseconds > MAX_PORTABLE_TIMEOUT_MS then return false end if
    if not this.isShutdown() then return false end if
    i = 0
    while i < len(this.workers)
      if not this.workers[i].Join(milliseconds) then return false end if
      i = i + 1
    end while
    if not this.guard.acquire() then return false end if
    this.stopped = true
    this.guard.release()
    return true
  end function

  /// Shut down, join and release all worker and synchronization handles.
  function close()
    if this.closed then return false end if
    if not this.isShutdown() then this.shutdown() end if
    if not this.join() then return false end if
    i = 0
    while i < len(this.workers)
      if not this.workers[i].Close() then return false end if
      i = i + 1
    end while
    this.workers = []
    this.queue = []
    this.closed = true
    signalOk = this.signal.close()
    guardOk = this.guard.close()
    return signalOk and guardOk
  end function

  /// PascalCase aliases provide the conventional pool API surface.
  /// @param callback Value supplied for `callback`.
  /// @param data Data to process.
  function Submit(callback, data) return this.submit(callback, data) end function
  /// Provide pending count behavior for this standard-library module.
  function PendingCount() return this.pendingCount() end function
  /// Provide worker count behavior for this standard-library module.
  function WorkerCount() return this.workerCount() end function
  /// Reports whether is shutdown.
  function IsShutdown() return this.isShutdown() end function
  /// Provide shutdown behavior for this standard-library module.
  function Shutdown() return this.shutdown() end function
  /// Provide shutdown now behavior for this standard-library module.
  function ShutdownNow() return this.stop() end function
  /// Provide await termination behavior for this standard-library module.
  function AwaitTermination() return this.join() end function
  /// Provide await termination for behavior for this standard-library module.
  /// @param milliseconds Maximum duration in milliseconds.
  function AwaitTerminationFor(milliseconds) return this.joinFor(milliseconds) end function
  /// Provide dispose behavior for this standard-library module.
  function Dispose() return this.close() end function
end struct
