// Compare result collection, listener registration, and ordinary job throughput.
import std.concurrent.thread_pool as pools
import std.test as tests
import std.threading as threading
import std.time as time

#if TARGET_OS == "windows"
extern function queryCounter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function queryFrequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32

function readCounter(buffer)
  value = 0
  for i = 0 to 7
    value = value | (buffer[i] << (8 * i))
  end for
  return value
end function
#endif

function now(buffer)
#if TARGET_OS == "windows"
  queryCounter(buffer)
  return readCounter(buffer)
#else
  return time.ticks()
#endif
end function

function noOp()
end function

function jobCallback(value)
  return value + 1
end function

function collectResults(count)
  suite = tests.Suite.new("benchmark")
  cases = array(count)
  for i = 0 to count - 1
    cases[i] = tests.TestCase.new("case " + i, noOp)
  end for
  suite.cases = cases
  options = tests.RunOptions.defaults()
  options.list_only = true
  return [suite, options]
end function

function run(args)
  mode = args[0]
  count = toNumber(args[1])
  if typeof(count) != "int" or count < 1 then return 2 end if
  clock = bytes(8, 0)
  frequency = 1000
#if TARGET_OS == "windows"
  queryFrequency(clock)
  frequency = readCounter(clock)
#endif

  elapsed = 0
  if mode == "results" then
    input = collectResults(count)
    start = now(clock)
    summary = tests.execute([input[0]], input[1])
    elapsed = now(clock) - start
    if summary.skipped != count or len(summary.results) != count or summary.results[count - 1].name != "case " + (count - 1) then return 3 end if
  else if mode == "listeners" or mode == "churn" then
    job = pools.ThreadPoolJob.new(jobCallback, 0)
    active = threading.Event.new(true, false)
    removed = threading.Event.new(true, false)
    job._watch(active)
    registrations = array(count)
    start = now(clock)
    for i = 0 to count - 1
      if mode == "listeners" then
        registrations[i] = job._watch(removed)
      else
        job._unwatch(job._watch(removed))
      end if
    end for
    if mode == "listeners" then
      for i = 0 to count - 1 job._unwatch(registrations[i]) end for
    end if
    if not job.Cancel() then return 4 end if
    elapsed = now(clock) - start
    if not active.tryWait() or removed.tryWait() or not job.Dispose() or not active.close() or not removed.close() then return 4 end if
  else if mode == "jobs" then
    pool = pools.ThreadPool.new(4)
    jobs = array(count)
    start = now(clock)
    for i = 0 to count - 1 jobs[i] = pool.Submit(jobCallback, i) end for
    for i = 0 to count - 1
      if not jobs[i].WaitFor(10000) or jobs[i].GetResult() != i + 1 or not jobs[i].Dispose() then return 5 end if
    end for
    elapsed = now(clock) - start
    if not pool.Dispose() then return 5 end if
  else
    return 2
  end if

  print mode + " count=" + count + " us=" + (elapsed * 1000000 div frequency)
  return 0
end function

function main(args)
  if len(args) != 2 then return 2 end if
  return run(args)
end function
