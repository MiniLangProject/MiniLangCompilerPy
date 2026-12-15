import std.ds.hashmap as hashmap
import std.ds.concurrent_hashmap as concurrentMap

#if TARGET_OS == "windows"
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32
#else
#if TARGET_OS == "minux"
extern function counter(clockId as i32, output as bytes) from "libc.so.1" symbol "clock_gettime" returns i32
#else
extern function counter(clockId as i32, output as bytes) from "libc.so.6" symbol "clock_gettime" returns i32
#endif
#endif

const BUCKETS = 1024
const LIVE = 640
const CHURN = 30000
const MISSES = 100000

function read64(buffer, offset)
  value = 0
  for i = 0 to 7
    value = value | (buffer[offset + i] << (8 * i))
  end for
  return value
end function

function ticks(buffer)
#if TARGET_OS == "windows"
  counter(buffer)
  return read64(buffer, 0)
#else
  counter(1, buffer)
  return read64(buffer, 0) * 1000000000 + read64(buffer, 8)
#endif
end function

function missingLookupTicks(map, timer)
  start = ticks(timer)
  for i = 0 to MISSES - 1
    if map.has(-1 - (i & 127)) then return -1 end if
  end for
  return ticks(timer) - start
end function

// Measure an uncontended map, with a fixed live count throughout churn.
function measure(label, map, useIncrement, timer, hz)
  for i = 0 to LIVE - 1
    if not map.set(i, i) then return false end if
  end for
  freshMissTicks = missingLookupTicks(map, timer)

  start = ticks(timer)
  for i = LIVE to LIVE + CHURN - 1
    if not map.remove(i - LIVE) then return false end if
    if useIncrement then
      if map.increment(i, i) != i then return false end if
    else
      if not map.set(i, i) then return false end if
    end if
  end for
  churnTicks = ticks(timer) - start
  churnedMissTicks = missingLookupTicks(map, timer)

  if freshMissTicks < 0 or churnedMissTicks < 0 then return false end if
  if map.count() != LIVE or len(map.states) != BUCKETS then return false end if
  for i = CHURN to CHURN + LIVE - 1
    if map.get(i) != i then return false end if
  end for
  empty = BUCKETS - LIVE - map.tombstones
  print "HASHMAP_OCCUPIED case=" + label + " frequency=" + hz + " churn=" + CHURN + " misses=" + MISSES + " empty=" + empty + " fresh_miss_ticks=" + freshMissTicks + " churn_ticks=" + churnTicks + " churned_miss_ticks=" + churnedMissTicks
  return true
end function

function main(args)
  timer = bytes(16)
  hz = 1000000000
#if TARGET_OS == "windows"
  if frequency(timer) == 0 then return 1 end if
  hz = read64(timer, 0)
#endif

  if not measure("hashmap_set", hashmap.HashMap.withCapacity(BUCKETS), false, timer, hz) then return 2 end if
  map = concurrentMap.ThreadSafeHashMap.withCapacity(BUCKETS)
  if not measure("concurrent_set", map, false, timer, hz) or not map.close() then return 3 end if
  map = concurrentMap.ThreadSafeHashMap.withCapacity(BUCKETS)
  if not measure("concurrent_increment", map, true, timer, hz) or not map.close() then return 4 end if
  return 0
end function
