// Compare resource enumeration and stable/fast sorting with the same input on
// each compiler revision. Timings exclude fixture generation and validation.
import std.reflect.resources as resources
import std.sort as sort

#if TARGET_OS == "windows"
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32
#else
extern function counter(clockId as i32, output as bytes) from "libc.so.6" symbol "clock_gettime" returns i32
#endif

function readCounter(buffer, offset as int) returns int
  value = 0
  for i = 0 to 7 value = value | (buffer[offset + i] << (8 * i)) end for
  return value
end function

function ticks(buffer) returns int
#if TARGET_OS == "windows"
  counter(buffer)
  return readCounter(buffer, 0)
#else
  counter(1, buffer)
  return readCounter(buffer, 0) * 1000000000 + readCounter(buffer, 8)
#endif
end function

function ticksPerSecond(buffer) returns int
#if TARGET_OS == "windows"
  frequency(buffer)
  return readCounter(buffer, 0)
#else
  return 1000000000
#endif
end function

function measureResources(path, timer, hz)
  entries = resources.list(path)
  count = len(entries)
  if entries[0].name != "resource0000" or entries[count - 1].size != 1 then return 1 end if
  elapsed = 0
  for trial = 1 to 5
    started = ticks(timer)
    entries = resources.list(path)
    elapsed = elapsed + ticks(timer) - started
    if len(entries) != count or entries[count - 1].size != 1 then return 2 end if
  end for
  print "resources count=" + count + " iterations=5 ticks=" + elapsed + " frequency=" + hz
  return 0
end function

function sortFixture(mode, count)
  values = array(count)
  for i = 0 to count - 1 values[i] = i end for
  if mode == "fast-skewed" then
    // Each partition's midpoint contains its smallest value.
    for i = count - 2 to 0
      j = i + ((count - 1 - i) >> 1)
      temporary = values[i]
      values[i] = values[j]
      values[j] = temporary
    end for
  else if mode == "fast-shuffled" then
    seed = 124817
    for i = count - 1 to 1
      seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
      j = (seed >> 8) % (i + 1)
      temporary = values[i]
      values[i] = values[j]
      values[j] = temporary
    end for
  end if
  return values
end function

function measureSort(mode, timer, hz)
  count = 16384
  if mode == "stable-ordered" then count = 262144 end if
  iterations = 5
  if mode == "fast-skewed" then iterations = 2 end if
  source = sortFixture(mode, count)
  values = array(count)
  elapsed = 0
  for trial = 1 to iterations
    copyArray(values, 0, source, 0, count)
    started = ticks(timer)
    if mode == "stable-ordered" then sort.sort(values) else sort.sortFast(values) end if
    elapsed = elapsed + ticks(timer) - started
    for i = 0 to count - 1
      if values[i] != i then return 3 end if
    end for
  end for
  print mode + " count=" + count + " iterations=" + iterations + " ticks=" + elapsed + " frequency=" + hz
  return 0
end function

function main(args)
  if len(args) == 0 then return 4 end if
  timer = bytes(16)
  hz = ticksPerSecond(timer)
  if args[0] == "resources" and len(args) == 2 then return measureResources(args[1], timer, hz) end if
  if args[0] == "fast-skewed" or args[0] == "fast-shuffled" or args[0] == "stable-ordered" then
    return measureSort(args[0], timer, hz)
  end if
  return 4
end function
