import std.memory as memory
import std.ds.hashmap as hm

#if TARGET_OS == "windows"
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32
extern function process() from "kernel32.dll" symbol "GetCurrentProcess" returns ptr
extern function memoryInfo(handle as ptr, output as bytes, size as u32) from "psapi.dll" symbol "GetProcessMemoryInfo" returns i32
#endif

function read64(buffer, offset)
  value = 0
  for i = 0 to 7
    value = value | (buffer[offset + i] << (8 * i))
  end for
  return value
end function

function stamp(timer)
#if TARGET_OS == "windows"
  counter(timer)
  return read64(timer, 0)
#else
  return 0
#endif
end function

function privateBytes(buffer)
#if TARGET_OS == "windows"
  if memoryInfo(process(), buffer, 80) == 0 then return -1 end if
  return read64(buffer, 72)
#else
  return 0
#endif
end function

function main(args)
  timer = bytes(16, 0)
  info = bytes(80, 0)
  hz = 1
#if TARGET_OS == "windows"
  frequency(timer)
  hz = read64(timer, 0)
#endif
  source = bytes(1048576, 73)
  gc_collect()
  baseline = privateBytes(info)
  space = void
  if len(args) > 0 and args[0] == "prealloc" then
    // Reserve room for the 16-byte object header on each named bytes value.
    space = memory.Space.withCapacity("benchmark-prealloc", 129 * 1048576)
  else
    space = memory.Space.new("benchmark")
  end if
  start = stamp(timer)
  for i = 0 to 127
    blob = space.addBytes(str(i), source)
    if typeof(blob) == "error" then return 1 end if
  end for
  loaded = stamp(timer)
  gc_collect()
  active = privateBytes(info)
  reserved = space.bytesReserved
  startClose = stamp(timer)
  space.close()
  closed = stamp(timer)
  gc_collect()
  released = privateBytes(info)

  managed = hm.HashMap.new()
  for i = 0 to 127
    managed.set(str(i), bytes(1048576, 73))
  end for
  gc_collect()
  managedActive = privateBytes(info)
  startManagedClose = stamp(timer)
  managed.clear()
  gc_collect()
  managedClosed = stamp(timer)
  gc_collect()
  managedReleased = privateBytes(info)

  print "assets=128 payload_bytes=" + (128 * 1048576)
  print "region_reserved=" + reserved
  print "region_load_ms=" + ((loaded - start) * 1000 / hz)
  print "region_close_ms=" + ((closed - startClose) * 1000 / hz)
  print "region_private_before=" + baseline + " active=" + active + " released=" + released
  print "managed_clear_gc_ms=" + ((managedClosed - startManagedClose) * 1000 / hz)
  print "managed_private_active=" + managedActive + " released=" + managedReleased
  return 0
end function
