// Measure explicit collections after building either a shared or a unique graph.
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32

struct MarkNode
  first
  second
  third
end struct

function readTicks(buffer)
  value = 0
  for i = 0 to 7
    value = value | (buffer[i] << (8 * i))
  end for
  return value
end function

function ticks(buffer)
  counter(buffer)
  return readTicks(buffer)
end function

function main(args)
  gc_set_limit(0)
  unique = len(args) > 0 and args[0] == "unique"
  nodes = array(200000, void)
  shared = [42]
  for i = 0 to 199999
    child = shared
    if unique then child = [i] end if
    nodes[i] = MarkNode(child, child, child)
  end for
  gc_collect()
  timer = bytes(8)
  frequency(timer)
  hz = readTicks(timer)
  start = ticks(timer)
  for i = 0 to 7
    gc_collect()
  end for
  elapsed = ticks(timer) - start
  expected = 42
  mode = "shared"
  if unique then
    expected = 199999
    mode = "unique"
  end if
  if nodes[199999].third[0] != expected then return 1 end if
  print "GC_MARK mode=" + mode + " ticks=" + elapsed + " frequency=" + hz
  return 0
end function
