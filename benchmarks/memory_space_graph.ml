import std.memory as memory
import std.fs as fs

#if TARGET_OS == "windows"
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32
#endif

struct Entity
  id
  next
  data
end struct

function read64(buffer)
  value = 0
  for i = 0 to 7
    value = value | (buffer[i] << (8 * i))
  end for
  return value
end function

function tick(buffer)
#if TARGET_OS == "windows"
  counter(buffer)
  return read64(buffer)
#else
  return 0
#endif
end function

function main(args)
  count = 4096
  hz = 1
  timer = bytes(8, 0)
#if TARGET_OS == "windows"
  frequency(timer)
  hz = read64(timer)
#endif
  nodes = array(count)
  for i = 0 to count - 1
    nodes[i] = Entity(i, void, bytes(256, i & 255))
  end for
  for i = 0 to count - 2
    nodes[i].next = nodes[i + 1]
  end for
  nodes[count - 1].next = nodes[0]
  space = memory.Space.new("benchmark/graph")
  startClone = tick(timer)
  copy = space.add("entities", nodes)
  afterClone = tick(timer)
  if typeof(copy) == "error" or copy[count - 1].next.id != 0 then return 1 end if
  saved = space.save("memory_space_graph_bench.bin")
  afterSave = tick(timer)
  if typeof(saved) == "error" then return 2 end if
  reserved = space.bytesReserved
  space.close()
  afterClose = tick(timer)
  restored = memory.Space.fromFile("memory_space_graph_bench.bin")
  afterRestore = tick(timer)
  if typeof(restored) == "error" or restored.get("entities")[count - 1].next.id != 0 then return 3 end if
  restored.close()
  fs.delete("memory_space_graph_bench.bin")
  print "nodes=" + count + " payload_bytes=" + (count * 256)
  print "region_reserved=" + reserved + " snapshot_bytes=" + saved
  print "clone_ms=" + ((afterClone - startClone) * 1000 / hz)
  print "save_ms=" + ((afterSave - afterClone) * 1000 / hz)
  print "close_ms=" + ((afterClose - afterSave) * 1000 / hz)
  print "restore_ms=" + ((afterRestore - afterClose) * 1000 / hz)
  return 0
end function
