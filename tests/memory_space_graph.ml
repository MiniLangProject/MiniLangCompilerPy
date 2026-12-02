import std.memory as memory
import std.fs as fs

struct Node
  name
  next
  payload
end struct

function buildLevel()
  shared = Node("enemy-" + str(17), void, bytes(4096, 73))
  shared.next = shared
  return [shared, shared, [1, 2, 3], "level-" + str(4), "static-label"]
end function

function main(args)
  space = memory.Space.new("graph/level")
  if typeof(space) == "error" then return 1 end if
  world = space.load("world", buildLevel)
  if typeof(world) == "error" then return 2 end if
  if nativeRawValue(world[0]) != nativeRawValue(world[1]) then return 3 end if
  if nativeRawValue(world[0]) != nativeRawValue(world[0].next) then return 4 end if
  if world[0].name != "enemy-17" then return 5 end if
  if world[0].payload[4095] != 73 then return 6 end if
  if world[2][2] != 3 or world[3] != "level-4" or world[4] != "static-label" then return 7 end if
  if space.add("literal", "direct-literal") != "direct-literal" then return 38 end if
  source = bytes(1048583, 42)
  source[0] = 17
  source[1048582] = 91
  if typeof(fs.writeAllBytes("memory_space_graph_input.bin", source)) == "error" then return 14 end if
  disk = space.loadBytes("texture", "memory_space_graph_input.bin")
  if typeof(disk) != "bytes" or len(disk) != len(source) then return 15 end if
  if disk[0] != 17 or disk[1048582] != 91 then return 16 end if
  if fs.writeAllBytes("memory_space_graph_copy.bin", disk) != true then return 17 end if
  if fs.readAllBytes("memory_space_graph_copy.bin") != source then return 18 end if
  small = space.addBytes("sound", bytes([3, 4, 5]))
  if typeof(small) != "bytes" or small[1] != 4 then return 19 end if
  if space.add("number", 123) != 123 then return 25 end if
  pointer = space.addBlob("native", bytes([6, 7]))
  if typeof(pointer) == "error" or pointer.read(0, 2) != bytes([6, 7]) then return 26 end if
  if typeof(space.add("temporary", [1, 2])) == "error" then return 20 end if
  if not space.remove("temporary") or space.has("temporary") then return 21 end if
  if space.remove("missing") then return 22 end if
  gc_collect()
  if space.get("world")[0].next.name != "enemy-17" then return 8 end if
  if memory.get("graph/level").get("texture")[1048582] != 91 then return 23 end if
  if not space.seal() then return 10 end if
  if world[0].payload[4095] != 73 then return 11 end if
  if typeof(try(space.add("late", 1))) != "error" then return 24 end if
  saved = space.save("memory_space_graph.bin")
  if typeof(saved) == "error" or saved < 1048583 then return 9 end if
  secondSpace = memory.Space.new("graph/independent")
  secondRoot = secondSpace.add("entity", world[0])
  if typeof(secondRoot) == "error" or secondRoot.next.name != "enemy-17" then return 40 end if
  if not space.close() then return 12 end if
  if memory.get("graph/level") != void then return 13 end if
  gc_collect()
  if secondSpace.get("entity").payload[4095] != 73 then return 41 end if
  if not secondSpace.close() then return 42 end if
  restored = memory.Space.fromFile("memory_space_graph.bin")
  if typeof(restored) == "error" then return 27 end if
  other = restored.get("world")
  if other[0].name != "enemy-17" or other[0].payload[4095] != 73 then return 28 end if
  if nativeRawValue(other[0]) != nativeRawValue(other[1]) or nativeRawValue(other[0]) != nativeRawValue(other[0].next) then return 29 end if
  if other[2][2] != 3 or other[3] != "level-4" or other[4] != "static-label" then return 30 end if
  if restored.get("literal") != "direct-literal" then return 39 end if
  if restored.get("texture")[1048582] != 91 or restored.get("sound")[1] != 4 then return 31 end if
  if restored.get("number") != 123 or restored.get("native").read(1, 1) != bytes([7]) then return 32 end if
  if restored.has("temporary") then return 33 end if
  gc_collect()
  if restored.get("world")[0].next.name != "enemy-17" then return 34 end if
  if not restored.close() then return 35 end if
  snapshot = fs.readAllBytes("memory_space_graph.bin")
  fs.writeAllBytes("memory_space_graph.bin", slice(snapshot, 0, len(snapshot) - 1))
  if typeof(try(memory.Space.fromFile("memory_space_graph.bin"))) != "error" then return 36 end if
  if memory.get("graph/level") != void then return 37 end if
  fs.delete("memory_space_graph_input.bin")
  fs.delete("memory_space_graph_copy.bin")
  fs.delete("memory_space_graph.bin")
  print "[OK] named memory space graph"
  return 0
end function
