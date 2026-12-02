import std.memory as memory

binary struct Vertex
  x as f32
  y as f32
  material as u32
end struct

binary class Packet
  count as u16 = 0

  function next()
    return this.count + 1
  end function
end class

function main(args)
  space = memory.Space.new("binary/level")
  if typeof(space) == "error" then return 1 end if
  vertex = space.add("vertex", Vertex(1.5, -2.25, 16777217))
  if typeof(vertex) == "error" then return 2 end if
  if vertex.x != 1.5 or vertex.y != -2.25 or vertex.material != 16777217 then return 3 end if
  if not nativeIsBinaryStruct(vertex) or nativeBinarySize(vertex) != 12 then return 4 end if
  array = space.add("array", [Vertex(3.5, 4.5, 7)])
  if typeof(array) == "error" or array[0].x != 3.5 then return 5 end if
  packet = space.add("packet", Packet(42))
  if typeof(packet) == "error" or packet.next() != 43 then return 13 end if
  gc_collect()
  if vertex.material != 16777217 or array[0].y != 4.5 then return 6 end if
  second = memory.Space.new("binary/independent")
  independent = second.add("vertex", vertex)
  if typeof(independent) == "error" or independent.material != 16777217 then return 15 end if
  if typeof(space.save("binary_memory_space.bin")) == "error" then return 7 end if
  if not space.close() then return 8 end if
  if independent.x != 1.5 or independent.material != 16777217 then return 16 end if
  if not second.close() then return 17 end if
  restored = memory.Space.fromFile("binary_memory_space.bin")
  if typeof(restored) == "error" then return 9 end if
  got = restored.get("vertex")
  if got.x != 1.5 or got.y != -2.25 or got.material != 16777217 then return 10 end if
  if restored.get("array")[0].x != 3.5 then return 11 end if
  if restored.get("packet").next() != 43 then return 14 end if
  if not restored.close() then return 12 end if
  print "[OK] binary memory space"
  return 0
end function
