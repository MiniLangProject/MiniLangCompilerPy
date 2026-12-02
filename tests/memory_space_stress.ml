import std.memory as memory
import std.fs as fs

struct Entity
  id
  next
  data
end struct

function main(args)
  count = 512
  entities = array(count)
  for i = 0 to count - 1
    entities[i] = Entity(i, void, bytes(257, i & 255))
  end for
  for i = 0 to count - 2
    entities[i].next = entities[i + 1]
  end for
  entities[count - 1].next = entities[0]
  space = memory.Space.withCapacity("stress/entities", 1048576)
  if typeof(space) == "error" then return 1 end if
  copied = space.add("entities", entities)
  if typeof(copied) == "error" then return 2 end if
  if nativeRawValue(copied[0]) == nativeRawValue(entities[0]) then return 10 end if
  gc_collect()
  if copied[511].next.id != 0 or copied[255].data[256] != 255 then return 3 end if
  if space.save("memory_space_stress.bin") < 512 * 257 then return 4 end if
  if not space.close() then return 5 end if
  restored = memory.Space.fromFile("memory_space_stress.bin")
  if typeof(restored) == "error" then return 6 end if
  gc_collect()
  loaded = restored.get("entities")
  if len(loaded) != count or loaded[0].next.id != 1 then return 7 end if
  if loaded[511].next.id != 0 or loaded[255].data[256] != 255 then return 8 end if
  if not restored.close() then return 9 end if
  fs.delete("memory_space_stress.bin")
  print "[OK] named memory space stress"
  return 0
end function
