import std.memory as memory
import std.fs as fs

struct Empty
end struct

function callable()
  return 7
end function

function main(args)
  empty = memory.Space.new("edge/empty")
  if typeof(empty) == "error" then return 1 end if
  if empty.remove("missing") then return 2 end if
  if not empty.seal() or not empty.close() then return 3 end if

  empty = memory.Space.new("edge/empty")
  if typeof(empty.save("memory_space_empty.bin")) == "error" then return 4 end if
  if not empty.close() then return 5 end if
  restoredEmpty = memory.Space.fromFile("memory_space_empty.bin")
  if typeof(restoredEmpty) == "error" or restoredEmpty.has("missing") then return 6 end if
  if not restoredEmpty.close() then return 7 end if

  space = memory.Space.new("edge/values")
  if typeof(space) == "error" then return 8 end if
  before = space.bytesUsed
  failure = try(space.add("unsupported", [callable]))
  if typeof(failure) != "error" or space.has("unsupported") then return 9 end if
  if space.bytesUsed != before or space.blocks.len() != 0 then return 10 end if
  if space.add("number", 42) != 42 then return 11 end if
  if space.add("negative", -17) != -17 then return 26 end if
  if space.add("fraction", 1.25) != 1.25 then return 27 end if
  if space.add("negative_fraction", -1.25) != -1.25 then return 29 end if
  if space.add("flag", false) != false then return 12 end if
  if space.add("nothing", void) != void or not space.has("nothing") then return 13 end if
  if len(space.add("empty_array", [])) != 0 then return 14 end if
  if not (space.add("empty_struct", Empty()) is Empty) then return 15 end if
  if len(space.addBytes("empty_bytes", bytes(0))) != 0 then return 16 end if
  if not space.remove("empty_struct") then return 17 end if
  if not (space.add("empty_struct", Empty()) is Empty) or not space.remove("empty_struct") then return 31 end if
  if typeof(space.save("memory_space_values.bin")) == "error" then return 18 end if
  if not space.close() then return 19 end if
  values = memory.Space.fromFile("memory_space_values.bin")
  if typeof(values) == "error" then return 20 end if
  if values.get("number") != 42 or values.get("flag") != false then return 21 end if
  if values.get("negative") != -17 or values.get("fraction") != 1.25 then return 28 end if
  if values.get("negative_fraction") != -1.25 then return 30 end if
  if not values.has("nothing") or values.get("nothing") != void then return 22 end if
  if len(values.get("empty_array")) != 0 or len(values.get("empty_bytes")) != 0 then return 23 end if
  if values.has("empty_struct") or values.has("unsupported") then return 24 end if
  if not values.close() then return 25 end if
  fs.delete("memory_space_empty.bin")
  fs.delete("memory_space_values.bin")
  print "[OK] named memory space edges"
  return 0
end function
