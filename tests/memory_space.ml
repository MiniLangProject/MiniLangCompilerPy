import std.memory as memory
import std.fs as fs

function main(args)
  space = memory.Space.new("level/crypt")
  if typeof(space) == "error" then return 1 end if
  if typeof(try(memory.Space.new("level/crypt"))) != "error" then return 28 end if
  if memory.get("level/crypt") == void then return 2 end if
  first = space.addBlob("wall", bytes([1, 2, 3, 4]))
  if typeof(first) == "error" or first.len() != 4 then return 3 end if
  empty = space.addBlob("empty", bytes(0))
  if typeof(empty) == "error" or empty.len() != 0 then return 29 end if
  if first.read(1, 2) != bytes([2, 3]) then return 4 end if
  if space.get("wall") != first then return 5 end if
  if typeof(try(space.addBlob("wall", bytes([9])))) != "error" then return 6 end if
  large = bytes(2097152, 7)
  second = space.addBlob("large", large)
  if typeof(second) == "error" or second.len() != len(large) then return 7 end if
  if second.read(2097151, 1) != bytes([7]) then return 8 end if
  if first.read(0, 4) != bytes([1, 2, 3, 4]) then return 9 end if
  sourcePath = "memory_space_input.bin"
  snapshotPath = "memory_space_snapshot.bin"
  diskData = bytes(1048579, 9)
  diskData[0] = 8
  diskData[1048578] = 7
  written = fs.writeAllBytes(sourcePath, diskData)
  if typeof(written) == "error" then return 16 end if
  fromDisk = space.loadBlob("disk", sourcePath)
  if typeof(fromDisk) == "error" or fromDisk.len() != 1048579 or fromDisk.read(0, 1) != bytes([8]) or fromDisk.read(1048578, 1) != bytes([7]) then return 17 end if
  if not space.seal() then return 10 end if
  if typeof(try(space.addBlob("late", bytes([1])))) != "error" then return 11 end if
  saved = space.save(snapshotPath)
  if typeof(saved) == "error" or saved <= 2097152 then return 18 end if
  if not space.close() then return 12 end if
  if memory.get("level/crypt") != void then return 13 end if
  if typeof(try(first.read(0, 1))) != "error" then return 14 end if
  if not space.close() then return 15 end if
  snapshotBytes = fs.readAllBytes(snapshotPath)
  if typeof(snapshotBytes) == "error" then return 31 end if
  fs.writeAllBytes(snapshotPath, slice(snapshotBytes, 0, len(snapshotBytes) - 1))
  if typeof(try(memory.Space.fromFile(snapshotPath))) != "error" then return 32 end if
  if memory.get("level/crypt") != void then return 33 end if
  fs.writeAllBytes(snapshotPath, snapshotBytes)
  restored = memory.Space.fromFile(snapshotPath)
  if typeof(restored) == "error" then return 19 end if
  if restored.get("wall").toBytes() != bytes([1, 2, 3, 4]) then return 20 end if
  if restored.get("large").read(2097151, 1) != bytes([7]) then return 21 end if
  if restored.get("disk").read(1048578, 1) != bytes([7]) then return 22 end if
  if restored.get("empty").toBytes() != bytes(0) then return 30 end if
  if not restored.close() then return 23 end if
  fs.writeAllBytes(snapshotPath, bytes("bad"))
  if typeof(try(memory.Space.fromFile(snapshotPath))) != "error" then return 24 end if
  for i = 0 to 19
    cycle = memory.Space.withCapacity("cycle", 4194304)
    if typeof(cycle) == "error" then return 25 end if
    payload = cycle.addBlob("data", bytes(2097152, i))
    if typeof(payload) == "error" or payload.read(1048576, 1) != bytes([i]) then return 26 end if
    if not cycle.close() then return 27 end if
  end for
  fs.delete(sourcePath)
  fs.delete(snapshotPath)
  print "[OK] named binary memory space"
  return 0
end function
