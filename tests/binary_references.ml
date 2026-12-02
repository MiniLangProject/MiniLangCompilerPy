import std.memory as memory

binary struct Asset
  id as u32
  name as string
  pixels as bytes
  links as array
end struct

binary struct TypedAsset
  values as array<int>
end struct

binary struct NamedGroup
  names as array<string>
end struct

function makeAsset()
  return Asset(7, "texture", bytes(4096, 3), [11, 22])
end function

function setName(asset, value)
  asset.name = value
end function

function setValues(asset, value)
  asset.values = value
end function

function main(args)
  asset = makeAsset()
  if nativeBinarySize(asset) != 32 or nativeBinaryOffset(asset, "name") != 8 then return 1 end if
  if nativeBinaryRefOffset(asset, 0) != 8 or nativeBinaryRefOffset(asset, 1) != 16 or nativeBinaryRefOffset(asset, 2) != 24 then return 2 end if
  if nativeBinaryRefOffset(asset, 3) != -1 or nativeBinaryRefOffset(123, 0) != -1 then return 3 end if
  typed = TypedAsset(array<int>([1, 2]))
  if typed.values[1] != 2 or nativeBinaryRefOffset(typed, 0) != 0 then return 15 end if
  if typeof(try(TypedAsset([1, 2]))) != "error" then return 16 end if
  if typeof(try(setValues(typed, [3, 4]))) != "error" or typed.values[0] != 1 then return 19 end if
  group = NamedGroup(array<string>(["one", "two"]))
  gc_collect()
  if group.names[1] != "two" then return 23 end if
  gc_collect()
  if asset.name != "texture" or len(asset.pixels) != 4096 or asset.pixels[0] != 3 or asset.links[1] != 22 then return 4 end if
  if typeof(try(setName(asset, 123))) != "error" or asset.name != "texture" then return 5 end if
  asset.name = "new"
  asset.pixels = bytes(8192, 5)
  asset.links = array<int>([8, 9])
  if asset.links[1] != 9 then return 20 end if
  asset.links = [33, 44]
  asset.links[0] = asset
  gc_collect()
  if asset.name != "new" or len(asset.pixels) != 8192 or asset.pixels[1] != 5 or nativeRawValue(asset.links[0]) != nativeRawValue(asset) then return 6 end if
  space = memory.Space.new("binary/references")
  copy = space.add("asset", asset)
  if typeof(copy) == "error" then return 7 end if
  if nativeRawValue(copy.links[0]) != nativeRawValue(copy) then return 21 end if
  typedCopy = space.add("typed", typed)
  if typeof(typedCopy) == "error" or typedCopy.values[0] != 1 then return 17 end if
  groupCopy = space.add("group", group)
  if typeof(groupCopy) == "error" or groupCopy.names[0] != "one" then return 24 end if
  asset.pixels[0] = 9
  if copy.pixels[0] != 5 then return 8 end if
  copy.pixels[0] = 42
  copy.links[1] = copy.name
  gc_collect()
  if copy.name != "new" or copy.pixels[0] != 42 or copy.links[1] != "new" then return 9 end if
  if typeof(space.save("binary_references.bin")) == "error" then return 10 end if
  if not space.close() then return 11 end if
  restored = memory.Space.fromFile("binary_references.bin")
  if typeof(restored) == "error" then return 12 end if
  got = restored.get("asset")
  gotTyped = restored.get("typed")
  gotGroup = restored.get("group")
  gc_collect()
  if got.id != 7 or got.name != "new" or len(got.pixels) != 8192 or got.pixels[0] != 42 or got.links[1] != "new" then return 13 end if
  if nativeRawValue(got.links[0]) != nativeRawValue(got) then return 22 end if
  if gotTyped.values[1] != 2 then return 18 end if
  if gotGroup.names[1] != "two" then return 25 end if
  if not restored.close() then return 14 end if
  print "[OK] binary references"
  return 0
end function
