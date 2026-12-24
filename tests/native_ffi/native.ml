import std.reflect._native_image as native
import std.memory as mem
import std.bytes as b

#if TARGET_OS == "windows"
extern function currentProcess() from "kernel32.dll" symbol "GetCurrentProcess" returns ptr
extern function currentId() from "kernel32.dll" symbol "GetCurrentProcessId" returns u32
#endif

observed = false
nestedAddress = 0
function two(a, b)
  if a == 11 and b == 22 then return -22 end if
  return 7
end function
function six(a, b, c, d, e, f)
  if a == 11 and b == 4000000000 and c == 33 and d == 44 and e == 55 and f == 66 then return -7000000000 end if
  return 7
end function
function three(a, b, c)
  for i = 0 to 20
    scratch = bytes(1024)
  end for
  gc_collect()
  if nestedAddress != 0 and nativeCall(nestedAddress, "i32(ptr)", nativeCallback(two, "i32(ptr,ptr)")) != -22 then return 8 end if
  if a == 11 and b == 22 and c == 33 then return -33 end if
  return 7
end function
function four(a, b, c, d)
  global observed
  observed = a == 11 and b == 22 and c == 33 and d == 44
end function
function emitNine(address)
  output = bytes(8)
  result = nativeCall(address, "i32(i32, u32, i64, u64, size_t, cstr, i32, i32, bytes)", -11, 4000000000, -33, 44, 55, "f", 77, -88, output)
  return result == -40 and output[0] == 123
end function
function lookupNine(address)
  table = nativeCall(address, "ptr()")
  return emitNine(b.readU64LE(mem.readNative(table, 8), 0))
end function
function pressure(address)
  output = bytes(8)
  status = nativeCall(address, "i32(bytes,ptr)", output, nativeCallback(three, "i32(ptr,ptr,ptr)"))
  return status == -41 and output[0] == 231
end function
function runPressure(address, image)
  global nestedAddress
  nestedAddress = address
  result = image.withSymbol("during_call", pressure)
  nestedAddress = 0
  return result
end function
function main(args)
  image = native.NativeImage(args[0])
  if not image.withSymbol("nine", emitNine) then return 1 end if
  if not image.withSymbol("table", lookupNine) then return 10 end if
  if not image.withSymbol("invoke2", function(p) => runPressure(p, image)) then return 11 end if
  if image.withSymbol("invoke2", function(p) => nativeCall(p, "i32(ptr)", nativeCallback(two, "i32(ptr,ptr)"))) != -22 then return 2 end if
  if image.withSymbol("invoke6", function(p) => nativeCall(p, "i64(ptr)", nativeCallback(six, "i64(ptr,u32,ptr,ptr,ptr,ptr)"))) != -7000000000 then return 3 end if
  if image.withSymbol("invoke3", function(p) => nativeCall(p, "i32(ptr)", nativeCallback(three, "i32(ptr,ptr,ptr)"))) != -33 then return 4 end if
  image.withSymbol("invoke4", function(p) => nativeCall(p, "void(ptr)", nativeCallback(four, "void(ptr,ptr,ptr,ptr)")))
  if not observed then return 5 end if
  if typeof(try(nativeCall(0, "i32()"))) != "error" then return 6 end if
  if typeof(try(image.withSymbol("nine", function(p) => nativeCall(p, "i32(u32)", -1)))) != "error" then return 7 end if
  if typeof(try(native.NativeImage(args[0] + ".missing"))) != "error" then return 8 end if
#if TARGET_OS == "windows"
  system = native.NativeImage(args[1])
  pid = system.withSymbol("GetProcessId", function(p) => nativeCall(p, "u32(ptr)", currentProcess()))
  if pid != currentId() then return 9 end if
  system.close()
#endif
  image.close()
  print "[OK] typed native calls and callbacks"
  return 0
end function
