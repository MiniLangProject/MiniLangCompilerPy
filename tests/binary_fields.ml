import std.bytes as by

// The compiler injects a void helper for RtlMoveMemory on Windows, so this
// test must not declare a conflicting pointer-returning ABI.
#if TARGET_OS == "windows"
extern function copyMemory(destination as ptr, source as ptr, count as u64) from "kernel32.dll" symbol "RtlMoveMemory" returns void
#else
extern function copyMemory(destination as ptr, source as ptr, count as u64) from "libc.so.6" symbol "memmove" returns ptr
#endif

binary struct Mixed
  a as i8
  b as u8
  c as i16
  d as u16
  e as i32
  f as u32
  g as i64
  h as u64
  i as f32
  j as f64
end struct

binary struct ByteValue
  value as u8
end struct

binary struct FloatValue
  value as f32
end struct

function readA(value)
  return value.a
end function

function writeB(value, n)
  value.b = n
end function

function badWrite(value)
  value.b = 256
end function

function main(args)
  value = Mixed(-128, 255, -32768, 65535, -2147483648, 4294967295, -1234567890123, 1234567890123, 1.5, -2.25)
  if value.a != -128 or value.b != 255 or value.c != -32768 or value.d != 65535 then return 1 end if
  if value.e != -2147483648 or value.f != 4294967295 or value.g != -1234567890123 or value.h != 1234567890123 then return 2 end if
  if value.i != 1.5 or value.j != -2.25 or readA(value) != -128 then return 3 end if
  if nativeBinarySize(value) != 48 or nativeBinaryOffset(value, "j") != 40 then return 4 end if
  if nativeBinaryOffset(value, "e") != 8 or nativeBinaryOffset(value, "missing") != -1 then return 5 end if
  raw = bytes(48, 0)
  copyMemory(nativeBytesPtr(raw), nativeBinaryPtr(value), 48)
  if raw[0] != 128 or raw[1] != 255 or by.readU16LE(raw, 2) != 32768 then return 6 end if
  if by.readU32LE(raw, 8) != 2147483648 or by.readU32LE(raw, 12) != 4294967295 then return 7 end if
  if by.readU32LE(raw, 32) != 1069547520 then return 8 end if
  if raw[6] != 0 or raw[7] != 0 or by.readU32LE(raw, 36) != 0 then return 12 end if
  writeB(value, 7)
  if value.b != 7 then return 9 end if
  if typeof(try(badWrite(value))) != "error" or value.b != 7 then return 10 end if
  if typeof(try(ByteValue(256))) != "error" then return 13 end if
  if typeof(try(ByteValue(-1))) != "error" then return 14 end if
  byteCtor = ByteValue
  if typeof(try(byteCtor(256))) != "error" then return 15 end if
  if typeof(try(FloatValue(true))) != "error" then return 16 end if
  if FloatValue(3).value != 3.0 then return 17 end if
  gc_collect()
  if value.g != -1234567890123 or value.j != -2.25 then return 11 end if
  print "[OK] binary fields"
  return 0
end function
