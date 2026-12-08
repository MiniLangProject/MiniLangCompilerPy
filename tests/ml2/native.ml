#option ENABLE: bool = true
#const COUNT = 2 + 3
#if not ENABLE or COUNT != 5
#error "unexpected options"
#endif

#if TARGET_OS == "windows"
extern function length(text as cstr) from "msvcrt.dll" symbol "strlen" returns u64
#else
extern function length(text as cstr) from "libc.so.6" symbol "strlen" returns u64
#endif

binary struct Record
  code as u8
  amount as i32
end struct

enum Color
  Red = 4
  Blue
end enum

struct Count
  value as int
  operator inline +(left as Count, right as Count) returns Count
    return Count(left.value + right.value)
  end operator
end struct

function compute(value as int) returns int
  return asm x64(in value as int) returns int
    mov result, value
    and result, 15
    add result, 2
  end asm
end function

function main(args)
  r = Record(7, -21)
  if r.code != 7 or r.amount != -21 then return 1 end if
  if nativeBinarySize(r) != 8 or nativeBinaryOffset(r, "amount") != 4 then return 2 end if
  if Color.Blue != 5 then return 3 end if
  left as Count = Count(2)
  right as Count = Count(3)
  result = left + right
  if result.value != 5 then return 4 end if
  if compute(19) != 5 then return 5 end if
  if length("hello") != 5 then return 6 end if
  print "[OK] ML2 native interop"
  return 0
end function
