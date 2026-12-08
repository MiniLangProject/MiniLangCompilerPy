// Native Apple-Silicon acceptance fixture: real libSystem/CoreGraphics APIs.
// This fixture has not been executed on macOS in the Linux development host.

extern struct DivResult
  quotient as i32
  remainder as i32
end struct

extern struct LongDivResult
  quotient as i64
  remainder as i64
end struct

extern struct Point
  x as double
  y as double
end struct

extern struct Size
  width as double
  height as double
end struct

extern struct Rect
  origin as Point
  size as Size
end struct

extern function cDiv(numerator as i32, denominator as i32) from "/usr/lib/libSystem.B.dylib" symbol "div" returns DivResult
extern function cLongDiv(numerator as i64, denominator as i64) from "/usr/lib/libSystem.B.dylib" symbol "lldiv" returns LongDivResult
extern function copyMemory(destination as ptr, source as ptr, count as u64) from "/usr/lib/libSystem.B.dylib" symbol "memcpy" returns ptr
// Darwin's qsort_r receives userdata before its callback pointer. The callback
// receives userdata before the two element addresses (unlike glibc's ABI).
extern function sortWithContext(base as bytes, count as u64, width as u64, context as ptr, compare as ptr) from "/usr/lib/libSystem.B.dylib" symbol "qsort_r" returns void
extern function rectangleUnion(first as Rect, second as Rect) from "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics" symbol "CGRectUnion" returns Rect

function makeComparator(direction)
  comparisons = 0
  function compare(left, right)
    scratch = bytes(2, 0)
    copyMemory(nativeBytesPtr(scratch), left, 1)
    copyMemory(nativeBytesPtr(scratch) + 1, right, 1)
    comparisons = comparisons + 1
    if comparisons == 1 then gc_collect() end if
    return direction * (scratch[0] - scratch[1])
  end function
  return nativeCallbackWithContext(compare, "c:ptr,ptr,ptr->i32", 0)
end function

function makeCounter(initial)
  value = initial
  function add(delta)
    value = value + delta
    gc_collect()
    return value
  end function
  return nativeCallbackWithContext(add, "c:ptr,i32->i32")
end function

function main(args)
  small = cDiv(-37, 5)
  if small.quotient != -7 or small.remainder != -2 then return 1 end if
  division = cLongDiv
  wide = division(5000000000, 3)
  if wide.quotient != 1666666666 or wide.remainder != 2 then return 2 end if

  data = bytes([9, 1, 7, 3, 2, 8, 4, 6, 5])
  ascending = makeComparator(1)
  descending = makeComparator(-1)
  gc_collect()
  sortWithContext(data, len(data), 1, ascending[1], ascending[0])
  for index = 0 to len(data) - 1
    if data[index] != index + 1 then return 3 end if
  end for
  sortWithContext(data, len(data), 1, descending[1], descending[0])
  for index = 0 to len(data) - 1
    if data[index] != len(data) - index then return 4 end if
  end for

  first = makeCounter(10)
  second = makeCounter(100)
  if nativeCall(first[0], "c:ptr,i32->i32", first[1], 5) != 15 then return 5 end if
  if nativeCall(second[0], "c:ptr,i32->i32", second[1], 7) != 107 then return 6 end if
  if nativeCall(first[0], "c:ptr,i32->i32", first[1], 8) != 23 then return 7 end if

  union = rectangleUnion
  result = union(Rect(Point(0.0, 0.0), Size(4.0, 5.0)), Rect(Point(2.0, 3.0), Size(4.0, 6.0)))
  gc_collect()
  if result.origin.x != 0.0 or result.origin.y != 0.0 then return 8 end if
  if result.size.width != 6.0 or result.size.height != 9.0 then return 9 end if

  print "macOS FFI smoke: OK"
  return 0
end function
