package callback_module

function handler(a, b, c)
  gc_collect()
  if a == 11 and b == 22 and c == 33 then return -33 end if
  return 7
end function

function getCallback() returns int
  return nativeCallback(handler, "i32(ptr,ptr,ptr)")
end function
