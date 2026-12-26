function worker()
  return 42
end function
function invoke(callback as ptr) returns i32
  seed = bytes(32)
  if nativeCall(callback, "i64(ptr,u32,ptr,ptr)", 0, 0, 0, 0) != 17 then return 1 end if
  th = Thread(worker)
  gc_collect()
  if not th.Start() then return 2 end if
  th.Join()
  result = th.Result()
  th.Close()
  if result != 42 or len(seed) != 32 then return 3 end if
  return 0
end function
