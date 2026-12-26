extern function invoke(ptr) from "bridge.dll" returns i32

function callback(h, m, w, l)
  for i = 0 to 900
    item = bytes(200)
    item[0] = i & 255
  end for
  return 17
end function

function exercise()
  status = invoke(nativeCallback(callback, "wndproc"))
  if status != 0 then return status end if
  status = invoke(nativeCallback(callback, "i64(ptr,u32,ptr,ptr)"))
  if status != 0 then return status end if
  gc_collect()
  return 0
end function

function main(args)
  status = exercise()
  if status != 0 then return status end if
  worker = Thread(exercise)
  if not worker.Start() then return 4 end if
  worker.Join()
  status = worker.Result()
  worker.Close()
  if status != 0 then return 5 end if
  print "[OK] callback runtime ownership"
  return 0
end function
