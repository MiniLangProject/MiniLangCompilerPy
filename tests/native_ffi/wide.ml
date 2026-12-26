import std.string as s
import std.threading as threads

extern function many(wstr, wstr, wstr, wstr, wstring, wstr, wstr, wstr, wstr) from "fixture.dll" symbol "wide_many" returns bool
extern function withCallback(wstr, ptr, wstr) from "fixture.dll" symbol "wide_callback" returns bool
extern function wideLength(wstr) from "fixture.dll" symbol "wide_length" returns i32

function reenter(value)
  scratch = bytes(1024)
  gc_collect()
  if wideLength("nested") != 6 then return 0 end if
  return value
end function

function invoke(callee, tail)
  return callee("alpha", "bravo", "6", "delta", "écho", "fox", "golf", "hotel", tail)
end function

function readLength(size)
  text = s.repeat("x", size)
  for attempt = 1 to 2000
    if wideLength(text) != size then return false end if
  end for
  return true
end function

function main(args)
  if not many("alpha", "bravo", str(wideLength("nested")), "delta", "écho", "fox", "golf", "hotel", "india") then return 1 end if
  if not invoke(many, "india") then return 2 end if
  if not withCallback("keep-left", nativeCallback(reenter, "i32(i32)"), "keep-right") then return 3 end if
  if wideLength(void) != -1 or wideLength("") != 0 then return 4 end if
  if wideLength(s.repeat("x", 5000)) != 5000 or wideLength("😀") != 2 then return 5 end if
  if typeof(try(many("alpha", "bravo", "6", "delta", "écho", "fox", "golf", "hotel", 7))) != "error" then return 6 end if
  if typeof(try(invoke(many, 7))) != "error" then return 7 end if
  gc_collect()
  if not invoke(many, "india") then return 9 end if

  workers = array(6, void)
  for i = 0 to 5
    worker = Thread(readLength)
    worker.Start(11 + i * 19)
    workers[i] = worker
  end for
  ok = true
  for each worker in workers
    worker.Join()
    ok = ok and worker.Result()
    worker.Close()
  end for
  if not ok then return 8 end if

  print "[OK] Windows wide arguments"
  return 0
end function
