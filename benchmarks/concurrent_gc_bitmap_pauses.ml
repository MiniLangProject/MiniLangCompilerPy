// Measure the cooperative pause needed to clear a large mark bitmap.
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32

function readTicks(buffer)
  value = 0
  for i = 0 to 7
    value = value | (buffer[i] << (8 * i))
  end for
  return value
end function

function main(args)
  gc_set_limit(0)
  retained = bytes(134217728)
  retained[0] = 42
  retained[134217727] = 7
  timer = bytes(8)
  frequency(timer)
  hz = readTicks(timer)
  gc_collect()
  pauseBefore = gc_stat(18)
  gc_collect_async()
  while gc_stat(17) != 0
  end while
  if retained[0] != 42 or retained[134217727] != 7 then return 1 end if
  print "BITMAP_PAUSE pause_ms=" + (gc_stat(18) - pauseBefore) * 1000.0 / hz
  return 0
end function
