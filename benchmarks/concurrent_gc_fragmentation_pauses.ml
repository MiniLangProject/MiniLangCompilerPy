// Measure the next cycle's pause after reclaiming many separate free ranges.
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32

function readTicks(buffer)
  value = 0
  for i = 0 to 7
    value = value | (buffer[i] << (8 * i))
  end for
  return value
end function

function ticks(buffer)
  counter(buffer)
  return readTicks(buffer)
end function

function main(args)
  gc_set_limit(0)
  roots = array(200000, void)
  for i = 0 to 199999
    roots[i] = [i]
  end for
  for i = 0 to 99999
    roots[i * 2] = void
  end for
  timer = bytes(8)
  frequency(timer)
  hz = readTicks(timer)
  gc_collect()
  pauseBefore = gc_stat(18)
  gc_collect_async()
  maximum = 0
  frames = 0
  previous = ticks(timer)
  while gc_stat(17) != 0
    current = ticks(timer)
    interval = current - previous
    if interval > maximum then maximum = interval end if
    previous = current
    frames += 1
  end while
  if roots[199999][0] != 199999 then return 1 end if
  print "FRAG_PAUSE frames=" + frames + " max_ms=" + maximum * 1000.0 / hz + " pause_ms=" + (gc_stat(18) - pauseBefore) * 1000.0 / hz + " blocks=" + heap_free_blocks()
  return 0
end function
