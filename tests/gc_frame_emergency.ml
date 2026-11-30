function main(args)
  gc_set_limit(0)
  kept = array(100000, void)
  for i = 0 to 99999
    kept[i] = [i, i + 1]
  end for
  if not gc_frame_step(1) then return 1 end if
  before = gc_stat(16)
  gc_collect_async()
  threadSleep(20)
  if gc_stat(16) != before then return 2 end if
  // A synchronous caller must wake the worker and complete without a frame tick.
  gc_collect()
  if gc_stat(16) < before + 2 then return 3 end if
  if kept[99999][1] != 100000 then return 4 end if
  print "GC FRAME EMERGENCY [OK]"
  return 0
end function
