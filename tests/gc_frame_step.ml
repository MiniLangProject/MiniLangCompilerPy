function main(args)
  if gc_frame_step(-1) != false then return 1 end if
  if gc_frame_step(750) != true then return 2 end if
  step = gc_frame_step
  if step(500) != true then return 3 end if
  kept = array(128, void)
  for i = 0 to 127
    kept[i] = array(1024, i)
  end for
  gc_collect_async()
  for frame = 0 to 199
    gc_frame_step(1000)
    if gc_stat(16) > 0 then break end if
  end for
  gc_collect()
  if kept[127][1023] != 127 then return 4 end if
  if gc_frame_step(0) != true then return 5 end if
  print "GC FRAME STEP [OK]"
  return 0
end function
