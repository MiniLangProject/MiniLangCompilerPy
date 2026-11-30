function main(args)
  if gc_frame_step(1000) then return 1 end if
  step = gc_frame_step
  if step(0) then return 2 end if
  print "GC FRAME UNSUPPORTED [OK]"
  return 0
end function
