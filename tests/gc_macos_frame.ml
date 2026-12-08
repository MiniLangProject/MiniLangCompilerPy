// A synchronous collection must break a depleted soft frame grant, restore
// recursive monitor depth and preserve roots owned by a different pthread.
function frameWorker(seed)
  roots = array(8, void)
  for i = 0 to 47
    roots[i % 8] = bytes(256, seed)
    if i % 4 == 0 then threadSleep(0) end if
  end for
  for i = 0 to 7
    if roots[i][255] != seed then return -1 end if
  end for
  return seed
end function

function main(args)
  gc_set_limit(0)
  if not gc_frame_step(1) then return 1 end if
  worker = Thread(frameWorker)
  if not worker.Start(73) then return 2 end if
  retained = array(24, void)
  for i = 0 to 23
    retained[i] = [i, bytes(96, i)]
  end for
  gc_collect_async()
  // No further frame grants: the synchronous request must nevertheless finish.
  gc_collect()
  if not worker.Join(30000) then return 3 end if
  if worker.Result() != 73 or not worker.Close() then return 4 end if
  for i = 0 to 23
    if retained[i][0] != i or retained[i][1][95] != i then return 5 end if
  end for
  retained = void
  gc_collect()
  gc_collect()
  if gc_stat(16) < 3 or gc_stat(17) != 0 then return 6 end if
  if gc_stat(18) <= 0 or gc_stat(19) <= 0 then return 7 end if
  if not gc_frame_step(0) then return 8 end if
  print "MACOS GC FRAME [OK]"
  return 0
end function
