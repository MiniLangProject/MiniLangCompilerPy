// Opt-in lock profiler must work without any gc_stat reference.
function churn(seed)
  value = void
  for i = 0 to 99999
    value = [seed, i, value]
    if i % 256 == 0 then threadSleep(0) end if
  end for
  return value[1]
end function

function main(args)
  if typeof(gc_lock_stat(0)) != "int" or gc_lock_stat(0) <= 0 then return 1 end if
  if gc_lock_stat(-1) != void or gc_lock_stat(305) != void then return 2 end if
  if typeof(gc_lock_stat(31)) != "int" or typeof(gc_lock_stat(304)) != "int" then return 13 end if
  worker = Thread(churn)
  if not worker.Start(7) then return 3 end if
  roots = array(20000, void)
  largeRoots = array(40, void)
  for i = 0 to 19999
    roots[i] = [i, i + 1]
    if i % 512 == 0 then largeRoots[i div 512] = bytes(1024, i % 251) end if
  end for
  if roots[19999][0] != 19999 or largeRoots[39][0] == void then return 11 end if
  gc_collect()
  if not worker.Join(30000) then return 4 end if
  if not worker.Close() then return 5 end if
  // Categories 5-7 split the snapshot into setup, protection and coalescing.
  for category = 0 to 7
    base = 1 + category * 6
    if category >= 5 then base = 191 + (category - 5) * 6 end if
    count = gc_lock_stat(base)
    total = gc_lock_stat(base + 1)
    maximum = gc_lock_stat(base + 2)
    timestamp = gc_lock_stat(base + 3)
    if count < 0 or total < maximum or maximum < 0 then return 6 end if
    if count > 0 and timestamp <= 0 then return 7 end if
    slow = gc_lock_stat(base + 4)
    if slow > count then return 8 end if
    if slow > 0 then
      ring = 31 + category * 32 + ((slow - 1) % 16) * 2
      if category >= 5 then ring = 209 + (category - 5) * 32 + ((slow - 1) % 16) * 2 end if
      if gc_lock_stat(ring) < 1 or gc_lock_stat(ring + 1) != gc_lock_stat(base + 5) then return 12 end if
    end if
  end for
  if gc_lock_stat(13) < 1 or gc_lock_stat(19) < 1 or gc_lock_stat(25) < 1 then return 9 end if
  print "PROFILE phases setup=" + gc_lock_stat(191) + " protect=" + gc_lock_stat(197) + " coalesce=" + gc_lock_stat(203)
  if gc_lock_stat(191) < 1 or gc_lock_stat(197) < 1 or gc_lock_stat(203) > gc_lock_stat(13) then return 14 end if
  print "PROFILE counts refill=" + gc_lock_stat(1) + " direct=" + gc_lock_stat(7) + " snapshot=" + gc_lock_stat(13) + " bitmap=" + gc_lock_stat(19) + " end=" + gc_lock_stat(25)
  if gc_lock_stat(1) < 1 or gc_lock_stat(7) < 1 then return 10 end if
  print "GC LOCK PROFILE [OK]"
  return 0
end function
