struct FrameNode
  value
  child
end struct

graph = void

function main(args)
  global graph
  gc_set_limit(0)
  graph = array(100000, void)
  for i = 0 to 99999
    graph[i] = FrameNode(i, [i, i + 1])
  end for
  if not gc_frame_step(1) then return 1 end if
  before = gc_stat(16)
  gc_collect_async()
  threadSleep(20)
  if gc_stat(16) != before then return 2 end if
  for frame = 0 to 999
    gc_frame_step(1000)
    if gc_stat(16) > before then break end if
    threadSleep(1)
  end for
  if gc_stat(16) == before then return 3 end if
  if graph[99999].child[1] != 100000 then return 4 end if
  gc_frame_step(1)
  before = gc_stat(16)
  gc_collect_async()
  threadSleep(20)
  if gc_stat(16) != before then return 5 end if
  gc_frame_step(0)
  for poll = 0 to 999
    if gc_stat(16) > before then break end if
    threadSleep(1)
  end for
  if gc_stat(16) == before then return 6 end if
  print "GC FRAME SLICING [OK]"
  return 0
end function
