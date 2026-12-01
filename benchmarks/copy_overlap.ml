// Native overlapping byte-copy throughput, with both copy directions.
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
  if len(args) > 0 and args[0] == "array" then
    cells = 8192
    iterations = 4096
    values = array(cells + 1, 31)
    timer = bytes(8)
    frequency(timer)
    hz = readTicks(timer)
    start = ticks(timer)
    for i = 0 to iterations - 1
      values[1] = i % 256
      copyArray(values, 0, values, 1, cells)
    end for
    elapsed = ticks(timer) - start
    if values[0] != (iterations - 1) % 256 then return 1 end if
    print "COPY_OVERLAP direction=array size=" + cells * 8 + " ticks=" + elapsed + " frequency=" + hz
    return 0
  end if
  forward = len(args) > 0 and args[0] == "forward"
  size = 65536
  iterations = 4096
  if len(args) > 1 then
    if args[1] == "tiny" then
      size = 64
      iterations = 200000
    end if
    if args[1] == "small" then
      size = 256
      iterations = 100000
    end if
    if args[1] == "half" then
      size = 512
      iterations = 75000
    end if
    if args[1] == "kib" then
      size = 1024
      iterations = 50000
    end if
    if args[1] == "two" then
      size = 2048
      iterations = 25000
    end if
    if args[1] == "page" then
      size = 4096
      iterations = 10000
    end if
    if args[1] == "mega" then
      size = 1048576
      iterations = 1024
    end if
  end if
  data = bytes(size + 1, 31)
  timer = bytes(8)
  frequency(timer)
  hz = readTicks(timer)
  start = ticks(timer)
  for i = 0 to iterations - 1
    if forward then
      data[1] = i % 256
      copyBytes(data, 0, data, 1, size)
    else
      data[0] = i % 256
      copyBytes(data, 1, data, 0, size)
    end if
  end for
  elapsed = ticks(timer) - start
  result = data[1]
  direction = "backward"
  if forward then
    result = data[0]
    direction = "forward"
  end if
  if result != (iterations - 1) % 256 then return 1 end if
  print "COPY_OVERLAP direction=" + direction + " size=" + size + " ticks=" + elapsed + " frequency=" + hz
  return 0
end function
