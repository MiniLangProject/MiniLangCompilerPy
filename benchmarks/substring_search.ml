// Compare the native substring search on short, sparse and repetitive inputs.
import std.bytes as b
import std.string as s
import std.time as tm

#if TARGET_OS == "windows"
extern function counter(output as bytes) from "kernel32.dll" symbol "QueryPerformanceCounter" returns i32
extern function frequency(output as bytes) from "kernel32.dll" symbol "QueryPerformanceFrequency" returns i32

function readCounter(buffer)
  return b.readU32LE(buffer, 0) | (b.readU32LE(buffer, 4) << 32)
end function

function clock(buffer)
  counter(buffer)
  return readCounter(buffer)
end function

function ticksPerSecond(buffer)
  frequency(buffer)
  return readCounter(buffer)
end function
#else
function clock(buffer)
  return tm.ticks()
end function

function ticksPerSecond(buffer)
  return 1000
end function
#endif

function bench(label, hay, needle, iterations, expectedFirst, expectedLast)
  buffer = bytes(8)
  rate = ticksPerSecond(buffer)
  started = clock(buffer)
  first = -1
  for i = 1 to iterations
    first = s.indexOf(hay, needle, 0)
  end for
  forward = clock(buffer) - started

  started = clock(buffer)
  last = -1
  for i = 1 to iterations
    last = s.lastIndexOf(hay, needle)
  end for
  reverse = clock(buffer) - started

  if first != expectedFirst or last != expectedLast then
    return error(1, "unexpected search result for " + label + ": " + first + ", " + last)
  end if
  print label + " forward_us=" + ((forward * 1000000) div rate) + " reverse_us=" + ((reverse * 1000000) div rate) + " iterations=" + iterations
end function

function main(args)
  bench("one-byte", "alpha,beta,gamma", ",", 2000000, 5, 10)
  bench("short-substring", "alpha,beta,gamma", "beta", 2000000, 6, 6)

  hay = s.repeat("a", 262144)
  marker = "Z" + s.repeat("x", 63)
  edgePadding = s.repeat("a", 96)
  bench("early-long", marker + edgePadding + marker, marker, 2000000, 0, len(marker) + len(edgePadding))
  bench("sparse-long", hay + marker + hay, marker, 10000, len(hay), len(hay))
  bench("dense-early-mismatch", hay, "ab" + s.repeat("a", 62), 32, -1, -1)
  for each width in [256, 1024, 4096]
    needle = s.repeat("a", width - 2) + "ba"
    bench("late-mismatch-" + width, hay, needle, 32, -1, -1)
  end for
end function
