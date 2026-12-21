import std.process as process
import std.string as str

function check(condition, label)
  if not condition then
    print "[FAIL] " + label
    return false
  end if
  print "[OK] " + label
  return true
end function

// Child mode: write slightly more than 1 MiB to stdout and exit cleanly.
function floodChild()
  line = str.repeat("x", 1024)
  index = 0
  while index < 1024
    print line
    index = index + 1
  end while
  return 0
end function

function main(args)
  if len(args) > 0 and args[0] == "--flood" then
    return floodChild()
  end if

  failed = false

  // capture: stdout+stderr combined, exit code 0.
  result = process.capture("echo hallo")
  if not check(typeof(result) != "error", "capture runs") then
    failed = true
  else
    if not check(result.exitCode == 0, "capture exit code 0") then failed = true end if
    if not check(typeof(result.output) == "string" and str.contains(result.output, "hallo"), "capture output contains hallo") then failed = true end if
  end if

  // capture: non-zero exit code is reported, not treated as failure.
  failing = process.capture("exit 3")
  if not check(typeof(failing) != "error" and failing.exitCode == 3, "capture exit code 3") then failed = true end if

  // captureOut: stdout captured, stderr stays out of the result.
  separated = process.captureOut("echo OUT123 & echo ERR456 1>&2")
  if not check(typeof(separated) != "error", "captureOut runs") then
    failed = true
  else
    if not check(str.contains(separated.output, "OUT123"), "captureOut keeps stdout") then failed = true end if
    if not check(not str.contains(separated.output, "ERR456"), "captureOut excludes stderr") then failed = true end if
    if not check(separated.exitCode == 0, "captureOut exit code 0") then failed = true end if
  end if

  // capture merges stderr into the output stream.
  merged = process.capture("echo OUT123 & echo ERR456 1>&2")
  if not check(typeof(merged) != "error" and str.contains(merged.output, "OUT123") and str.contains(merged.output, "ERR456"), "capture merges stderr") then failed = true end if

  // Large output (>= 1 MiB) must be drained without deadlocking: re-run this
  // executable as the child so the flood does not depend on shell features.
  large = process.capture("\"" + process.executablePath() + "\" --flood")
  if not check(typeof(large) != "error" and large.exitCode == 0, "large output runs") then
    failed = true
  else
    if not check(len(large.output) >= 1048576, "large output size >= 1 MiB") then failed = true end if
  end if

  // exec: inherited stdio, exit code passthrough.
  if not check(process.exec("exit 0") == 0, "exec exit code 0") then failed = true end if
  if not check(process.exec("exit 7") == 7, "exec exit code 7") then failed = true end if

  // Invalid arguments are errors, empty commands never spawn.  Expected
  // errors must be wrapped in try() because uncaught errors abort the run.
  if not check(typeof(try(process.capture(""))) == "error", "capture empty command error") then failed = true end if
  if not check(typeof(try(process.exec(""))) == "error", "exec empty command error") then failed = true end if
  if not check(typeof(try(process.captureOut(42))) == "error", "captureOut invalid command error") then failed = true end if

#if TARGET_OS == "windows"
  found = process.where("cmd.exe")
  if not check(typeof(found) == "string" and len(found) > 0, "where finds cmd.exe") then failed = true end if
  if not check(typeof(process.where("definitely-not-an-executable-xyz")) == "void", "where misses unknown executable") then failed = true end if
#else
  found = process.where("sh")
  if not check(typeof(found) == "string" and len(found) > 0, "where finds sh") then failed = true end if
  if not check(typeof(process.where("definitely-not-an-executable-xyz")) == "void", "where misses unknown executable") then failed = true end if
#endif

  if failed then
    print "FAILURES DETECTED"
    return 1
  end if
  print "OK std.process"
  return 0
end function
