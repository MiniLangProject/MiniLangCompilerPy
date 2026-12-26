import std.fs as fs
import std.io.file as file
import std.path as path
import std.process as process
import std.time as time

#if TARGET_OS == "windows"
extern function GetStdHandle(kind as u32) from "kernel32.dll" returns ptr
extern function WriteFile(handle as ptr, data as bytes, count as u32, written as bytes, overlapped as ptr) from "kernel32.dll" returns bool

function writeStderr(data)
  return WriteFile(GetStdHandle(0xFFFFFFF4), data, len(data), bytes(4, 0), 0)
end function
#else
extern function stderrWrite(descriptor as int, data as bytes, count as u64) from "libc.so.6" symbol "write" returns i64

function writeStderr(data)
  return stderrWrite(2, data, len(data)) == len(data)
end function
#endif

function check(condition, message)
  if not condition then print "[FAIL] " + message end if
  return condition
end function

function main(args)
  if len(args) > 0 then
    if args[0] == "linger" then time.sleep(15000); return 0 end if
    if args != ["child", "", "two words", "a\"b\\", "$&;", "ä🌍"] then return 101 end if
    if not fs.isFile("cwd-marker") then return 102 end if
    for index = 1 to 2400
      print "stdout"
      if not writeStderr(bytes("stderr")) then return 103 end if
    end for
    return 17
  end if

  directory = path.join(process.currentDirectory(), "process-dir-" + process.id())
  file.createDirectory(directory)
  marker = path.join(directory, "cwd-marker")
  fs.writeAllText(marker, "ok")
  child = process.spawn(process.executablePath(), ["child", "", "two words", "a\"b\\", "$&;", "ä🌍"], directory)
  stdout = ""
  stderr = ""
  outDone = false
  errDone = false
  start = time.ticks()
  while not (outDone and errDone) and time.elapsed(start, time.ticks()) < 4000
    if not outDone then
      part = child.readStdout(1024)
      if typeof(part) == "bytes" then
        outDone = len(part) == 0
        stdout = stdout + decode(part)
      end if
    end if
    if not errDone then
      part = child.readStderr(1024)
      if typeof(part) == "bytes" then
        errDone = len(part) == 0
        stderr = stderr + decode(part)
      end if
    end if
    time.sleep(1)
  end while
  status = child.wait(10)
  ok = check(status == 17 and outDone and errDone, "exit status and pipe EOF")
  ok = check(stringStartsWith(stdout, "stdout") and stringStartsWith(stderr, "stderr") and len(stderr) == 14400, "stdout and stderr drain independently beyond pipe capacity") and ok
  ok = check(child.close() and child.close() and child.status() == 17, "repeated close and cached status") and ok
  fs.delete(marker)
  file.removeDirectory(directory)
  linger = process.spawn(process.executablePath(), ["linger"])
  ok = check(typeof(linger.wait(10)) == "void", "finite wait expires") and ok
  ok = check(linger.terminate() and linger.wait(0) == 137 and linger.close(), "terminate reaps the direct child") and ok
  ok = check(typeof(try(process.spawn("", []))) == "error", "invalid executable") and ok
  ok = check(typeof(try(process.spawn("minilang-executable-that-does-not-exist", []))) == "error", "native startup failure is reported") and ok
  if not ok then return 1 end if
  print "OK std.process direct subprocess"
  return 0
end function
