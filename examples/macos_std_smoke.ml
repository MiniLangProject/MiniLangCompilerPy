// Native acceptance smoke: libSystem, CommonCrypto and Security.framework.
// Run in a disposable working directory; this creates and removes one file.
import std.platform as platform
import std.process as process
import std.fs as fs
import std.time as time
import std.crypto as crypto

function main(args)
  if not platform.isMacOS() then return 1 end if
  if process.id() <= 0 or len(process.executablePath()) == 0 then return 2 end if
  if len(process.currentDirectory()) == 0 then return 3 end if
  name = "minilang-macos-smoke-" + process.id() + ".txt"
  expected = "MiniLang — Grüße 世界\n"
  fs.writeAllText(name, expected)
  if fs.readAllText(name) != expected then return 4 end if
  fs.delete(name)
  if fs.exists(name) then return 5 end if
  before = time.ticks()
  time.sleep(2)
  if time.ticks() < before then return 6 end if
  digest = crypto.sha256(bytes("abc"))
  if hex(digest) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" then return 7 end if
  random = crypto.secureRandom(32)
  if typeof(random) != "bytes" or len(random) != 32 then return 8 end if
  print "Darwin std: OK"
  return 0
end function
