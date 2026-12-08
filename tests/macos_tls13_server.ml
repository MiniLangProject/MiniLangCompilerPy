// Native TLS 1.3 acceptance fixture; invoked by run_macos_tls13_native.py.
import std.tls as tls

function readExact(stream, count)
  result = bytes(0)
  while len(result) < count
    chunk = try(stream.receive(count - len(result)))
    if typeof(chunk) == "error" then return chunk end if
    if len(chunk) == 0 then return error(267, "unexpected TLS EOF") end if
    result = result + chunk
  end while
  return result
end function

function main(args)
  if len(args) < 1 then print "PFX-path [expect-error]"; return 2 end if
  options = tls.serverOptions("pfx:" + args[0], "env:MINILANG_TLS_TEST_PASSWORD")
  listener = try(tls.listen(0, options, 10000))
  if typeof(listener) == "error" then print listener.message; return 1 end if
  print listener.port()
  stream = try(listener.accept(10000))
  listener.close()
  if len(args) > 1 and args[1] == "expect-error" then
    if typeof(stream) == "error" then print "EXPECTED ERROR"; return 0 end if
    stream.close()
    print "FAIL: TLS version below minimum was accepted"
    return 1
  end if
  if typeof(stream) == "error" then print stream.message; return 1 end if
  request = try(readExact(stream, 4))
  if typeof(request) != "bytes" or request != bytes("ping") then stream.close(); return 1 end if
  if stream.sendAll(bytes("pong")) != 4 then stream.close(); return 1 end if
  total = 0
  while total < 131072
    chunk = stream.receive(4096)
    if typeof(chunk) != "bytes" or len(chunk) == 0 then stream.close(); return 1 end if
    index = 0
    while index < len(chunk)
      if chunk[index] != 0x5A then stream.close(); return 1 end if
      index = index + 1
    end while
    total = total + len(chunk)
  end while
  if total != 131072 or stream.sendAll(bytes("bulk-ok")) != 7 then stream.close(); return 1 end if
  stream.shutdown()
  stream.close()
  print "TLS13 SERVER PASS"
  return 0
end function
