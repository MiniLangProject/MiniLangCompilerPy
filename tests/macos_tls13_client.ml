// Native TLS 1.3 acceptance fixture; invoked by run_macos_tls13_native.py.
import std.tls as tls
import std.string as strings

function parsePort(text)
  value = 0
  for each byte in bytes(text)
    if byte < 48 or byte > 57 then return 0 end if
    value = value * 10 + byte - 48
    if value > 65535 then return 0 end if
  end for
  return value
end function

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
  if len(args) < 4 then print "mode port CA-file pin-hex"; return 2 end if
  mode = args[0]
  name = "localhost"
  if mode == "wrong-host" then name = "wrong.invalid" end if
  options = tls.clientOptions(name)
  if mode != "untrusted" and mode != "pin" and mode != "wrong-pin" then options.caFile = args[2] end if
  if mode == "pin" or mode == "wrong-pin" then options.sha256Pin = fromHex(args[3]) end if
  timeout = 10000
  if mode == "timeout" then timeout = 200 end if
  stream = try(tls.dial("127.0.0.1", parsePort(args[1]), options, timeout))
  expectError = mode == "wrong-host" or mode == "wrong-ca" or mode == "wrong-pin" or mode == "untrusted" or mode == "timeout"
  if expectError then
    if typeof(stream) == "error" then
      if mode == "timeout" and not strings.contains(stream.message, "timed out") then print stream.message; return 1 end if
      print "EXPECTED ERROR"
      return 0
    end if
    stream.close()
    print "FAIL: insecure or untimed connection succeeded"
    return 1
  end if
  if typeof(stream) == "error" then print stream.message; return 1 end if
  if stream.sendAll(bytes("ping")) != 4 then stream.close(); return 1 end if
  response = try(readExact(stream, 4))
  if typeof(response) != "bytes" or response != bytes("pong") then stream.close(); return 1 end if
  payload = bytes(131072, 0x5A)
  if stream.sendAll(payload) != len(payload) then stream.close(); return 1 end if
  response = try(readExact(stream, 7))
  if typeof(response) != "bytes" or response != bytes("bulk-ok") then stream.close(); return 1 end if
  stream.shutdown()
  stream.close()
  print "TLS13 CLIENT PASS"
  return 0
end function
