import std.bytes as by
import std.net as net
import std.net.http as http
import std.net.url as url
import std.string as strings

function assertThat(condition, label)
  if condition then return true end if
  print "[FAIL] " + label
  return false
end function

function serve(job)
  listener = job[0]
  for index = 0 to len(job[1]) - 1
    expected = job[1][index]
    client = net.tcpAccept(listener)
    net.setReceiveTimeout(client, 3000)
    received = bytes(0, 0)
    while true
      data = net.tcpRecv(client, 128)
      if len(data) == 0 then break end if
      received = by.concat(received, data)
      endHeaders = by.indexOf(received, bytes("\r\n\r\n"), 0)
      if endHeaders >= 0 and len(received) >= endHeaders + 4 + len(expected[1]) then break end if
      if len(received) > 1024 then return error(1, "request too large") end if
    end while
    request = decode(received)
    if not stringStartsWith(request, expected[0]) or not stringEndsWith(request, expected[1]) then
      net.close(client)
      return error(1, "unexpected HTTP request: " + request)
    end if
    for each part in expected[2]
      net.tcpSendAll(client, bytes(part))
      threadSleep(2)
    end for
    net.close(client)
  end for
end function

function main(args)
  parsed = url.parse("HTTPS://[::1]:8443?x=%C3%A4#part")
  ok = assertThat(parsed.scheme == "https" and parsed.host == "::1" and parsed.port == 8443 and parsed.target == "/?x=%C3%A4" and parsed.fragment == "part", "IPv6 URL, query and fragment")
  ok = assertThat(url.percentEncode("a +ä") == "a%20%2B%C3%A4" and url.percentDecode("a+%00") == bytes([97, 43, 0]), "percent encoding and binary decode") and ok
  ok = assertThat(typeof(try(url.parse("https://user@localhost/"))) == "error" and typeof(try(url.parse("http://localhost/%Q0"))) == "error", "reject URL credentials and bad escapes") and ok
  injected = try(http.open("GET", "http://127.0.0.1:1/", [["X-Test", "a\r\nInjected: b"]]))
  ok = assertThat(typeof(injected) == "error" and injected.code == http.HTTP_ERR, "request header controls are rejected before connecting") and ok

  listener = net.tcpListenAddress("127.0.0.1", 0, 8)
  worker = Thread(serve)
  cases = [
    ["GET /chunked?x=1 HTTP/1.1\r\n", "", ["HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=b\r\n", "Set-Cookie: c=d\r\n\r\n5;tag=1\r\nhello\r\n", "6\r\n world\r\n0\r\nX-Trace: yes\r\n\r\n"]],
    ["POST /fixed HTTP/1.1\r\n", "payload", ["HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\nabc"]],
    ["GET /eof HTTP/1.1\r\n", "", ["HTTP/1.0 200 OK\r\n\r\nfinal"]],
    ["GET /ambiguous HTTP/1.1\r\n", "", ["HTTP/1.1 200 OK\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n"]],
    ["GET /short HTTP/1.1\r\n", "", ["HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx"]]
  ]
  if not worker.Start([listener, cases]) then net.close(listener); return 1 end if
  base = "http://127.0.0.1:" + net.localPort(listener)
  response = http.open("GET", base + "/chunked?x=1#drop")
  ok = assertThat(response.status == 200 and len(response.headers) == 3 and response.header("SET-COOKIE") == "a=b", "status and repeated response headers") and ok
  ok = assertThat(response.read(2) == bytes("he") and response.readAll(9) == bytes("llo world") and response.read(1) == bytes(0, 0), "streamed chunked body and trailers") and ok
  response.close()
  fixed = http.open("POST", base + "/fixed", [["Content-Type", "text/plain"]], "payload")
  ok = assertThat(fixed.status == 201 and fixed.readAll(3) == bytes("abc") and fixed.close(), "POST and fixed-size response") and ok
  eof = http.open("GET", base + "/eof")
  ok = assertThat(typeof(try(eof.readAll(4))) == "error" and eof.closed, "EOF-delimited response enforces limit") and ok
  ok = assertThat(typeof(try(http.open("GET", base + "/ambiguous"))) == "error", "reject ambiguous response framing") and ok
  short = http.open("GET", base + "/short")
  ok = assertThat(typeof(try(short.readAll(100))) == "error" and short.closed, "report truncated response and close socket") and ok
  ok = assertThat(worker.Join(3000) and worker.Status() == "Completed", "server received all requests") and ok
  net.close(listener)
  if not ok then return 1 end if
  print "OK std.net HTTP client"
  return 0
end function
