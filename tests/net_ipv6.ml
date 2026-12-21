// Copyright 2026 Nils Kopal. SPDX-License-Identifier: Apache-2.0
// IPv6 parsing/formatting (RFC 5952), generic resolution and poll tests
// for std.net. Run: python mlc_win64.py tests/net_ipv6.ml net_ipv6.exe -I .
import std.net as net
import std.bytes as bin
import std.string as strings

// Raw IPv6 listener/connect helpers for the optional loopback case. These
// declarations stay ABI-identical to the socket externs of std.net.
#if TARGET_OS == "windows"
extern function _l6Socket(af as int, kind as int, proto as int) from "ws2_32.dll" symbol "socket" returns ptr
extern function _l6Bind(s as ptr, addr as bytes, addrlen as int) from "ws2_32.dll" symbol "bind" returns int
extern function _l6Listen(s as ptr, backlog as int) from "ws2_32.dll" symbol "listen" returns int
extern function _l6Connect(s as ptr, addr as bytes, addrlen as int) from "ws2_32.dll" symbol "connect" returns int
extern function _l6GetSockName(s as ptr, address as bytes, addressSize as bytes) from "ws2_32.dll" symbol "getsockname" returns i32
#elif TARGET_OS == "linux"
extern function _l6Socket(af as int, kind as int, proto as int) from "libc.so.6" symbol "socket" returns i32
extern function _l6Bind(s as int, addr as bytes, addrlen as u32) from "libc.so.6" symbol "bind" returns i32
extern function _l6Listen(s as int, backlog as int) from "libc.so.6" symbol "listen" returns i32
extern function _l6Connect(s as int, addr as bytes, addrlen as u32) from "libc.so.6" symbol "connect" returns i32
extern function _l6GetSockName(s as i32, address as bytes, addressSize as bytes) from "libc.so.6" symbol "getsockname" returns i32
#endif

function check(condition, label)
  if not condition then
    print "[FAIL] " + label
    return false
  end if
  print "[OK] " + label
  return true
end function

function reportFail(label, detail)
  print "[FAIL] " + label + ": " + detail
  return false
end function

// Parse text, format it back and reparse the formatted text; all three
// steps must agree.
function roundTrip(text, expected, label)
  address = net.parseIPv6(text)
  if typeof(address) != "bytes" then
    return reportFail(label, "parseIPv6 returned " + typeof(address))
  end if
  actual = net.formatIPv6(address)
  if actual != expected then
    return reportFail(label, "formatIPv6 gave " + actual + ", expected " + expected)
  end if
  again = net.parseIPv6(expected)
  if typeof(again) != "bytes" or not bin.equals(again, address) then
    return reportFail(label, "reparse of formatted text differs")
  end if
  print "[OK] " + label
  return true
end function

function reject(text, label)
  if typeof(net.parseIPv6(text)) != "void" then
    return reportFail(label, "parseIPv6 accepted invalid text")
  end if
  print "[OK] " + label
  return true
end function

function testParseFormat()
  ok = true
  if not check(bin.equals(net.parseIPv6("::"), bin.fromHex("00000000000000000000000000000000")), "parse :: bytes") then ok = false end if
  if not check(bin.equals(net.parseIPv6("::1"), bin.fromHex("00000000000000000000000000000001")), "parse ::1 bytes") then ok = false end if
  if not check(bin.equals(net.parseIPv6("2001:db8::1"), bin.fromHex("20010db8000000000000000000000001")), "parse 2001:db8::1 bytes") then ok = false end if
  if not check(bin.equals(net.parseIPv6("::ffff:192.0.2.1"), bin.fromHex("00000000000000000000ffffc0000201")), "parse ::ffff:192.0.2.1 bytes") then ok = false end if
  if not check(bin.equals(net.parseIPv6("fe80::1%3"), bin.fromHex("fe800000000000000000000000000001")), "parse zone suffix bytes") then ok = false end if

  if not roundTrip("::", "::", "roundtrip ::") then ok = false end if
  if not roundTrip("::1", "::1", "roundtrip ::1") then ok = false end if
  if not roundTrip("2001:db8::1", "2001:db8::1", "roundtrip 2001:db8::1") then ok = false end if
  if not roundTrip("::ffff:192.0.2.1", "::ffff:192.0.2.1", "roundtrip ::ffff:192.0.2.1") then ok = false end if
  if not roundTrip("FE80:0000:0000:0000:0000:0000:0000:0001", "fe80::1", "RFC 5952 lowercase and leading zeros") then ok = false end if
  if not roundTrip("0:0:0:0:0:ffff:192.0.2.1", "::ffff:192.0.2.1", "mapped address full form") then ok = false end if
  if not roundTrip("1:0:0:2:0:0:0:3", "1:0:0:2::3", "longest zero run compressed") then ok = false end if
  if not roundTrip("1:0:0:1:0:0:1:1", "1::1:0:0:1:1", "equal runs prefer the first") then ok = false end if
  if not roundTrip("0:1:0:2:0:3:0:4", "0:1:0:2:0:3:0:4", "single zero groups stay expanded") then ok = false end if
  if not roundTrip("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8", "full form unchanged") then ok = false end if
  if not roundTrip("fe80::1%3", "fe80::1", "zone suffix dropped from text") then ok = false end if

  if not reject("1:2:3:4:5:6:7:8:9", "reject nine groups") then ok = false end if
  if not reject("1:2:3:4:5:6:7:8::", "reject :: without zero room") then ok = false end if
  if not reject("12345::", "reject five-digit group") then ok = false end if
  if not reject("gggg::", "reject non-hex group") then ok = false end if
  if not reject(":::", "reject triple colon") then ok = false end if
  if not reject(":", "reject single colon") then ok = false end if
  if not reject("", "reject empty text") then ok = false end if
  if not reject("1.2.3.4", "reject bare IPv4") then ok = false end if
  if not reject("::1%", "reject empty zone") then ok = false end if
  if not reject("::ffff:192.0.2.256", "reject out-of-range IPv4 tail") then ok = false end if
  if not reject("1:2:3:4:5:6:7:1.2.3.4", "reject IPv4 tail with seven groups") then ok = false end if
  if not reject("1:2:3:4:5:6::1.2.3.4", "reject IPv4 tail without zero room") then ok = false end if
  if not reject("1:2:3.4.5:6:7:8", "reject IPv4 tail not at the end") then ok = false end if

  if not check(typeof(net.parseIPv6(42)) == "void", "parseIPv6 rejects non-string") then ok = false end if
  if not check(typeof(net.formatIPv6(bytes(4))) == "void", "formatIPv6 rejects wrong length") then ok = false end if
  if not check(typeof(net.formatIPv6("nope")) == "void", "formatIPv6 rejects string") then ok = false end if
  return ok
end function

function testResolve()
  ok = true
  result = net.resolve("localhost")
  if typeof(result) != "array" or len(result) < 1 then
    return reportFail("resolve(localhost)", "expected at least one address, got " + typeof(result))
  end if
  print "[OK] resolve(localhost) -> " + strings.join(result, ", ")
  i = 0
  while i < len(result)
    entry = result[i]
    if strings.indexOf(entry, ":", 0) >= 0 then
      if typeof(net.parseIPv6(entry)) != "bytes" then
        return reportFail("resolve(localhost)", "invalid IPv6 entry " + entry)
      end if
    else
      parsed = try(net.parseIPv4(entry))
      if typeof(parsed) == "error" then
        return reportFail("resolve(localhost)", "invalid IPv4 entry " + entry)
      end if
    end if
    j = i + 1
    while j < len(result)
      if result[j] == entry then
        return reportFail("resolve(localhost)", "duplicate entry " + entry)
      end if
      j = j + 1
    end while
    i = i + 1
  end while
  if len(result) >= 2 and strings.indexOf(result[0], ":", 0) < 0 then
    return reportFail("resolve(localhost)", "IPv6 entries must come first")
  end if
  print "[OK] resolve(localhost) ordering and uniqueness"

  v6 = net.resolveIPv6("localhost")
  if typeof(v6) != "array" then
    return reportFail("resolveIPv6(localhost)", "expected an array, got " + typeof(v6))
  end if
  i = 0
  while i < len(v6)
    entry = v6[i]
    if strings.indexOf(entry, ":", 0) < 0 or typeof(net.parseIPv6(entry)) != "bytes" then
      return reportFail("resolveIPv6(localhost)", "non-IPv6 entry " + entry)
    end if
    i = i + 1
  end while
  print "[OK] resolveIPv6(localhost) -> " + strings.join(v6, ", ")

  if not check(typeof(net.resolve(123)) == "void", "resolve rejects non-string") then ok = false end if
  if not check(typeof(net.resolve("")) == "void", "resolve rejects empty host") then ok = false end if
  if not check(typeof(net.resolveIPv6(123)) == "void", "resolveIPv6 rejects non-string") then ok = false end if
  return ok
end function

function testPoll()
  ok = true
  a = try(net.udpOpen())
  if typeof(a) == "error" then
    return reportFail("poll", "could not create first socket")
  end if
  b = try(net.udpOpen())
  if typeof(b) == "error" then
    net.close(a)
    return reportFail("poll", "could not create second socket")
  end if

  // Two unused sockets with timeout 0: one immediate sweep, no crash.
  // Datagram sockets legitimately report POLLOUT (writable) on every
  // platform, so the strict assertions cover readability and failures;
  // the writable column is informational here.
  events = net.poll([a, b], 0)
  if typeof(events) != "array" or len(events) != 2 then
    net.close(a)
    net.close(b)
    return reportFail("poll", "expected two event rows, got " + typeof(events))
  end if
  if events[0][0] != a or events[1][0] != b then
    net.close(a)
    net.close(b)
    return reportFail("poll", "socket handles not echoed back")
  end if
  if events[0][1] or events[0][3] or events[1][1] or events[1][3] then
    net.close(a)
    net.close(b)
    return reportFail("poll", "unexpected readable/failed events on unused sockets")
  end if
  print "[OK] poll timeout 0 on two unused sockets: no readable/failed events"

  // A short timeout must wait and still report no readable/failed events.
  events = net.poll([a], 100)
  if typeof(events) != "array" or len(events) != 1 or events[0][1] or events[0][3] then
    net.close(a)
    net.close(b)
    return reportFail("poll", "unexpected result for 100 ms wait")
  end if
  print "[OK] poll waits out the timeout without readable/failed events"

  empty = net.poll([], 0)
  if typeof(empty) != "array" or len(empty) != 0 then
    net.close(a)
    net.close(b)
    return reportFail("poll", "empty socket list should yield an empty result")
  end if
  if not check(typeof(net.poll("x", 0)) == "void", "poll rejects non-array sockets") then ok = false end if
  if not check(typeof(net.poll([a], -1)) == "void", "poll rejects negative timeout") then ok = false end if
  if not check(typeof(net.poll([a], 2147483648)) == "void", "poll rejects oversized timeout") then ok = false end if
  if not check(typeof(net.poll([a], "x")) == "void", "poll rejects non-int timeout") then ok = false end if
  if not check(typeof(net.poll(["x"], 0)) == "void", "poll rejects non-socket handles") then ok = false end if

  net.close(a)
  net.close(b)
  return ok
end function

#if TARGET_OS == "minux"
function testLoopback()
  print "[SKIP] IPv6 loopback: no poll/IPv6 support on this target"
  return true
end function
#else
// Optional but stable on any system with an IPv6 stack: bind a listener on
// ::1, connect a client and confirm the listener reports readable via poll.
function testLoopback()
  server = _l6Socket(23, 1, 6)
  if server < 0 then
    print "[SKIP] IPv6 loopback: AF_INET6 sockets are unavailable on this system"
    return true
  end if
  addr = bytes(28, 0)
  addr[0] = 23
  addr[23] = 1
  if _l6Bind(server, addr, 28) != 0 then
    net.close(server)
    return reportFail("IPv6 loopback", "bind on ::1 failed")
  end if
  if _l6Listen(server, 1) != 0 then
    net.close(server)
    return reportFail("IPv6 loopback", "listen failed")
  end if
  name = bytes(28, 0)
  size = bytes(4, 0)
  size[0] = 28
  if _l6GetSockName(server, name, size) != 0 then
    net.close(server)
    return reportFail("IPv6 loopback", "getsockname failed")
  end if
  port = name[2] * 256 + name[3]
  if port < 1 then
    net.close(server)
    return reportFail("IPv6 loopback", "no port assigned")
  end if
  client = _l6Socket(23, 1, 6)
  if client < 0 then
    net.close(server)
    return reportFail("IPv6 loopback", "client socket failed")
  end if
  connectAddr = bytes(28, 0)
  connectAddr[0] = 23
  connectAddr[2] = (port >> 8) & 0xFF
  connectAddr[3] = port & 0xFF
  connectAddr[23] = 1
  if _l6Connect(client, connectAddr, 28) != 0 then
    net.close(client)
    net.close(server)
    return reportFail("IPv6 loopback", "connect to ::1 failed")
  end if
  events = net.poll([server], 5000)
  if typeof(events) != "array" or len(events) != 1 or events[0][1] != true then
    net.close(client)
    net.close(server)
    return reportFail("IPv6 loopback", "listener not reported readable by poll")
  end if
  accepted = try(net.tcpAccept(server))
  if typeof(accepted) == "error" then
    net.close(client)
    net.close(server)
    return reportFail("IPv6 loopback", "accept failed")
  end if
  net.close(client)
  net.close(accepted)
  net.close(server)
  print "[OK] IPv6 loopback listener on ::1 with connect, poll and accept"
  return true
end function
#endif

function main(args)
  if not net.init() then
    print "FAIL net.init"
    return 1
  end if
  failed = false
  if not testParseFormat() then failed = true end if
  if not testResolve() then failed = true end if
  if not testPoll() then failed = true end if
  if not testLoopback() then failed = true end if
  if failed then
    print "FAIL std.net ipv6"
    return 1
  end if
  print "OK std.net ipv6"
  return 0
end function
