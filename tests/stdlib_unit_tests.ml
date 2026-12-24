/*
   Copyright 2026 Nils Kopal

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

import std.assert as a
import std.core as c
import std.string as s
import std.string_builder as sb
import std.bytes as b
import std.encoding.hex as hx
import std.encoding.base64 as b64
import std.array as arr
import std.sort as sort
import std.random as rand
import std.math as m
import std.fmt as fmt
import std.time as t
import std.fs as fs
import std.ds.stack as stack
import std.ds.queue as queue
import std.ds.hashmap as hm
import std.ds.set as hset
import std.ds.list as list
import std.net as net
import std.uuid as uuid

#if TARGET_OS == "linux"
extern function _testHardLink(source as cstr, destination as cstr) from "libc.so.6" symbol "link" returns i32
#endif

synchronized _netInitReady = 0
synchronized _netInitGo = false
synchronized _netInitFailures = 0

function _netInitWorker()
  global _netInitReady, _netInitGo, _netInitFailures
  _netInitReady = _netInitReady + 1
  while not _netInitGo threadSleep(0) end while
  if net.init() != true then _netInitFailures = _netInitFailures + 1 end if
end function

function _testConcurrentNetInit()
  global _netInitReady, _netInitGo, _netInitFailures
  if net.cleanup() != true then return false end if
  _netInitReady = 0
  _netInitGo = false
  _netInitFailures = 0
  workers = []
  started = true
  for i = 1 to 16
    worker = Thread(_netInitWorker)
    workers = workers + [worker]
    if not worker.Start() then started = false; break end if
  end for
  if started then
    while _netInitReady < len(workers) threadSleep(0) end while
  end if
  _netInitGo = true
  for each worker in workers
    if worker.Join(10000) == false then started = false end if
    worker.Close()
  end for
  cleaned = net.cleanup()
  restored = net.init()
  return started and _netInitFailures == 0 and cleaned == true and restored == true
end function

function _assertNotError(v, msg)
  return a.assertTrue(typeof(v) != "error", msg)
end function

ok = true

function chk(v)
  global ok
  if not v then
    ok = false
  end if
end function

function times2(x)
  return x * 2
end function

function isSmall(x)
  // Avoid modulo here to stay compatible with older frontends.
  return x < 3
end function

function _sortPairLess(left, right)
  return left[0] < right[0]
end function

_fastSortComparisons = 0

function _compareDescending(left, right)
  global _fastSortComparisons
  _fastSortComparisons = _fastSortComparisons + 1
  return right - left
end function

function _skewedFastSortInput(n, descending)
  values = array(n)
  for i = 0 to n - 1
    if descending then values[i] = n - i - 1 else values[i] = i end if
  end for
  // Undo the swaps that quicksort would make if every midpoint pivot
  // belonged at the start of its partition.
  for i = n - 2 to 0
    midpoint = i + ((n - 1 - i) >> 1)
    temporary = values[i]
    values[i] = values[midpoint]
    values[midpoint] = temporary
  end for
  return values
end function

function _testFastSortDepthLimit()
  global _fastSortComparisons
  n = 2048
  ascending = _skewedFastSortInput(n, false)
  descending = _skewedFastSortInput(n, true)
  _fastSortComparisons = 0
  sort.sortFast(ascending)
  sort.sortFastBy(descending, _compareDescending)
  valid = true
  for i = 0 to n - 1
    if ascending[i] != i or descending[i] != n - i - 1 then valid = false end if
  end for
  chk(a.assertTrue(valid, "sortFast: heap fallback respects the comparator and subrange"))
  chk(a.assertTrue(_fastSortComparisons < 8 * n * 11, "sortFast: bounded comparisons on skewed pivots"))
end function

function add(
  a,
  b,
)
  return a + b
end function

function ret99()
  return 99
end function

function test_core_assert_result()
  chk(a.assertEq(c.min(5, 2), 2, "core: min"))
  chk(a.assertEq(c.max(5, 2), 5, "core: max"))
  chk(a.assertEq(c.clamp(5, 0, 3), 3, "core: clamp hi"))
  chk(a.assertEq(c.clamp(-2, 0, 3), 0, "core: clamp lo"))

  okHex = hx.decode("4142")
  chk(a.assertTrue(typeof(okHex) != "error", "error-system: decode ok"))
  chk(a.assertEq(hx.encode(okHex), "4142", "error-system: decode value"))

  caught = try(error(210, "Invalid hex string"))
  chk(a.assertEq(typeof(caught), "error", "error-system: try returns error"))
  chk(a.assertEq(caught.code, 210, "error-system: code"))
  chk(a.assertEq(caught.message, "Invalid hex string", "error-system: message"))

end function

function test_string_hex_bytes()
  chk(a.assertEq(str(123), "123", "string: str int"))
  chk(a.assertEq(str(true), "true", "string: str bool"))
  chk(a.assertEq(str("abc"), "abc", "string: str string"))
  chk(a.assertEq(s.repeat("ab", 3), "ababab", "string: repeat"))
  chk(a.assertEq(s.substr("hello", 1, 3), "ell", "string: substr"))
  chk(a.assertEq(s.trim("  hi  "), "hi", "string: trim"))
  chk(a.assertTrue(s.startsWith("hello", "he"), "string: startsWith"))
  chk(a.assertTrue(s.endsWith("hello", "lo"), "string: endsWith"))

  parts = s.split("a,b,c", ",")
  chk(a.assertEq(len(parts), 3, "string: split len"))
  chk(a.assertEq(parts[1], "b", "string: split item"))
  chk(a.assertEq(s.split("abc", ","), ["abc"], "string: split without separator"))
  chk(a.assertEq(s.split(",,", ","), ["", "", ""], "string: split consecutive separators"))
  chk(a.assertEq(s.join(["a", "b"], "-"), "a-b", "string: join"))
  chk(a.assertEq(s.replaceAll("aaab", "a", "x"), "xxxb", "string: replaceAll"))
  chk(a.assertEq(s.replaceFirst("aaab", "a", "x"), "xaab", "string: replaceFirst"))
  longHay = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxabcdefghijklmno---abcdefghijklmno"
  longNeedle = "abcdefghijklmno"
  chk(a.assertEq(s.indexOf(longHay, longNeedle, 0), 32, "string: indexOf long first"))
  chk(a.assertEq(s.indexOf(longHay, longNeedle, 33), 50, "string: indexOf long next"))
  chk(a.assertEq(s.lastIndexOf(longHay, longNeedle), 50, "string: lastIndexOf long"))
  chk(a.assertTrue(s.contains(longHay, longNeedle), "string: contains"))

  // new string helpers
  chk(a.assertTrue(s.isBlank(" \t\r\n"), "string: isBlank"))
  chk(a.assertEq(s.countOf("banana", "a"), 3, "string: countOf"))
  chk(a.assertEq(s.removeAll("aabbcc", "b"), "aacc", "string: removeAll"))
  chk(a.assertEq(s.reverse("abc"), "cba", "string: reverse"))
  chk(a.assertEq(s.toLowerAscii("HeLLo"), "hello", "string: toLowerAscii"))
  chk(a.assertEq(s.toUpperAscii("HeLLo"), "HELLO", "string: toUpperAscii"))
  chk(a.assertTrue(s.equalsIgnoreCaseAscii("AbC", "aBc"), "string: equalsIgnoreCaseAscii"))

  for each ch in ["0", "9"]
    chk(a.assertTrue(s.isDigitAscii(ch) and s.isAlnumAscii(ch) and not s.isAlphaAscii(ch), "string: ASCII digit " + ch))
  end for
  for each ch in ["A", "Z", "a", "z"]
    chk(a.assertTrue(s.isAlphaAscii(ch) and s.isAlnumAscii(ch) and not s.isDigitAscii(ch), "string: ASCII letter " + ch))
  end for
  for each ch in ["/", ":", "@", "[", "`", "{", "_", "", "12", "Az", "A9", "é", "９", "😀"]
    chk(a.assertFalse(s.isDigitAscii(ch) or s.isAlphaAscii(ch) or s.isAlnumAscii(ch), "string: outside ASCII classes [" + ch + "]"))
  end for
  chk(a.assertFalse(s.isDigitAscii(9) or s.isAlphaAscii(9) or s.isAlnumAscii(9), "string: ASCII helpers require a string"))

  bb = fromHex("00 11 aa ff")
  chk(a.assertEq(hx.encode(bb), "0011aaff", "hex: encode"))
  chk(a.assertEq(hx.encodeUpper(bb), "0011AAFF", "hex: encodeUpper"))

  bb2 = hx.decode("0011AAFF")
  chk(a.assertEq(hex(bb2), "0011aaff", "hex: decode"))
  chk(a.assertTrue(hx.isValid("00ff"), "hex: isValid true"))
  chk(a.assertFalse(hx.isValid("0xz"), "hex: isValid false"))

  cc = b.concat(fromHex("0011"), fromHex("2233"))
  chk(a.assertEq(hex(cc), "00112233", "bytes: concat"))
  chk(a.assertTrue(b.equals(fromHex("0011"), fromHex("00 11")), "bytes: equals"))
  chk(a.assertTrue(b.ctEquals(fromHex("deadbeef"), fromHex("DE AD BE EF")), "bytes: ctEquals"))
  chk(a.assertFalse(b.ctEquals(fromHex("00"), fromHex("00 00")), "bytes: ctEquals len mismatch"))
  chk(a.assertTrue(b.ctEquals(bytes(0), bytes(0)), "bytes: ctEquals empty"))
  chk(a.assertFalse(b.ctEquals(fromHex("01020304"), fromHex("01020305")), "bytes: ctEquals content mismatch"))
  chk(a.assertFalse(b.ctEquals(fromHex("01020304"), fromHex("0102030400")), "bytes: ctEquals four-byte boundary"))
  chk(a.assertFalse(b.ctEquals(fromHex("01020304050607"), fromHex("0102030405060700")), "bytes: ctEquals tail"))
  chk(a.assertFalse(b.ctEquals(fromHex("0102030405060708"), fromHex("010203040506070800")), "bytes: ctEquals two words"))
  chk(a.assertFalse(b.ctEquals(fromHex("010203040506070800"), fromHex("0102030405060708")), "bytes: ctEquals shorter right"))
  chk(a.assertFalse(b.ctEquals(fromHex("01020304"), bytes(0)), "bytes: ctEquals empty right"))
  chk(a.assertFalse(b.ctEquals("not bytes", bytes(0)), "bytes: ctEquals invalid type"))
  chk(a.assertTrue(b.startsWith(fromHex("00112233"), fromHex("0011")), "bytes: startsWith"))
  chk(a.assertTrue(b.endsWith(fromHex("00112233"), fromHex("2233")), "bytes: endsWith"))
  bh = bytes(longHay)
  bn = bytes(longNeedle)
  chk(a.assertEq(b.indexOf(fromHex("0011221122"), fromHex("1122"), 0), 1, "bytes: indexOf short first"))
  chk(a.assertEq(b.lastIndexOf(fromHex("0011221122"), fromHex("1122")), 3, "bytes: lastIndexOf short last"))
  chk(a.assertEq(b.indexOf(bh, bn, 0), 32, "bytes: indexOf long first"))
  chk(a.assertEq(b.indexOf(bh, bn, 33), 50, "bytes: indexOf long next"))
  chk(a.assertEq(b.compare(fromHex("0011"), fromHex("0011")), 0, "bytes: compare eq"))
  chk(a.assertEq(b.compare(fromHex("0011"), fromHex("0012")), -1, "bytes: compare lt"))
  chk(a.assertEq(b.compare(fromHex("0013"), fromHex("0012")), 1, "bytes: compare gt"))
  fillBuf = bytes(6, 0)
  b.fill(fillBuf, 0xAB)
  chk(a.assertEq(hex(fillBuf), "abababababab", "bytes: fill"))

  // bytes base64 helpers
  b64s = b64.toBase64(bytes("Hello"))
  chk(a.assertEq(b64s, "SGVsbG8=", "bytes: toBase64"))
  b64b = b64.fromBase64("SGVsbG8=")
  chk(a.assertEq(decode(b64b), "Hello", "bytes: fromBase64"))

  // bytes read/write integers
  tmp = bytes(8, 0)
  b.writeU16LE(tmp, 0, 0x1234)
  b.writeU16BE(tmp, 2, 0x1234)
  b.writeU32LE(tmp, 4, 0x89ABCDEF)
  chk(a.assertEq(b.readU16LE(tmp, 0), 0x1234, "bytes: readU16LE"))
  chk(a.assertEq(b.readU16BE(tmp, 2), 0x1234, "bytes: readU16BE"))
  chk(a.assertEq(b.readU32LE(tmp, 4), 0x89ABCDEF, "bytes: readU32LE"))

  // xor helpers
  x1 = fromHex("00 11 22 33")
  x2 = fromHex("FF 00 FF 00")
  x3 = b.xor(x1, x2)
  chk(a.assertEq(hex(x3), "ff11dd33", "bytes: xor"))
  b.xorInPlace(x1, x2)
  chk(a.assertEq(hex(x1), "ff11dd33", "bytes: xorInPlace"))
  xorWordsOk = true
  for size = 0 to 33
    left = bytes(size, 0)
    right = bytes(size, 0)
    if size > 0 then
      for index = 0 to size - 1
        left[index] = (index * 37 + 11) & 255
        right[index] = (index * 53 + 29) & 255
      end for
    end if
    result = b.xor(left, right)
    if len(result) != size then xorWordsOk = false end if
    if size > 0 then
      for index = 0 to size - 1
        if result[index] != (left[index] ^ right[index]) then xorWordsOk = false end if
      end for
    end if
    b.xorInPlace(left, right)
    if left != result then xorWordsOk = false end if
  end for
  chk(a.assertTrue(xorWordsOk, "bytes: xor words and tails"))
  aliasBytes = fromHex("001122334455667788")
  b.xorInPlace(aliasBytes, aliasBytes)
  chk(a.assertEq(hex(aliasBytes), "000000000000000000", "bytes: xorInPlace alias"))
end function

function test_string_builder()
  bld = sb.StringBuilder.new()
  chk(a.assertEq(bld.len(), 0, "stringBuilder: len initial"))
  bld.appendString("hello")
  bld.appendString(" ")
  bld.append(123)
  chk(a.assertEq(bld.toString(), "hello 123", "stringBuilder: append"))
  bld.appendLine("!")
  chk(a.assertEq(bld.toString(), "hello 123!\n", "stringBuilder: appendLine"))
  bld.clear()
  chk(a.assertEq(bld.len(), 0, "stringBuilder: len clear"))
  chk(a.assertEq(bld.toString(), "", "stringBuilder: clear"))

  bld2 = sb.StringBuilder.withCapacity(2)
  bld2.appendString("ab")
  bld2.appendString("cd")
  bld2.appendString("ef")
  chk(a.assertEq(bld2.toString(), "abcdef", "stringBuilder: growth"))

  bld3 = sb.StringBuilder.new()
  bld3.appendSlice("abcdef", 1, 3)
  chk(a.assertEq(bld3.toString(), "bcd", "stringBuilder: appendSlice"))
  filledBuilder = sb.StringBuilder.withCapacity(16)
  filledBuilder.appendString("1234567890abcdef")
  chk(a.assertEq(filledBuilder.toString(), "1234567890abcdef", "stringBuilder: exact-capacity conversion"))
end function

function test_array_sort_random()
  xs =[1, 2, 3, 4]
  ys = arr.map(xs, times2)
  chk(a.assertEq(ys[0], 2, "array: map"))

  sm = arr.filter(xs, isSmall)
  chk(a.assertEq(len(sm), 2, "array: filter len"))
  chk(a.assertEq(sm[0], 1, "array: filter item"))

  sum = arr.reduce(xs, add, 0)
  chk(a.assertEq(sum, 10, "array: reduce"))

  // new array helpers
  chk(a.assertEq(arr.length(xs), 4, "array: length"))
  chk(a.assertFalse(arr.isEmpty(xs), "array: isEmpty false"))
  chk(a.assertEq(arr.first(xs), 1, "array: first"))
  chk(a.assertEq(arr.last(xs), 4, "array: last"))
  chk(a.assertEq(arr.append([1, 2], 3)[2], 3, "array: append"))
  chk(a.assertEq(len(arr.concat([1],[2, 3])), 3, "array: concat"))
  mixed = ["first", [2, 3], void, 4]
  chk(a.assertEq(arr.copy(mixed), mixed, "array: copy mixed values"))
  chk(a.assertEq(arr.slice(mixed, -3, 2), [[2, 3], void], "array: negative slice mixed values"))
  chk(a.assertEq(arr.append(mixed, "last"), ["first", [2, 3], void, 4, "last"], "array: append mixed values"))
  chk(a.assertEq(arr.concat(mixed, ["last"]), ["first", [2, 3], void, 4, "last"], "array: concat mixed values"))

  sorted = sort.sort([3, 1, 2, 5, 4])
  chk(a.assertEq(sorted[0], 1, "sort: first"))
  chk(a.assertEq(sorted[4], 5, "sort: last"))

  // fast sort variants
  fast = sort.sortFast([9, 7, 8, 6])
  chk(a.assertEq(fast[0], 6, "sortFast: first"))
  chk(a.assertEq(fast[3], 9, "sortFast: last"))
  larger = array(40, 0)
  for i = 0 to 39 larger[i] = 39 - i end for
  fastLarger = sort.sortFast(larger)
  sortedLarger = true
  for i = 0 to 39
    if fastLarger[i] != i or larger[i] != i then sortedLarger = false end if
  end for
  chk(a.assertTrue(sortedLarger, "sortFast: partition handles integer pivot"))
  _testFastSortDepthLimit()
  pairs = array(50)
  for i = 0 to 49 pairs[i] = [i % 5, i] end for
  sort.sortBy(pairs, _sortPairLess)
  stable = true
  for i = 0 to 49
    if pairs[i][0] != i div 10 or pairs[i][1] != (i % 10) * 5 + (i div 10) then stable = false end if
  end for
  chk(a.assertTrue(stable, "sortBy: stable merge for larger arrays"))
  orderedPairs = array(64)
  for i = 0 to 63 orderedPairs[i] = [i div 8, i] end for
  sort.sortBy(orderedPairs, _sortPairLess)
  orderedStable = true
  for i = 0 to 63
    if orderedPairs[i][0] != i div 8 or orderedPairs[i][1] != i then orderedStable = false end if
  end for
  chk(a.assertTrue(orderedStable, "sortBy: ordered runs retain stable ties"))

  rng1 = rand.seeded(123)
  rng2 = rand.seeded(123)
  chk(a.assertEq(rng1.nextU32(), rng2.nextU32(), "random: deterministic"))

  // new rng helpers (range + shuffle deterministic)
  r1 = rand.seeded(7)
  v = r1.rangeInt(10, 20)
  chk(a.assertTrue(v >= 10 and v < 20, "random: rangeInt bounds"))

  a1 =[1, 2, 3, 4, 5]
  a2 =[1, 2, 3, 4, 5]
  rA = rand.seeded(9)
  rB = rand.seeded(9)
  rand.shuffleInPlace(rA, a1)
  rand.shuffleInPlace(rB, a2)
  chk(a.assertEq(a1, a2, "random: shuffleInPlace deterministic"))

  c1 = rand.choice(rand.seeded(11),["a", "b", "c"])
  chk(a.assertTrue(c1 == "a" or c1 == "b" or c1 == "c", "random: choice in set"))
end function

function test_math_fmt_time()
  chk(a.assertEq(m.abs(-5), 5, "math: abs int"))
  chk(a.assertEq(m.abs(-3.5), 3.5, "math: abs float"))
  chk(a.assertEq(typeof(1.5), "float", "float: immediate literal type"))
  chk(a.assertEq(1.5 + 2.25, 3.75, "float: immediate add"))
  chk(a.assertTrue(1.5 == 1.5, "float: immediate equality"))
  chk(a.assertEq(toNumber("1.5"), 1.5, "float: parsed immediate value"))
  chk(a.assertEq(typeof(toNumber("1.5")), "float", "float: parsed immediate type"))
  chk(a.assertEq(toFloat("2.0"), 2.0, "float: toFloat exact string value"))
  chk(a.assertEq(typeof(toFloat("2.0")), "float", "float: toFloat exact string type"))
  chk(a.assertEq(typeof(toFloat(2)), "float", "float: toFloat int type"))
  chk(a.assertEq(1.500000000000001, 1.500000000000001, "float: boxed fallback exact value"))
  chk(a.assertEq(typeof(1.500000000000001), "float", "float: boxed fallback type"))
  chk(a.assertEq(typeof(m.floor(2.0)), "float", "math: floor exact float type"))
  chk(a.assertEq(m.floor(2.0), 2.0, "math: floor exact float value"))
  chk(a.assertEq(typeof(m.ceil(2.0)), "float", "math: ceil exact float type"))
  chk(a.assertEq(m.ceil(-2.9), -2, "math: ceil negative"))
  chk(a.assertEq(typeof(m.trunc(2.0)), "int", "math: trunc exact float type"))
  chk(a.assertEq(m.trunc(-2.9), -2, "math: trunc negative"))
  chk(a.assertEq(typeof(m.round(2.0)), "int", "math: round exact float type"))
  chk(a.assertEq(m.round(2.5), 3, "math: round half away +"))
  chk(a.assertEq(m.round(-2.5), -3, "math: round half away -"))
  chk(a.assertEq(m.sign(-7), -1, "math: sign -"))
  chk(a.assertEq(m.sign(0), 0, "math: sign 0"))
  chk(a.assertEq(m.sign(9), 1, "math: sign +"))
  chk(a.assertEq(m.powi(2, 10), 1024, "math: powi"))
  chk(a.assertEq(m.gcd(54, 24), 6, "math: gcd"))
  chk(a.assertEq(m.lcm(6, 8), 24, "math: lcm"))

  // Trigonometric approximations and native transcendental functions.
  chk(a.assertApprox(m.sin(0.0), 0.0, 0.0001, "math: sin(0)"))
  chk(a.assertApprox(m.cos(0.0), 1.0, 0.0001, "math: cos(0)"))
  chk(a.assertApprox(m.sin(m.pi() / 2.0), 1.0, 0.01, "math: sin(pi/2)"))
  chk(a.assertApprox(m.cos(m.pi()), -1.0, 0.01, "math: cos(pi)"))

  chk(a.assertApprox(m.exp(0.0), 1.0, 0.0005, "math: exp(0)"))
  chk(a.assertApprox(m.sqrt(2.0) * m.sqrt(2.0), 2.0, 0.000000001, "math: sqrt native precision"))
  chk(a.assertEq(m.sqrt(-4.0), 0.0, "math: sqrt negative contract"))
  chk(a.assertApprox(m.ln(m.exp(0.75)), 0.75, 0.000000001, "math: ln/exp native precision"))
  chk(a.assertTrue(typeof(m.ln(-1.0)) == "void", "math: ln negative contract"))
  chk(a.assertApprox(m.ln(m.e()), 1.0, 0.01, "math: ln(e)"))
  chk(a.assertApprox(m.log10(1000.0), 3.0, 0.02, "math: log10"))

  chk(a.assertEq(fmt.padLeft("x", 3, "0"), "00x", "fmt: padLeft"))
  chk(a.assertEq(fmt.padRight("x", 3, "."), "x..", "fmt: padRight"))
  chk(a.assertEq(fmt.center("x", 3, "."), ".x.", "fmt: center"))
  chk(a.assertEq(fmt.quote("a\"b"), "\"a\\\"b\"", "fmt: quote"))
  chk(a.assertEq(fmt.quote("a\\b\n"), "\"a\\\\b\\n\"", "fmt: quote escapes"))
  longQuoteInput = s.repeat("x", 256) + "\n"
  chk(a.assertEq(fmt.quote(longQuoteInput), "\"" + s.repeat("x", 256) + "\\n\"", "fmt: quote large escape"))
  chk(a.assertEq(fmt.quote(s.repeat("ü", 128)), "\"" + s.repeat("ü", 128) + "\"", "fmt: quote large UTF-8"))
  chk(a.assertEq(fmt.repeat("ab", 3), "ababab", "fmt: repeat"))

  t1 = t.ticks()
  t.sleep(10)
  t2 = t.ticks()
  chk(a.assertTrue(t2 >= t1, "time: ticks monotonic"))
  oversizedSleepStart = t.ticks()
  t.sleep(2147483648)
  chk(a.assertTrue(t.elapsed(oversizedSleepStart, t.ticks()) < 1000, "time: oversized sleep is portable no-op"))
  dt = t.elapsed(t1, t2)
  chk(a.assertEq(typeof(dt), "int", "time: elapsed type"))
  chk(a.assertTrue(dt >= 0, "time: elapsed nonneg"))

  chk(a.assertEq(t.formatDuration(123), "123ms", "time: formatDuration ms"))
  chk(a.assertEq(t.formatDuration(3120), "3s 120ms", "time: formatDuration s"))
  chk(a.assertEq(t.formatDuration(125000), "2m 05s", "time: formatDuration m"))

  // --- calendar (deterministic) ---
  d0 = t.Date(2026, 2, 21)
  chk(a.assertEq(t.date.dayOfWeek(d0), 6, "date: dayOfWeek"))
  d7 = t.date.addDays(d0, 7)
  chk(a.assertEq(t.dateToString(d7), "2026-02-28", "date: addDays +7"))
  chk(a.assertEq(t.date.diffDays(d0, d7), 7, "date: diffDays"))

  tm0 = t.Time(13, 5, 10, 20)
  tm1 = t.clock.addMillis(tm0, 100)
  chk(a.assertEq(t.clockToString(tm1), "13:05:10.120", "time: addMillis"))

  dt0 = t.DateTime(d0, tm0)
  dt1 = t.datetime.addMillis(dt0, 100)
  chk(a.assertEq(t.datetimeToString(dt1), "2026-02-21 13:05:10.120", "datetime: addMillis"))

  dt2 = t.DateTime(d0, t.Time(23, 59, 59, 900))
  dt3 = t.datetime.addMillis(dt2, 200)
  chk(a.assertEq(t.datetimeToString(dt3), "2026-02-22 00:00:00.100", "datetime: carry day"))

  // unix conversion sanity
  epoch = t.DateTime(t.Date(1970, 1, 1), t.Time(0, 0, 0, 0))
  chk(a.assertEq(t.datetime.toUnixMillis(epoch), 0, "datetime: toUnixMillis epoch"))
  back = t.datetime.fromUnixMillis(0)
  chk(a.assertEq(t.datetimeToString(back), "1970-01-01 00:00:00.000", "datetime: fromUnixMillis"))

  // --- wall-clock (non-flaky) ---
  nowL = t.datetime.nowLocal()
  chk(a.assertTrue(t.datetime.isValid(nowL), "datetime: nowLocal valid"))
  nowU = t.datetime.nowUtc()
  chk(a.assertTrue(t.datetime.isValid(nowU), "datetime: nowUtc valid"))
end function

function test_fs_io()
  // A random per-process prefix keeps concurrent harnesses from modifying the
  // same fixture while still exercising relative-path behavior.
  suffix = try(uuid.v4())
  if typeof(suffix) == "error" then suffix = "fallback-" + t.ticks() end if
  prefix = "ml_stdlib_io_" + suffix
#if TARGET_OS == "minux"
  // Keep every generated leaf below the native NAME_MAX of 63 bytes.
  prefix = "mlio_" + suffix
#endif
  p_txt = prefix + ".txt"
  p_utf8 = prefix + "_utf8.txt"
  p_bin = prefix + ".bin"
  p_copy = prefix + "_copy.bin"
  p_move = prefix + "_move.bin"
  p_append = prefix + "_append.bin"
  p_large = prefix + "_large.bin"
  p_large_copy = prefix + "_large_copy.bin"
  p_hardlink = prefix + "_hardlink.bin"

  // text roundtrip
  w = try(fs.writeAllText(p_txt, "hello\nworld\n"))
  chk(_assertNotError(w, "fs: writeAllText ok"))
  chk(a.assertTrue(fs.exists(p_txt), "fs: exists true"))
  rtxt = try(fs.readAllText(p_txt))
  chk(_assertNotError(rtxt, "fs: readAllText ok"))
  chk(a.assertTrue(s.startsWith(rtxt, "hello"), "fs: readAllText content"))
  chk(a.assertTrue(fs.writeAllText(p_utf8, "Grüße") == true, "fs: UTF-8 text write"))
  chk(a.assertEq(fs.readAllText(p_utf8), "Grüße", "fs: UTF-8 text roundtrip"))

  names = try(fs.listDir("."))
  chk(_assertNotError(names, "fs: listDir ok"))
  chk(a.assertTrue(arr.contains(names, p_txt), "fs: listDir contains txt"))
  chk(a.assertTrue(arr.contains(names, p_bin) == false, "fs: listDir before bin"))

  lines = try(fs.readAllLines(p_txt))
  chk(_assertNotError(lines, "fs: readAllLines ok"))
  chk(a.assertEq(lines[0], "hello", "fs: readAllLines[0]"))
  chk(a.assertEq(lines[1], "world", "fs: readAllLines[1]"))

  // bytes roundtrip
  bb = fromHex("00 11 aa ff")
  wb = try(fs.writeAllBytes(p_bin, bb))
  chk(_assertNotError(wb, "fs: writeAllBytes ok"))
  rb = try(fs.readAllBytes(p_bin))
  chk(_assertNotError(rb, "fs: readAllBytes ok"))
  chk(a.assertEq(hex(rb), "0011aaff", "fs: bytes roundtrip"))
  chk(a.assertTrue(fs.appendAllBytes(p_bin, bytes([0, 255])) == true, "fs: appendAllBytes existing"))
  chk(a.assertEq(hex(fs.readAllBytes(p_bin)), "0011aaff00ff", "fs: appendAllBytes content"))
  chk(a.assertTrue(fs.appendAllBytes(p_append, bytes([4, 5])) == true, "fs: appendAllBytes creates file"))
  chk(a.assertTrue(fs.appendAllText(p_append, "A") == true, "fs: appendAllText to binary file"))
  chk(a.assertTrue(fs.readAllBytes(p_append) == bytes([4, 5, 65]), "fs: append preserves bytes"))

  // Cross the 1-MiB direct-read chunk boundary on both native backends.
  large = bytes(1048593, 65)
  large[1048592] = 66
  chk(a.assertTrue(fs.writeAllBytes(p_large, large) == true, "fs: large write"))
  chk(a.assertTrue(fs.readAllBytes(p_large) == large, "fs: large direct read"))
  largeText = fs.readAllText(p_large)
  chk(a.assertTrue(typeof(largeText) == "string" and len(largeText) == 1048593 and s.endsWith(largeText, "B"), "fs: large text read"))

  names2 = try(fs.listDir("."))
  chk(_assertNotError(names2, "fs: listDir after bin"))
  chk(a.assertTrue(arr.contains(names2, p_bin), "fs: listDir contains bin"))

  // file size
  sz = try(fs.fileSize(p_bin))
  chk(_assertNotError(sz, "fs: fileSize ok"))
  chk(a.assertEq(sz, 6, "fs: fileSize value"))

  // copy/move
  cp = try(fs.copyFile(p_bin, p_copy, true))
  chk(_assertNotError(cp, "fs: copyFile ok"))
  chk(a.assertTrue(fs.exists(p_copy), "fs: copy exists"))
  chk(a.assertTrue(fs.copyFile(p_large, p_large_copy, true) == true, "fs: large copy across chunk boundary"))
  chk(a.assertTrue(fs.readAllBytes(p_large_copy) == large, "fs: large copy preserves bytes"))
  rejectedCopy = try(fs.copyFile(p_large, p_large_copy, false))
  chk(a.assertTrue(typeof(rejectedCopy) == "error", "fs: copy refuses existing destination"))
#if TARGET_OS == "linux"
  sameFileCopy = try(fs.copyFile(p_large, p_large, true))
  chk(a.assertTrue(typeof(sameFileCopy) == "error", "fs: copy refuses same inode"))
  chk(a.assertTrue(fs.readAllBytes(p_large) == large, "fs: refused copy preserves source"))
  if _testHardLink(p_large, p_hardlink) == 0 then
    linkedCopy = try(fs.copyFile(p_large, p_hardlink, true))
    chk(a.assertTrue(typeof(linkedCopy) == "error", "fs: copy refuses hard-linked inode"))
    chk(a.assertTrue(fs.readAllBytes(p_large) == large, "fs: hard-link refusal preserves source"))
    chk(a.assertTrue(fs.delete(p_hardlink), "fs: delete hard link"))
  end if
#endif

  mv = try(fs.moveFile(p_copy, p_move, true))
  chk(_assertNotError(mv, "fs: moveFile ok"))
  chk(a.assertFalse(fs.exists(p_copy), "fs: moved src missing"))
  chk(a.assertTrue(fs.exists(p_move), "fs: moved dst exists"))

  // append helpers
  ap = fs.appendAllText(p_txt, "!!!")
  chk(_assertNotError(ap, "fs: appendAllText ok"))
  r2 = try(fs.readAllText(p_txt))
  chk(_assertNotError(r2, "fs: readAllText after append"))
  chk(a.assertTrue(s.endsWith(r2, "!!!"), "fs: appendAllText content"))

  // cleanup (delete treats already-missing as success)
  chk(a.assertTrue(fs.delete(p_txt), "fs: delete txt"))
  chk(a.assertTrue(fs.delete(p_utf8), "fs: delete UTF-8 txt"))
  chk(a.assertTrue(fs.delete(p_bin), "fs: delete bin"))
  chk(a.assertTrue(fs.delete(p_move), "fs: delete moved"))
  chk(a.assertTrue(fs.delete(p_append), "fs: delete appended"))
  chk(a.assertTrue(fs.delete(p_large), "fs: delete large"))
  chk(a.assertTrue(fs.delete(p_large_copy), "fs: delete large copy"))
  chk(a.assertFalse(fs.exists(p_txt), "fs: exists false"))
end function

function test_base64_ds()
  hello = bytes("Hello")
  e = b64.toBase64(hello)
  chk(a.assertTrue(typeof(e) == "string", "base64: toBase64 type"))
  chk(a.assertEq(e, "SGVsbG8=", "base64: toBase64"))
  chk(a.assertEq(b64.toBase64(bytes("M")), "TQ==", "base64: one byte padding"))
  chk(a.assertEq(b64.toBase64(bytes("Ma")), "TWE=", "base64: two byte padding"))
  chk(a.assertEq(b64.toBase64(bytes("Man")), "TWFu", "base64: full block"))

  d = b64.fromBase64(e)
  chk(a.assertTrue(typeof(d) == "bytes", "base64: fromBase64 type"))
  chk(a.assertEq(decode(d), "Hello", "base64: roundtrip"))

  // ignore whitespace
  d2 = b64.fromBase64("  SGVsbG8=\n")
  chk(a.assertEq(decode(d2), "Hello", "base64: whitespace ok"))

  inv = b64.fromBase64("!!")
  chk(a.assertTrue(typeof(inv) == "void", "base64: invalid -> void"))
  largeBase64Data = bytes(193, 65)
  largeBase64Text = b64.toBase64(largeBase64Data)
  chk(a.assertTrue(b.equals(b64.fromBase64(largeBase64Text), largeBase64Data), "base64: large padded roundtrip"))
  largeBase64Invalid = bytes(largeBase64Text)
  largeBase64Invalid[100] = 33
  chk(a.assertTrue(typeof(b64.fromBase64(decode(largeBase64Invalid))) == "void", "base64: large invalid input"))

  // ds.stack
  st = stack.Stack.new()
  chk(a.assertTrue(st.isEmpty(), "stack: isEmpty"))
  st.pushAll([1, 2, 3])
  chk(a.assertEq(st.len(), 3, "stack: len"))
  chk(a.assertEq(st.peekOr(0), 3, "stack: peekOr"))
  chk(a.assertEq(st.popOr(0), 3, "stack: popOr"))
  chk(a.assertEq(st.popOr(0), 2, "stack: popOr2"))
  chk(a.assertEq(st.popOr(0), 1, "stack: popOr3"))
  chk(a.assertTrue(st.isEmpty(), "stack: empty after pops"))

  // growth + LIFO under larger load
  for i = 0 to 255
    st.push(i)
  end for
  chk(a.assertEq(st.len(), 256, "stack: len after growth"))
  chk(a.assertEq(st.peekOr(0), 255, "stack: peek after growth"))

  okLifo = true
  i = 255
  while i >= 0
    v = st.pop()
    if v != i then
      okLifo = false
    end if
    i = i - 1
  end while
  chk(a.assertTrue(okLifo, "stack: lifo after growth"))
  chk(a.assertTrue(st.isEmpty(), "stack: empty after growth pops"))

  // fromArray / toArray
  st2 = stack.Stack.fromArray([9, 8, 7])
  chk(a.assertEq(st2.len(), 3, "stack: fromArray len"))
  chk(a.assertEq(st2.popOr(0), 7, "stack: fromArray pop"))
  st2Arr = st2.toArray()
  chk(a.assertEq(len(st2Arr), 2, "stack: toArray len"))
  chk(a.assertEq(st2Arr[0], 9, "stack: toArray[0]"))
  chk(a.assertEq(st2Arr[1], 8, "stack: toArray[1]"))

  // direct constructor compatibility (legacy payload shape)
  legacy = stack.Stack([4, 5])
  legacy.push(6)
  chk(a.assertEq(legacy.popOr(0), 6, "stack: legacy ctor push/pop"))
  chk(a.assertEq(legacy.popOr(0), 5, "stack: legacy ctor pop2"))
  chk(a.assertEq(legacy.popOr(0), 4, "stack: legacy ctor pop3"))
  chk(a.assertTrue(legacy.isEmpty(), "stack: legacy ctor empty"))

  // ds.queue
  q = queue.Queue.new()
  q.enqueue("a")
  q.enqueue("b")
  chk(a.assertEq(q.peek(), "a", "queue: peek"))
  chk(a.assertEq(q.dequeue(), "a", "queue: dequeue"))
  chk(a.assertEq(q.dequeue(), "b", "queue: dequeue2"))
  chk(a.assertTrue(q.isEmpty(), "queue: isEmpty"))
  wrapped = queue.Queue.withCapacity(8)
  for i = 0 to 7 wrapped.enqueue([i]) end for
  for i = 0 to 4 wrapped.dequeue() end for
  for i = 8 to 11 wrapped.enqueue([i]) end for
  chk(a.assertEq(wrapped.toArray(), [[5], [6], [7], [8], [9], [10], [11]], "queue: wrapped snapshot"))
  wrapped.clear()
  clearedSlots = true
  for i = 0 to wrapped.cap - 1
    if wrapped.buf[i] != 0 then clearedSlots = false end if
  end for
  chk(a.assertTrue(clearedSlots and wrapped.isEmpty(), "queue: clear releases wrapped values"))
  wrapped.enqueue("again")
  chk(a.assertEq(wrapped.dequeue(), "again", "queue: reusable after clear"))

  // ds.hashmap + set
  mp = hm.HashMap.new()
  chk(a.assertTrue(mp.set(1, "x"), "hashmap: set"))
  chk(a.assertTrue(mp.has(1), "hashmap: has"))
  chk(a.assertEq(mp.get(1), "x", "hashmap: get"))
  chk(a.assertTrue(mp.delete(1), "hashmap: delete"))
  chk(a.assertFalse(mp.has(1), "hashmap: has after delete"))
  chk(a.assertTrue(mp.set("alpha", 123), "hashmap: string set"))
  chk(a.assertTrue(mp.has("alpha"), "hashmap: string has"))
  chk(a.assertEq(mp.get("alpha"), 123, "hashmap: string get"))
  chk(a.assertTrue(mp.delete("alpha"), "hashmap: string delete"))
  chk(a.assertFalse(mp.has("alpha"), "hashmap: string has after delete"))
  growthProbe = hm.HashMap.withCapacity(16)
  for i = 0 to 10
    chk(a.assertTrue(growthProbe.set(i, i), "hashmap: fill below growth threshold"))
  end for
  chk(a.assertEq(growthProbe.cap, 16, "hashmap: initial bucket count"))
  chk(a.assertTrue(growthProbe.set(5, 99), "hashmap: update existing key"))
  chk(a.assertEq(growthProbe.cap, 16, "hashmap: update must not grow"))
  chk(a.assertEq(growthProbe.get(5), 99, "hashmap: updated value"))
  churnProbe = hm.HashMap.withCapacity(16)
  churnSucceeded = true
  for i = 0 to 255
    if not churnProbe.set(i, i) or not churnProbe.remove(i) then churnSucceeded = false end if
  end for
  chk(a.assertTrue(churnSucceeded, "hashmap: churn insert/remove"))
  chk(a.assertEq(churnProbe.count(), 0, "hashmap: churn leaves no entries"))
  chk(a.assertTrue(churnProbe.tombstones * 2 < churnProbe.cap, "hashmap: tombstones periodically rebuilt"))
  chk(a.assertTrue(churnProbe.set("final", 7), "hashmap: insert after churn"))
  chk(a.assertEq(churnProbe.get("final"), 7, "hashmap: lookup after churn"))
  highBits = hm.HashMap.withCapacity(16)
  for i = 0 to 127 highBits.set(i << 32, i) end for
  highBitsOk = true
  for i = 0 to 127
    if highBits.get(i << 32) != i then highBitsOk = false end if
  end for
  chk(a.assertTrue(highBitsOk, "hashmap: keys differing in high 32 bits"))

  hs = hset.HashSet.new()
  chk(a.assertTrue(hs.add(10), "set: add"))
  chk(a.assertTrue(hs.has(10), "set: has"))
  chk(a.assertTrue(hs.delete(10), "set: delete"))
  chk(a.assertFalse(hs.has(10), "set: has after delete"))
  chk(a.assertTrue(hs.add("beta"), "set: string add"))
  chk(a.assertTrue(hs.has("beta"), "set: string has"))
  chk(a.assertTrue(hs.delete("beta"), "set: string delete"))
  chk(a.assertFalse(hs.has("beta"), "set: string has after delete"))

  // ds.list
  lst = list.List.new()
  chk(a.assertTrue(lst.isEmpty(), "list: isEmpty"))
  lst.add(1)
  lst.push(2)
  lst.addAll([3, 4])
  chk(a.assertEq(lst.len(), 4, "list: len after addAll"))
  chk(a.assertEq(lst.first(), 1, "list: first"))
  chk(a.assertEq(lst.last(), 4, "list: last"))
  chk(a.assertEq(lst.get(1), 2, "list: get"))
  chk(a.assertTrue(lst.set(1, 20), "list: set ok"))
  chk(a.assertEq(lst.get(1), 20, "list: set value"))
  chk(a.assertTrue(lst.insert(2, 99), "list: insert"))
  chk(a.assertEq(lst.toArray(), [1, 20, 99, 3, 4], "list: toArray after insert"))
  chk(a.assertEq(lst.removeAt(2), 99, "list: removeAt"))
  chk(a.assertEq(lst.popOr(-1), 4, "list: popOr"))
  chk(a.assertEq(lst.toArray(), [1, 20, 3], "list: toArray final"))
  lst.reserve(64)
  chk(a.assertEq(lst.len(), 3, "list: len after reserve"))
  lst.clear()
  chk(a.assertTrue(lst.isEmpty(), "list: clear"))
  lst2 = list.List.fromArray(["a", "b", "c"])
  chk(a.assertEq(lst2.pop(), "c", "list: fromArray pop"))
  chk(a.assertEq(lst2.toArray(), ["a", "b"], "list: fromArray toArray"))
  largeValues = array(128, "tail")
  largeValues[0] = ["nested"]
  largeList = list.List.fromArray(largeValues)
  chk(a.assertTrue(largeList.insert(0, "head"), "list: large front insert"))
  chk(a.assertEq(largeList.get(1), ["nested"], "list: large insert preserves reference"))
  chk(a.assertEq(largeList.removeAt(0), "head", "list: large front remove"))
  chk(a.assertEq(largeList.get(0), ["nested"], "list: large remove preserves reference"))
  chk(a.assertTrue(largeList.insert(64, "middle"), "list: large middle insert"))
  chk(a.assertEq(largeList.removeAt(64), "middle", "list: large middle remove"))
  chk(a.assertEq(largeList.len(), 128, "list: large shift length"))
end function

function _tcpListenAny(backlog)
  // Stay below the platform's dynamic port range. Windows virtualization can
  // reserve more than 1,000 consecutive ephemeral ports, making a short scan
  // starting above 49151 flaky even when no application owns the ports.
  base = 20000 +(t.ticks() % 19000)
  p = base
  i = 0
  while i < 200
    // std.net now returns either a value or an error(...) value.
    rr = try(net.tcpListen(p, backlog))
    if typeof(rr) != "error" then
      return [rr, p]
    end if
    p = p + 1
    i = i + 1
  end while
  return error(200, "no free TCP port")
end function

function _udpBindAny()
  base = 20000 +(t.ticks() % 19000)
  p = base
  i = 0
  while i < 200
    // Winsock does not guarantee that one socket can be rebound after a failed
    // bind. Use a fresh candidate so an occupied first port cannot poison all
    // following attempts.
    candidate = try(net.udpOpen())
    if typeof(candidate) == "error" then return candidate end if
    rr = try(net.udpBind(candidate, p))
    if typeof(rr) != "error" then
      return [candidate, p]
    end if
    net.close(candidate)
    p = p + 1
    i = i + 1
  end while
  return error(200, "no free UDP port")
end function

function test_net_tcp_udp()
  chk(a.assertTrue(_testConcurrentNetInit(), "net: concurrent init/cleanup lifecycle"))

  // Public APIs reject ports before sockaddr_in can truncate them to 16 bits.
  chk(a.assertTrue(typeof(try(net.tcpConnect("127.0.0.1", -1))) == "error", "net: tcpConnect rejects negative port"))
  chk(a.assertTrue(typeof(try(net.tcpListen(65536, 1))) == "error", "net: tcpListen rejects oversized port"))
  chk(a.assertTrue(typeof(try(net.tcpListenAddress("127.0.0.1", -1, 1))) == "error", "net: tcpListenAddress rejects negative port"))

#if TARGET_OS == "minux"
  // The native stack has no loopback interface. TCP/UDP payloads and TLS are
  // exercised against independent host peers by check_minux_network.py.
  udp = net.udpOpen()
  chk(a.assertTrue(typeof(udp) == "int", "net: native UDP socket"))
  chk(a.assertTrue(typeof(try(net.setReuseAddress(udp, true))) == "error", "net: MinUX explicitly rejects unsupported UDP reuse"))
  chk(a.assertEq(net.close(udp), true, "net: native UDP close"))
  chk(a.assertEq(net.cleanup(), true, "net: native cleanup"))
  print "[SKIP] localhost TCP/UDP round trips: MinUX has no loopback interface; use check_minux_network.py for host-peer coverage"
#else

  // TCP roundtrip on localhost
  lp = try(_tcpListenAny(8))
  chk(_assertNotError(lp, "net: tcpListenAny"))
  if typeof(lp) == "error" then
    return
  end if

  srv = lp[0]
  port = lp[1]

  duplicate = try(net.tcpListen(port, 1))
  chk(a.assertTrue(typeof(duplicate) == "error", "net: active listener owns its port exclusively"))
  if typeof(duplicate) != "error" then net.close(duplicate) end if

  cli = try(net.tcpConnect("127.0.0.1", port))
  chk(_assertNotError(cli, "net: tcpConnect"))
  if typeof(cli) == "error" then
    net.close(srv)
    return
  end if

  ar = try(net.tcpAcceptPeer(srv))
  chk(_assertNotError(ar, "net: tcpAcceptPeer"))
  if typeof(ar) == "error" then
    net.close(cli)
    net.close(srv)
    return
  end if

  acc = ar[0]
  peerIp = ar[1]
  chk(a.assertEq(peerIp, "127.0.0.1", "net: peerIp"))

  msg = "ping"
  sr = try(net.tcpSendAll(cli, msg))
  chk(_assertNotError(sr, "net: tcpSendAll"))
  if typeof(sr) == "error" then
    net.close(cli)
    net.close(acc)
    net.close(srv)
    return
  end if

  rr = try(net.tcpRecv(acc, 16))
  chk(_assertNotError(rr, "net: tcpRecv"))
  if typeof(rr) != "error" then
    chk(a.assertEq(decode(rr), "ping", "net: tcp payload"))
  end if

  sr2 = try(net.tcpSendAll(acc, "pong"))
  chk(_assertNotError(sr2, "net: tcpSendAll reply"))
  if typeof(sr2) == "error" then
    net.close(cli)
    net.close(acc)
    net.close(srv)
    return
  end if

  rr2 = try(net.tcpRecv(cli, 16))
  chk(_assertNotError(rr2, "net: tcpRecv client"))
  if typeof(rr2) != "error" then
    chk(a.assertEq(decode(rr2), "pong", "net: tcp reply"))
  end if

  receiveBuffer = bytes(8, 0xAA)
  chk(a.assertTrue(typeof(try(net.tcpRecvInto(acc, receiveBuffer, 7, 2))) == "error", "net: tcpRecvInto rejects invalid range"))
  chk(a.assertTrue(net.tcpSendAll(cli, bytes("view")) == 4, "net: tcp send for receive buffer"))
  chk(a.assertTrue(net.tcpRecvInto(acc, receiveBuffer, 0, 0) == 0, "net: tcpRecvInto zero count"))
  intoCount = try(net.tcpRecvInto(acc, receiveBuffer, 2, 4))
  chk(a.assertTrue(intoCount == 4 and receiveBuffer == bytes([0xAA, 0xAA, 118, 105, 101, 119, 0xAA, 0xAA]), "net: tcpRecvInto preserves guards"))
  chk(a.assertTrue(net.tcpSendAll(cli, bytes("full")) == 4, "net: tcp send exact receive length"))
  chk(a.assertTrue(net.tcpRecv(acc, 4) == bytes("full"), "net: tcpRecv full buffer"))

  net.tcpShutdown(cli, 2)
  net.tcpShutdown(acc, 2)
  net.close(cli)
  net.close(acc)
  net.close(srv)

  // UDP datagram
  u1 = try(net.udpOpen())
  chk(_assertNotError(u1, "net: udpOpen 1"))
  if typeof(u1) == "error" then
    return
  end if

  chk(a.assertTrue(typeof(try(net.udpBind(u1, -1))) == "error", "net: udpBind rejects negative port"))
  chk(a.assertTrue(typeof(try(net.udpSendTo(u1, "127.0.0.1", 65536, "x"))) == "error", "net: udpSendTo rejects oversized port"))

  boundUdp = try(_udpBindAny())
  chk(_assertNotError(boundUdp, "net: udpBindAny"))
  if typeof(boundUdp) == "error" then
    net.close(u1)
    return
  end if
  u2 = boundUdp[0]
  up = boundUdp[1]

  u3 = try(net.udpOpen())
  chk(_assertNotError(u3, "net: udpOpen duplicate probe"))
  if typeof(u3) != "error" then
    duplicateUdp = try(net.udpBind(u3, up))
    chk(a.assertTrue(typeof(duplicateUdp) == "error", "net: active UDP socket owns its port exclusively"))
    net.close(u3)
  end if

  // Explicit reuse must remain usable even though ordinary Windows UDP binds
  // request exclusive ownership. Both sockets opt in before either bind.
  reuseAttempted = false
  reuseWorked = false
  for reusePort = 39200 to 39300
    reuseFirst = try(net.udpOpen())
    reuseSecond = try(net.udpOpen())
    if typeof(reuseFirst) == "error" or typeof(reuseSecond) == "error" then
      if typeof(reuseFirst) != "error" then net.close(reuseFirst) end if
      if typeof(reuseSecond) != "error" then net.close(reuseSecond) end if
      break
    end if
    firstOption = try(net.setReuseAddress(reuseFirst, true))
    secondOption = try(net.setReuseAddress(reuseSecond, true))
    if typeof(firstOption) == "error" or typeof(secondOption) == "error" then
      net.close(reuseFirst); net.close(reuseSecond)
      break
    end if
    firstBind = try(net.udpBind(reuseFirst, reusePort))
    if typeof(firstBind) == "error" then
      net.close(reuseFirst); net.close(reuseSecond)
      continue
    end if
    reuseAttempted = true
    secondBind = try(net.udpBind(reuseSecond, reusePort))
    reuseWorked = typeof(secondBind) != "error"
    net.close(reuseFirst); net.close(reuseSecond)
    break
  end for
  chk(a.assertTrue(reuseAttempted and reuseWorked, "net: explicit UDP address reuse"))

  ur = try(net.udpSendTo(u1, "127.0.0.1", up, "hi"))
  chk(_assertNotError(ur, "net: udpSendTo"))
  if typeof(ur) == "error" then
    net.close(u1)
    net.close(u2)
    net.cleanup()
    return
  end if

  gr = try(net.udpRecvFrom(u2, 16))
  chk(_assertNotError(gr, "net: udpRecvFrom"))
  if typeof(gr) != "error" then
    chk(a.assertEq(decode(gr[0]), "hi", "net: udp payload"))
    chk(a.assertEq(gr[1], "127.0.0.1", "net: udp peerIp"))
  end if

  udpBuffer = bytes(6, 0xCC)
  chk(a.assertTrue(typeof(try(net.udpRecvFromInto(u2, udpBuffer, 5, 2))) == "error", "net: udpRecvFromInto rejects invalid range"))
  chk(a.assertTrue(net.udpSendTo(u1, "127.0.0.1", up, "uv") == 2, "net: udp send for receive buffer"))
  datagram = try(net.udpRecvFromInto(u2, udpBuffer, 2, 2))
  if typeof(datagram) != "error" then
    chk(a.assertTrue(datagram[0] == 2 and datagram[1] == "127.0.0.1" and udpBuffer == bytes([0xCC, 0xCC, 117, 118, 0xCC, 0xCC]), "net: udpRecvFromInto preserves guards"))
  else
    chk(a.assertTrue(false, "net: udpRecvFromInto returned error"))
  end if
  chk(a.assertTrue(net.udpSendTo(u1, "127.0.0.1", up, "xy") == 2, "net: udp send exact receive length"))
  exactDatagram = try(net.udpRecvFrom(u2, 2))
  chk(a.assertTrue(typeof(exactDatagram) == "array" and exactDatagram[0] == bytes("xy"), "net: udpRecvFrom full buffer"))

  net.close(u1)
  net.close(u2)
  net.cleanup()
#endif
end function

function test_gc_periodic()
  // Ensure periodic GC triggers under allocation pressure.
  before = heap_free_blocks()

  // Small limit so the allocator triggers GC during this test.
  gc_set_limit(64 * 1024)

  i = 0
  while i < 600
    bytes(4096, 0)
    i = i + 1
  end while

  after = heap_free_blocks()
  chk(a.assertTrue(after > before, "gc: periodic GC ran (free_blocks increased)"))
end function

function main(args)
  print "=== STD (UNIT) ==="

  test_core_assert_result()
  test_string_hex_bytes()
  test_string_builder()
  test_array_sort_random()
  test_math_fmt_time()
  test_fs_io()
  test_base64_ds()
  test_net_tcp_udp()

  if ok then
    print "=== DONE ==="
    return 0
  end if

  print "=== STDLIB: FAIL ==="
  return 1
end function
