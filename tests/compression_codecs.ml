/*
Copyright 2026 Nils Kopal

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

// Portable compression vectors, boundaries and hostile-input tests.
import std.assert as t
import std.bytes as by
import std.compress as compression
import std.compress.lz4 as lz4
import std.compress.rle as rle
import std.compress.deflate as deflate
import std.compress.gzip as gzip
import std.compress.zip as zip
import std.compress.zlib as zlib
import std.encoding.hex as hex

ok = true

function checkEq(actual, expected, label)
  global ok
  if not t.assertEq(actual, expected, label) then ok = false end if
end function

function checkTrue(value, label)
  global ok
  if not t.assertTrue(value, label) then ok = false end if
end function

function randomish(n)
  result = bytes(n, 0)
  state = 0x12345678
  i = 0
  while i < n
    state = (state ^ (state << 13)) & 0xFFFFFFFF
    state = (state ^ (state >> 17)) & 0xFFFFFFFF
    state = (state ^ (state << 5)) & 0xFFFFFFFF
    result[i] = state & 255
    i = i + 1
  end while
  return result
end function

function byteSequence(n)
  result = bytes(n, 0)
  i = 0
  while i < n
    result[i] = ((i * 73) ^ (i >> 3)) & 255
    i = i + 1
  end while
  return result
end function

function checkRoundtrip(input, label)
  rawLz4 = lz4.encode(input)
  checkEq(typeof(rawLz4), "bytes", label + " LZ4 encode")
  checkEq(lz4.decode(rawLz4, len(input)), input, label + " LZ4 decode")
  rawRle = rle.encode(input)
  checkEq(typeof(rawRle), "bytes", label + " RLE encode")
  checkEq(rle.decode(rawRle, len(input)), input, label + " RLE decode")
  fast = compression.fast(input)
  compact = compression.compact(input)
  checkEq(compression.decodedSize(fast), len(input), label + " fast size")
  checkEq(compression.decompress(fast, len(input)), input, label + " fast decode")
  checkEq(compression.decompress(compact, len(input)), input, label + " compact decode")
end function

function checkInteroperable()
  fixed = hex.decode("789ccb48cdc9c95728cf2fca4901001a0b045d")
  dynamic = hex.decode("789cedc6b10900200c04c055b2da0b010b0b0bf7c72552de559773776af54b455555555555555555555567fa015d0695d2")
  member = hex.decode("1f8b080000000000020acb48cdc9c95728cf2fca49010085114a0d0b000000")
  input = bytes("hello world")
  checkEq(zlib.decode(fixed, 11), input, "zlib fixed tree")
  checkEq(zlib.decode(dynamic, 5500), bytes(stringRepeat("alpha beta ", 500)), "zlib dynamic tree")
  checkEq(typeof(try(zlib.decode(dynamic, 5499))), "error", "zlib decoded size limit")
  checkEq(typeof(try(zlib.decode(slice(fixed, 0, len(fixed) - 1), 11))), "error", "zlib truncated trailer")
  fixed[len(fixed) - 1] = 0
  checkEq(typeof(try(zlib.decode(fixed, 11))), "error", "zlib checksum")
  checkEq(gzip.decode(member, 11), input, "gzip standard member")
  checkEq(gzip.decode(by.concat(member, member), 22), bytes("hello worldhello world"), "gzip concatenated members")
  checkEq(typeof(try(gzip.decode(by.concat(member, member), 21))), "error", "gzip combined output limit")
  checkEq(deflate.decode(deflate.encodeStored(bytes(0)), 0), bytes(0), "empty raw DEFLATE stream")
  repeated = bytes(stringRepeat("MiniLang portable DEFLATE ", 800))
  encoded = deflate.encode(repeated)
  checkTrue(len(encoded) < 400, "DEFLATE compresses repeated data")
  checkEq(deflate.decode(encoded, len(repeated)), repeated, "fixed-tree encoder emits matches")
  checkEq(gzip.decode(gzip.encode(repeated), len(repeated)), repeated, "gzip compressed roundtrip")
  checkEq(zlib.decode(zlib.encode(repeated), len(repeated)), repeated, "zlib compressed roundtrip")
  random = randomish(16384)
  checkEq(deflate.encode(random), deflate.encodeStored(random), "incompressible DEFLATE uses stored blocks")
  for each count in [65535, 65536]
    payload = byteSequence(count)
    checkEq(gzip.decode(gzip.encodeStored(payload), count), payload, "gzip stored block boundary " + count)
    checkEq(zlib.decode(zlib.encodeStored(payload), count), payload, "zlib stored block boundary " + count)
  end for
  pack = hex.decode("504b030414000000000000002100c2412435030000000300000003000000616263616263504b030414000000080000002100db3694b80700000009000000030000006465664b494d4b012300504b0102140014000000000000002100c24124350300000003000000030000000000000000000000800100000000616263504b0102140014000000080000002100db3694b80700000009000000030000000000000000000000800124000000646566504b05060000000002000200620000004c0000000000")
  archive = zip.open(pack)
  checkEq(len(archive.entries), 2, "ZIP central directory")
  checkEq(archive.entries[1].name, "def", "ZIP name")
  checkEq(archive.read(0, 3), bytes("abc"), "ZIP stored entry")
  checkEq(archive.read(1, 9), bytes("defdefdef"), "ZIP compressed entry")
  checkEq(typeof(try(archive.read(1, 8))), "error", "ZIP entry limit")
  pack[33] = 0
  checkEq(typeof(try(archive.read(0, 3))), "error", "ZIP checksum")
end function

function main(args)
  checkInteroperable()
  for each size in [0, 1, 2, 3, 4, 5, 12, 13, 14, 15, 16, 31, 127, 128, 129, 255, 256, 4096, 65536]
    checkRoundtrip(byteSequence(size), "sequence " + size)
  end for
  for each size in [13, 14, 15, 16, 17, 18, 19, 20, 21, 31, 32, 33, 63, 64, 65]
    repeated = bytes(size, 65)
    checkEq(lz4.decode(lz4.encode(repeated), size), repeated, "LZ4 repeated boundary " + size)
  end for
  checkRoundtrip(bytes(1024 * 1024, 0), "one MiB zeroes")
  checkRoundtrip(bytes(1024 * 1024, 65), "one MiB repeated")
  checkRoundtrip(randomish(8 * 1024 * 1024), "eight MiB randomish")
  checkRoundtrip(bytes("abcabcabcabcabcabcabc"), "short periodic")
  data = bytes(1024 * 1024, 0)
  for i = 0 to len(data) - 1
    data[i] = ((i >> 4) + i * 13) & 255
  end for
  checkRoundtrip(data, "one MiB patterned")
  checkTrue(len(compression.fast(bytes(65536, 0))) < 512, "LZ4 compresses repeated data")
  checkTrue(len(compression.compact(bytes(65536, 0))) < 512, "compact compresses repeated data")
  checkEq(compression.fast(bytes(0))[4], compression.RAW, "empty raw payload")
  checkEq(compression.compact(bytes(10, 0))[4], compression.RLE, "compact RLE selection")
  checkEq(compression.fast(randomish(4096))[4], compression.RAW, "incompressible raw fallback")

  known = bytes(5, 0)
  known[0] = 0x40
  known[1] = 65
  known[2] = 66
  known[3] = 67
  known[4] = 68
  checkEq(lz4.decode(known, 4), bytes("ABCD"), "standard LZ4 literal block")
  framedKnown = bytes([99, 0x40, 65, 66, 67, 68, 99])
  checkEq(lz4.decodeRange(framedKnown, 1, 5, 4), bytes("ABCD"), "LZ4 decode from framed range")
  checkEq(typeof(try(lz4.decodeRange(framedKnown, 3, 5, 4))), "error", "LZ4 rejects out-of-bounds range")
  checkEq(lz4.encode(bytes("ABCD")), known, "standard LZ4 literal encoding")
  checkEq(lz4.encode(bytes(0)), bytes(1, 0), "standard empty LZ4 block")
  matchBlock = bytes(10, 65)
  matchBlock[0] = 0x16
  matchBlock[2] = 1
  matchBlock[3] = 0
  matchBlock[4] = 0x50
  checkEq(lz4.decode(matchBlock, 16), bytes(16, 65), "standard LZ4 overlap match")

  checkEq(typeof(try(lz4.encode("not bytes"))), "error", "LZ4 argument validation")
  checkEq(typeof(try(lz4.decode(bytes(0), 0))), "error", "LZ4 rejects empty block")
  checkEq(typeof(try(lz4.decode(bytes(3, 0), 4))), "error", "LZ4 rejects zero offset")
  checkEq(typeof(try(lz4.decode(bytes(2, 0xFF), 4))), "error", "LZ4 rejects truncated lengths")
  checkEq(typeof(try(lz4.decode(lz4.encode(bytes(100, 0)), 99))), "error", "LZ4 output limit")
  checkEq(typeof(try(rle.decode(bytes(1, 0x80), 3))), "error", "RLE rejects truncated run")
  framedRle = bytes([99, 0x80, 65, 99])
  checkEq(rle.decodeRange(framedRle, 1, 2, 3), bytes("AAA"), "RLE decode from framed range")
  checkEq(typeof(try(rle.decodeRange(framedRle, -1, 2, 3))), "error", "RLE rejects negative range")
  checkEq(typeof(try(rle.decode(bytes(1, 0x01), 2))), "error", "RLE rejects truncated literal")
  checkEq(typeof(try(rle.decode(rle.encode(bytes(100, 0)), 99))), "error", "RLE output limit")
  checkEq(typeof(try(compression.decompress(compression.fast(bytes(64, 0)), 63))), "error", "container output cap")
  checkEq(typeof(try(compression.compress(bytes(0), "unknown"))), "error", "container mode validation")
  checkEq(typeof(try(compression.decompress(bytes(0), 100))), "error", "container header validation")

  packed = compression.fast(byteSequence(257))
  packed[16] = packed[16] ^ 1
  checkEq(typeof(try(compression.decompress(packed, 257))), "error", "container detects payload corruption")
  packed = compression.fast(bytes(0))
  packed[4] = 99
  checkEq(typeof(try(compression.decompress(packed, 0))), "error", "container rejects unknown algorithm")
  packed = compression.fast(bytes(0))
  packed[5] = 1
  checkEq(typeof(try(compression.decompress(packed, 0))), "error", "container rejects unknown flags")
  malformedSafe = true
  for size = 0 to 511
    noise = randomish(size)
    result = try(lz4.decode(noise, 64))
    if typeof(result) == "bytes" and len(result) != 64 then malformedSafe = false end if
    result = try(rle.decode(noise, 64))
    if typeof(result) == "bytes" and len(result) != 64 then malformedSafe = false end if
  end for
  checkTrue(malformedSafe, "malformed blocks cannot escape the decoded size")
  if not ok then return 1 end if
  print "[OK] compression codecs"
end function
