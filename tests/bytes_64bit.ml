// 64-bit integer, IEEE-754 float and native-memory regressions for std.bytes.
import std.bytes as bin
import std.memory as mem

checks=0 failures=0

function check(value,label)
  global checks,failures
  checks=checks+1
  if not value then
    failures=failures+1
    print "[FAIL] "+label
  end if
end function

function bits(low,high)
  buffer=bin.alloc(8)
  bin.writeU64Parts(buffer,0,low,high)
  return buffer
end function

function main(args)
  buffer=bin.alloc(16)

  check(bin.writeU64LE(buffer,0,0),"writeU64LE zero")
  check(bin.readU64LE(buffer,0)==0,"readU64LE zero")
  check(bin.writeU64LE(buffer,0,42),"writeU64LE 42")
  check(bin.readU64LE(buffer,0)==42,"readU64LE 42")
  check(bin.writeU64LE(buffer,0,1152921504606846975),"writeU64LE max61")
  check(bin.readU64LE(buffer,0)==1152921504606846975,"readU64LE max61")
  check(bin.writeU64LE(buffer,0,-1),"writeU64LE -1")
  check(bin.toHex(bin.sub(buffer,0,8))=="ffffffffffffffff","-1 full word")
  check(bin.readI64LE(buffer,0)==-1,"readI64LE -1")
  check(bin.writeU64LE(buffer,0,-1152921504606846975-1),"writeU64LE -2^60")
  check(bin.toHex(bin.sub(buffer,0,8))=="00000000000000f0","-2^60 full word")
  check(bin.readI64LE(buffer,0)==-1152921504606846975-1,"readI64LE -2^60")
  check(bin.writeI64LE(buffer,0,-1234567890123),"writeI64LE negative")
  check(bin.readI64LE(buffer,0)==-1234567890123,"readI64LE negative")
  check(bin.writeI64LE(buffer,0,922337203685477580),"writeI64LE large")
  check(bin.readI64LE(buffer,0)==922337203685477580,"readI64LE large")
  check(bin.writeU64BE(buffer,0,81985529216486895),"writeU64BE")
  check(bin.toHex(bin.sub(buffer,0,8))=="0123456789abcdef","BE word order")
  check(bin.readU64BE(buffer,0)==81985529216486895,"readU64BE")

  // Full unsigned range stays split into two words.
  check(bin.writeU64Parts(buffer,0,4294967295,4294967295),"writeU64Parts all ones")
  parts=bin.readU64Parts(buffer,0)
  check(typeof(parts)=="array","readU64Parts type")
  check(parts[0]==4294967295,"readU64Parts low")
  check(parts[1]==4294967295,"readU64Parts high")
  check(typeof(bin.readU64LE(buffer,0))=="void","readU64LE above int range")
  check(bin.readI64LE(buffer,0)==-1,"readI64LE all ones")
  beBuffer=bin.alloc(8)
  bin.writeU64PartsBE(beBuffer,0,16909060,84281096)
  beparts=bin.readU64PartsBE(beBuffer,0)
  check(beparts[0]==16909060 and beparts[1]==84281096,"readU64PartsBE roundtrip")

  // IEEE-754 doubles, bit exact.
  check(bin.writeF64LE(buffer,0,1.5),"writeF64LE 1.5")
  check(bin.toHex(bin.sub(buffer,0,8))=="000000000000f83f","1.5 bits")
  check(bin.readF64LE(buffer,0)==1.5,"readF64LE 1.5")
  check(bin.writeF64LE(buffer,0,0.1),"writeF64LE 0.1")
  check(bin.toHex(bin.sub(buffer,0,8))=="9a9999999999b93f","0.1 bits")
  check(bin.readF64LE(buffer,0)==0.1,"readF64LE 0.1")
  check(bin.writeF64BE(buffer,0,3.25),"writeF64BE 3.25")
  check(bin.toHex(bin.sub(buffer,0,8))=="400a000000000000","3.25 BE bits")
  check(bin.readF64BE(buffer,0)==3.25,"readF64BE 3.25")
  check(bin.writeF64LE(buffer,0,-2.5),"writeF64LE -2.5")
  check(bin.readF64LE(buffer,0)==-2.5,"readF64LE -2.5")

  // Signed zero survives a decode/encode round trip (a -0.0 literal folds to 0).
  // `str` renders -0.0 as "-0." on Windows and "-0" on Linux, so the sign is
  // verified through the re-encoded bit pattern rather than the text.
  negativeZero=bin.readF64LE(bits(0,2147483648),0)
  check(negativeZero==0.0,"readF64LE -0.0 is zero")
  check(bin.writeF64LE(buffer,0,negativeZero),"writeF64LE -0.0")
  check(bin.toHex(bin.sub(buffer,0,8))=="0000000000000080","-0.0 bits")

  // Infinities, NaN and subnormals keep their patterns.
  check(bin.readF64LE(bits(0,2146435072),0)>1.0,"readF64LE +inf")
  check(bin.readF64LE(bits(0,4293918720),0)<-1.0,"readF64LE -inf")
  notANumber=bin.readF64LE(bits(1,2146435072),0)
  check(notANumber!=notANumber,"readF64LE NaN")
  check(bin.writeF64LE(buffer,0,notANumber),"writeF64LE NaN")
  check(bin.toHex(bin.sub(buffer,0,8))=="010000000000f07f","NaN payload bits")
  smallest=bin.readF64LE(bits(1,0),0)
  check(smallest>0.0,"readF64LE smallest subnormal")
  check(bin.writeF64LE(buffer,0,smallest),"writeF64LE subnormal")
  check(bin.toHex(bin.sub(buffer,0,8))=="0100000000000000","subnormal bits")

  // Single precision.
  check(bin.writeF32LE(buffer,0,1.5),"writeF32LE 1.5")
  check(bin.toHex(bin.sub(buffer,0,4))=="0000c03f","1.5f bits")
  check(bin.readF32LE(buffer,0)==1.5,"readF32LE 1.5")
  check(bin.writeF32LE(buffer,0,0.1),"writeF32LE 0.1")
  check(bin.toHex(bin.sub(buffer,0,4))=="cdcccc3d","0.1f bits")
  singleError=bin.readF32LE(buffer,0)-0.1
  check(singleError<0.00000001 and singleError>-0.00000001,"readF32LE 0.1 rounds to single")
  check(bin.writeF32BE(buffer,0,-2.5),"writeF32BE -2.5")
  check(bin.toHex(bin.sub(buffer,0,4))=="c0200000","-2.5f BE bits")
  check(bin.readF32BE(buffer,0)==-2.5,"readF32BE -2.5")
  singleInf=bin.alloc(4)
  bin.writeU32LE(singleInf,0,2139095040)
  check(bin.readF32LE(singleInf,0)>1.0,"readF32LE +inf")

  // Argument validation keeps the existing void/false contract.
  check(typeof(bin.readU64LE(buffer,9))=="void","readU64LE range")
  check(typeof(bin.readF64LE(buffer,9))=="void","readF64LE range")
  check(typeof(bin.readF32LE(buffer,13))=="void","readF32LE range")
  check(bin.writeU64LE(buffer,0,"x")==false,"writeU64LE type")
  check(bin.writeF64LE(buffer,9,1.0)==false,"writeF64LE range")
  check(bin.writeF32LE(buffer,0,"x")==false,"writeF32LE type")

  // Native buffers: std.memory wrappers copy in both directions.
  source=bin.alloc(6)
  bin.writeU16LE(source,0,4660)
  bin.writeU32LE(source,2,305419896)
  copy=mem.readNative(nativeBytesPtr(source),6)
  check(typeof(copy)=="bytes","readNative returns bytes")
  check(len(copy)==6,"readNative length")
  check(bin.toHex(copy)=="341278563412","readNative content")
  target=bin.alloc(6)
  check(mem.writeNative(nativeBytesPtr(target),copy)==6,"writeNative count")
  check(bin.toHex(target)=="341278563412","writeNative content")
  empty=mem.readNative(nativeBytesPtr(source),0)
  check(typeof(empty)=="bytes" and len(empty)==0,"readNative zero length")
  check(try(mem.readNative(0,4)) is error,"readNative null guard")
  check(try(mem.writeNative(0,copy)) is error,"writeNative null guard")
  check(try(mem.writeNative(nativeBytesPtr(target),"x")) is error,"writeNative type")

  if failures==0 then
    print "[OK] bytes 64-bit ("+str(checks)+" checks)"
    return 0
  end if
  print "FAILURES "+str(failures)+"/"+str(checks)
  return 1
end function
