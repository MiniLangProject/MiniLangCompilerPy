binary struct Vertex
  x as f32
  y as f32
  z as f32
  material as u32
end struct

binary class Packet
  kind as u8 = 0
  count as u32 = 0

  function total()
    return this.kind + this.count
  end function
end class

binary class Counter
  value as i32 = 0

  function init(start as int)
    this.value = start
  end function
end class

binary class Scalar
  value as f32 = 0
end class

binary final class Fixed
  value as i16 = 2
end class

namespace Scene
  binary struct Marker
    code as u16
  end struct
end namespace

function readX(value)
  return value.x
end function

function setKind(value, number)
  value.kind = number
end function

function main(args)
  v = Vertex(1.5, 2.5, -3.25, 42)
  if v.x != 1.5 or v.y != 2.5 or v.z != -3.25 then return 1 end if
  if readX(v) != 1.5 then return 2 end if
  ctor = Vertex
  second = ctor(6.5, 7.5, 8.5, 9)
  if second.x != 6.5 or second.material != 9 then return 7 end if
  if not nativeIsBinaryStruct(v) or nativeBinarySize(v) != 16 then return 3 end if
  if nativeBinaryOffset(v, "material") != 12 or nativeBinaryPtr(v) == 0 then return 4 end if
  v.material = 77
  p = Packet(7, 123)
  p.kind = 9
  setKind(p, 10)
  if p.kind != 10 or p.total() != 133 or not (p is Packet) then return 5 end if
  packetCtor = Packet
  third = packetCtor(4, 8)
  if third.kind != 4 or third.total() != 12 then return 11 end if
  if typeof(try(Packet(256, 0))) != "error" then return 13 end if
  counter = Counter(41)
  if counter.value != 41 then return 6 end if
  counterCtor = Counter
  other = counterCtor(19)
  if other.value != 19 then return 12 end if
  scalar = Scalar(3)
  if scalar.value != 3.0 then return 8 end if
  fixed = Fixed()
  if fixed.value != 2 then return 9 end if
  marker = Scene.Marker(513)
  if marker.code != 513 or nativeBinarySize(marker) != 2 then return 10 end if
  print "[OK] binary layout"
  return 0
end function
