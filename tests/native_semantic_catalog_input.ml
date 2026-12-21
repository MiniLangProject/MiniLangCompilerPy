package wire_fixture
interface Named
  function read() returns int
end interface
class Item implements Named
  value as int = 0
  function read() returns int
    return this.value
  end function
end class
function sample(value as int, extra as int = 3) returns int
  function nested(number as int) returns int
    return number + 1
  end function
  if value > 0 then return nested(value) + extra end if
  return 0
end function
function offset(value)
  return nativeBinaryOffset(value, "value")
end function
