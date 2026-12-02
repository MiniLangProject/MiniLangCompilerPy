binary struct Point
  x as i32
  y as i32
end struct

extern function GetCursorPos(out point as Point) from "user32.dll" symbol "GetCursorPos" returns bool

function main(args)
  return 0
end function
