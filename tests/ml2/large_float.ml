import std.bytes as bin

const SQUARE = 10000000000.0 * 10000000000.0
const FOURTH_POWER = SQUARE * SQUARE
const MAX_F32 = 340282346638528859811704183484516925440.0
const SUBNORMAL = 4.9406564584124654e-324

function product(a, b)
  return a * b
end function

function main(args)
  base = toFloat(10000000000)
  square = product(base, base)
  fourth = product(square, square)
  if SQUARE != 1.0e20 or square != SQUARE then return 1 end if
  if FOURTH_POWER != 1E+40 or fourth != FOURTH_POWER then return 2 end if
  if not (0 - fourth <= 0.125 and 0.125 <= fourth) then return 3 end if
  if 0 - (10000000000.0 * 10000000000.0) != -1e20 then return 4 end if
  if typeof(SQUARE) != "float" or typeof(square) != "float" then return 5 end if

  boundary = 1152921504606846976.0
  above = product(boundary, toFloat(1))
  below = product(boundary, toFloat(-2))
  minimum = product(boundary, toFloat(-1))
  if typeof(above) != "float" or above != boundary then return 6 end if
  if typeof(below) != "float" or below != -2305843009213693952.0 then return 7 end if
  if typeof(minimum) != "int" or minimum != -1152921504606846976 then return 8 end if

  if typeof(toNumber(boundary)) != "float" or toNumber(boundary) != boundary then return 14 end if

  payload = bytes(8)
  if not bin.writeF64LE(payload, 0, MAX_F32) then return 9 end if
  if payload != fromHex("000000e0ffffef47") or 0.5 > MAX_F32 then return 10 end if
  if not bin.writeF64LE(payload, 0, SUBNORMAL) then return 11 end if
  if payload != fromHex("0100000000000000") then return 12 end if
  if 1.0E-10 != 0.0000000001 or 0x1e != 30 then return 13 end if
  print "[OK] large floating-point values and decimal exponents"
  return 0
end function
