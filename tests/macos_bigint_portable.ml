import std.math.bigint as big

function main(args)
  modulus = big.fromDecimal("1000000016000000063")
  result = big.modPow(big.fromInt(2), big.fromInt(100), modulus)
  print big.toDecimal(result)
  return 0
end function
