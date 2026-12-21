#if TARGET_OS != "linux"
#error "linux_float_format.ml requires the linux-x64 target"
#endif

// The Linux runtime must format doubles exactly like the Windows CRT's _gcvt:
// 15 significant digits, fixed notation while the decimal point stays inside
// them, a trailing dot on integral values and a three-digit exponent.
function main(args)
  if "" + 1.9999999 != "1.9999999" then return 1 end if
  if "" + 9.9999999 != "9.9999999" then return 2 end if
  if "" + (-9.9999999) != "-9.9999999" then return 3 end if
  if "" + 0.1 != "0.1" then return 4 end if
  if "" + 0.01 != "1.e-002" then return 5 end if
  if "" + (1.0 / 3.0) != "0.333333333333333" then return 6 end if
  if "" + 1000000000000000.0 != "1.e+015" then return 7 end if
  if "" + 100.0 != "100." then return 8 end if
  if "" + 123456789012344.5 != "123456789012345" then return 9 end if
  if "" + 0.00001 != "1.e-005" then return 10 end if
  if "" + 2.5 != "2.5" then return 11 end if
  if "" + (-0.25) != "-0.25" then return 12 end if
  print "[OK] Linux float formatting matches Windows"
  return 0
end function
