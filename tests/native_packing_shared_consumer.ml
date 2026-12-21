// Loads native_packing_shared.so (packed or unpacked) through the normal
// imported-library path and prints one deterministic line.
import native_packing_shared as shared

function main(args)
  print "native shared total " + shared.packedTotal(10) + " / " + shared.packedLabel()
  return 0
end function
