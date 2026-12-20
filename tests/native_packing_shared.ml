package native_packing_shared

// Shared-object fixture for the built-in ELF packer. The loader stub runs as
// DT_INIT, so every exported call works from packed and unpacked libraries.
function packedTotal(value as int) returns int
  total = 0
  index = 0
  while index <= value
    total = total + index
    index = index + 1
  end while
  return total
end function

function packedLabel() returns string
  return "native shared pack [OK]"
end function
