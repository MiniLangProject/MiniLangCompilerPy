// Native library support must agree with the platform's real copy signature.
package copy_abi_fixture

#if TARGET_OS == "windows"
extern function copyMemory(destination as ptr, source as ptr, count as u64) from "kernel32.dll" symbol "RtlMoveMemory" returns void
#else
extern function copyMemory(destination as ptr, source as ptr, count as u64) from "libc.so.6" symbol "memmove" returns ptr
#endif

function copyCheck()
  source = bytes(7, 0)
  for i = 0 to 6
    source[i] = (i * 43) & 255
  end for
  destination = bytes(9, 204)
  target = nativeBytesPtr(destination) + 1
#if TARGET_OS == "windows"
  copyMemory(target, nativeBytesPtr(source), len(source))
#else
  returned = copyMemory(target, nativeBytesPtr(source), len(source))
  if returned != target then return error(7907, "memmove must return the destination pointer") end if
#endif
  if destination[0] != 204 or destination[8] != 204 then return error(7907, "copy changed a guard byte") end if
  for i = 0 to 6
    if destination[i + 1] != source[i] then return error(7907, "copy did not preserve the payload") end if
  end for
  return true
end function
