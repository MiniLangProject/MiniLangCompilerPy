// SPDX-License-Identifier: Apache-2.0
//! Internal Apple Blocks ABI support with explicit native context ownership.
// Every heap block owns one reference to its native context. No managed heap
// address is captured. Apple may copy/dispose the block on any pthread.
package std._macos_blocks

import std._macos_security as cf

extern function _open(path as cstr, mode as i32) from "/usr/lib/libSystem.B.dylib" symbol "dlopen" returns ptr
extern function _symbol(handle as ptr, name as cstr) from "/usr/lib/libSystem.B.dylib" symbol "dlsym" returns ptr
extern function _allocate(count as u64, size as u64) from "/usr/lib/libSystem.B.dylib" symbol "calloc" returns ptr
extern function _free(address as ptr) from "/usr/lib/libSystem.B.dylib" symbol "free" returns void
extern function _copy(block as ptr) from "/usr/lib/libSystem.B.dylib" symbol "_Block_copy" returns ptr
extern function release(block as ptr) from "/usr/lib/libSystem.B.dylib" symbol "_Block_release" returns void

_system = 0
_stackClass = 0

function synchronized _class()
  global _system, _stackClass
  if _system == 0 then _system = _open("/usr/lib/libSystem.B.dylib", 5) end if
  if _system == 0 then return 0 end if
  if _stackClass == 0 then _stackClass = _symbol(_system, "_NSConcreteStackBlock") end if
  return _stackClass
end function

function _copyContext(destination, source)
  retainFunction = nativePointerRead(source + 40)
  nativeCall(retainFunction, "c:ptr->void", nativePointerRead(source + 32))
end function

function _disposeContext(block)
  descriptor = nativePointerRead(block + 24)
  releaseFunction = nativePointerRead(block + 48)
  nativeCall(releaseFunction, "c:ptr->void", nativePointerRead(block + 32))
  _free(descriptor)
end function

/// Create a retained heap block. The descriptor and signature belong to its
/// final dispose helper; additional Block_copy calls share that heap block.
/// retainContext/releaseContext must be C ptr->void callbacks and must not
/// capture managed state. On failure this function acquires no context ref.
function create(invoke, context, retainContext, releaseContext, signature)
  isa = _class()
  if isa == 0 or invoke == 0 or retainContext == 0 or releaseContext == 0 then return 0 end if
  encoded = bytes(signature)
  descriptor = _allocate(1, 41 + len(encoded))
  literal = _allocate(1, 56)
  if descriptor == 0 or literal == 0 then
    if descriptor != 0 then _free(descriptor) end if
    if literal != 0 then _free(literal) end if
    return 0
  end if
  cf.writeSize(descriptor + 8, 56)
  nativePointerWrite(descriptor + 16, nativeCallback(_copyContext, "c:ptr,ptr->void"))
  nativePointerWrite(descriptor + 24, nativeCallback(_disposeContext, "c:ptr->void"))
  nativePointerWrite(descriptor + 32, descriptor + 40)
  if len(encoded) > 0 then cf.copyNative(descriptor + 40, nativeBytesPtr(encoded), len(encoded)) end if
  nativePointerWrite(literal, isa)
  cf.writeSize(literal + 8, 0x42000000)
  nativePointerWrite(literal + 16, invoke)
  nativePointerWrite(literal + 24, descriptor)
  nativePointerWrite(literal + 32, context)
  nativePointerWrite(literal + 40, retainContext)
  nativePointerWrite(literal + 48, releaseContext)
  copied = _copy(literal)
  _free(literal)
  if copied == 0 then _free(descriptor) end if
  return copied
end function

function context(block) return nativePointerRead(block + 32) end function

/// Invoke the synchronous completion block supplied by Security.framework.
/// It is borrowed for this callback and must be completed exactly once.
function completeVerification(block, accepted)
  nativeCall(nativePointerRead(block + 16), "c:ptr,bool->void", block, accepted)
end function
