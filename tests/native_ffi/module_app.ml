import callback_module as module
import std.reflect._native_image as native

function main(args)
  image = native.NativeImage(args[0])
  address = module.getCallback()
  image.withSymbol("register3", function(p) => nativeCall(p, "void(ptr)", address))
  gc_collect()
  result = image.withSymbol("fire3", function(p) => nativeCall(p, "i32()"))
  image.withSymbol("register3", function(p) => nativeCall(p, "void(ptr)", 0))
  image.close()
  if result != -33 then return 1 end if
  print "[OK] callback retained by native code from a loaded MiniLang module"
  return 0
end function
