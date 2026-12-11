import "contract.so" as contract
import std.reflect.shared as shared

function use(counter as contract.Countable)
  return counter.increment()
end function

function checkClasses(args)
  library = shared.loadLibrary(args[0])
  cls = library.findType("demo.classes.DynamicCounter")
  if cls.name() != "demo.classes.DynamicCounter" then return 6 end if
  first = cls.create()
  gc_collect()
  if not cls.isInstance(first) or cls.isInstance(contract.makeCounter()) then return 7 end if
  secondLibrary = shared.loadLibrary(args[2])
  other = secondLibrary.findType("demo.second.DynamicCounter")
  second = other.create()
  if not other.isInstance(second) or other.isInstance(first) or cls.isInstance(second) then return 8 end if
  if cls.invoke0(first, "read") != 1 or library.create() != 2 then return 9 end if
  wrongReceiver = try(cls.invoke0(second, "read"))
  if typeof(wrongReceiver) != "error" then return 11 end if
  abstractType = library.findType("demo.classes.AbstractCounter")
  absentConstructor = library.findType("demo.classes.RequiredArgument")
  rejected = try(abstractType.create())
  missing = try(absentConstructor.create())
  if typeof(rejected) != "error" or typeof(missing) != "error" then return 10 end if
  print "plugin classes OK"
  return 0
end function

function main(args)
  if args[1] == "classes" then return checkClasses(args) end if
  if args[1] != "success" then
    failure = try(shared.loadLibrary(args[0]))
    if typeof(failure) != "error" then return 1 end if
    print failure.message
    return 0
  end if
  library = shared.loadLibrary(args[0])
  value = library.create()
  gc_collect()
  if not (value is contract.Counter) or not (value is contract.Countable) or use(value) != 1 then return 2 end if
  if value.payload[0] != "managed data from plugin" or value.payload[1][131071] != 11 then return 3 end if
  value = void
  gc_collect()
  value = library.create()
  if use(value) != 2 then return 4 end if
  handler = value.handler
  library = void
  value = void
  gc_collect()
  if handler(1) != 42 then return 5 end if
  print "shared managed plugin OK"
  return 0
end function
