import "contract.so" as contract
import std.reflect.shared as shared
import std.reflect.discovery as discovery

function use(counter as contract.Countable)
  return counter.increment()
end function

function exerciseEvent(counter as contract.ObservableCounter)
  total = 0
  function listen(value)
    total = total + value
  end function
  counter.subscribe_Changed(listen)
  counter.subscribe_Changed(listen)
  if use(counter) != 17 or total != 17 then return false end if
  counter.unsubscribe_Changed(listen)
  return use(counter) == 27 and total == 17 and
    counter.sum(1, 2, 3, 4, 5, 6, 7, 8, 9) == 72
end function

function setValue(counter, value)
  counter.value = value
end function

function checkReflection(path)
  manifest = discovery.inspectLibrary(path)
  if len(manifest.attributedFunctions) != 2 then return false end if
  method = manifest.attributedFunctions[0]
  factory = manifest.attributedFunctions[1]
  tags = method.attributes[0].arguments
  return method.name == "demo.classes.DynamicCounter.increment" and
    method.attributes[0].name == "Plugin.Operation" and tags[0] == "increment" and tags[1] == 10 and tags[2] == true and
    factory.name == "demo.classes.createPlugin" and factory.attributes[0].name == "Plugin.Factory" and
    manifest.types[0].propertyNames[0] == "value" and manifest.types[0].eventNames[0] == "Changed"
end function

function checkClasses(args)
  if not checkReflection(args[0]) then return 14 end if
  unopened = shared.loadLibrary(args[0], true)
  savedType = unopened.findType("demo.classes.DynamicCounter")
  if not unopened.close() or unopened.close() then return 15 end if
  if typeof(try(savedType.create())) != "error" then return 16 end if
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
  if not (first is contract.Countable) or second is contract.Countable then return 12 end if
  if not (first is contract.ObservableCounter) or first.value != 1 then return 13 end if
  first.value = 7
  if first.value != 7 or typeof(try(setValue(first, "bad value"))) != "error" then return 17 end if
  if not exerciseEvent(first) then return 18 end if
  wrongReceiver = try(cls.invoke0(second, "read"))
  if typeof(wrongReceiver) != "error" then return 11 end if
  abstractType = library.findType("demo.classes.AbstractCounter")
  absentConstructor = library.findType("demo.classes.RequiredArgument")
  rejected = try(abstractType.create())
  missing = try(absentConstructor.create())
  if typeof(rejected) != "error" or typeof(missing) != "error" then return 10 end if
  if library.close() or library.close() then return 19 end if
  if typeof(try(cls.create())) != "error" or typeof(try(library.findType(cls.name()))) != "error" then return 20 end if
  gc_collect()
  if not (first is contract.Countable) or use(first) != 37 then return 21 end if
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
