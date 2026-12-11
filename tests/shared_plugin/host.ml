import "contract.so" as contract
import std.reflect.shared as shared

function use(counter as contract.Countable)
  return counter.increment()
end function

function main(args)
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
