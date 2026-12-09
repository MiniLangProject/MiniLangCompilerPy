import import_values as values
import import_callbacks as callbacks

function main(args)
  if values.arithmetic.add(20, 22) != 42 then return 1 end if
  if values.withDefault(30) != 42 then return 2 end if
  if values.greeting("Classic") != "Hello, Classic" then return 3 end if
  numbers = [1, 2]
  alias = numbers
  values.changeFirst(numbers, 42)
  if alias[0] != 42 then return 4 end if
  counter = values.makeCounter(41)
  counter.write(42)
  if callbacks.readContract(counter) != 42 then return 5 end if
  captured = [30]
  reader = values.makeReader(captured)
  gc_collect()
  if callbacks.invokeAfterGc(reader, 12) != 42 then return 6 end if
  print "native-import-classic=ok"
  return 0
end function
