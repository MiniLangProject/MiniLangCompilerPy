// Managed-language smoke program. Uses only std and the target's system math.
import std.math as math

struct Node
  next
  data
end struct

function makeCounter(start)
  value = start
  function add(delta)
    value = value + delta
    return value
  end function
  return add
end function

function main(args)
  next = makeCounter(40)
  text = "Grüße " + next(2)
  storage = bytes(text)
  node = Node(void, [text, storage, math.sqrt(6.25)])
  node.next = node
  gc_collect()
  print node.next.data[0]
  print decode(node.data[1])
  print node.data[2]
  print next(1)
  print "managed runtime: OK"
  return 0
end function
