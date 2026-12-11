package demo.classes
import "contract.so" as contract

created = 0

class DynamicCounter implements contract.ObservableCounter
  property value as int = 0
  event Changed(value as int)

  function init()
    global created
    created = created + 1
    this.value = created
  end function

  @[Plugin.Operation("increment", 10, true)]
  function increment()
    this.value = this.value + 10
    this.emit_Changed(this.value)
    return this.value
  end function

  function sum(a, b, c, d, e, f, g, h, i)
    return this.value + a + b + c + d + e + f + g + h + i
  end function

  function read()
    return this.value
  end function
end class

abstract class AbstractCounter
end class

class RequiredArgument
  value as int
end class

@[Plugin.Factory]
function createPlugin()
  instance = DynamicCounter()
  return instance.read()
end function
