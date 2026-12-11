package demo.classes
import "contract.so" as contract

created = 0

class DynamicCounter
  value as int = 0

  function init()
    global created
    created = created + 1
    this.value = created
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

function createPlugin()
  instance = DynamicCounter()
  return instance.read()
end function
