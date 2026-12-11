package demo.plugin
import "contract.so" as contract

current = void
initialized = bytes(131072, 11)

function createPlugin()
  global current
  if current is void then
    current = contract.makeCounter()
    current.payload = ["managed data from plugin", initialized]
    current.handler = function(value) => value + 41
  end if
  return current
end function
