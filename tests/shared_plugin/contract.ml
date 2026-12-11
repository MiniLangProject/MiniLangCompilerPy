package demo.contract

interface Countable
  function increment()
end interface

interface ObservableCounter extends Countable
  function subscribe_Changed(handler as function)
  function unsubscribe_Changed(handler as function)
  function sum(a, b, c, d, e, f, g, h, i)
end interface

class Counter implements Countable
  value as int = 0
  payload = void
  handler = void

  function increment()
    this.value = this.value + 1
    return this.value
  end function
end class

function makeCounter()
  return Counter()
end function
