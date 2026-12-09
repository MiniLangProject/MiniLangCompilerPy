// Fixture copied into an isolated folder by check_thread_method_dispatch.py.
package dispatch_fixture

struct Names
  value
  function Start(first, second)
    return this.value + first + second
  end function
  function Stop()
    return this.value + 20
  end function
  function Join(first, second)
    return str(first) + ":" + str(second)
  end function
  function Status(first, second, third)
    return str(this.value) + ":" + str(first) + ":" + str(second) + ":" + str(third)
  end function
  function IsAlive(first)
    return this.value + first
  end function
  function Id(first, second)
    return this.value + first + second
  end function
  function LogicalId(first)
    return this.value + first
  end function
  function SetLogicalId(first, second)
    return this.value + first + second
  end function
  function Result(first, second)
    return this.value + first + second
  end function
  function Close()
    return this.value + 90
  end function
end struct

struct ZeroStatus
  value
  function Status()
    return this.value
  end function
end struct

struct Defaults
  value
  function Status(first = 3, second = 4)
    return this.value + first + second
  end function
  function Close(extra = 8)
    return this.value + extra
  end function
end struct

function makeNames(value)
  return Names(value)
end function

function makeZero(value)
  return ZeroStatus(value)
end function

// These receivers are unknown when a source-free library is compiled.
function statusThree(value, first, second, third)
  return value.Status(first, second, third)
end function
function statusZero(value)
  return value.Status()
end function
function closeZero(value)
  return value.Close()
end function
function stopZero(value)
  return value.Stop()
end function
