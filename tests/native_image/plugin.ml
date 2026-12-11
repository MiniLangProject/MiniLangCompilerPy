function answer() returns int
  return 42
end function

namespace widgets
  function negative() returns int
    return -42
  end function

  interface Component
    function value() returns int
  end interface

  class Widget implements Component
    function value() returns int
      return 42
    end function
  end class
end namespace
