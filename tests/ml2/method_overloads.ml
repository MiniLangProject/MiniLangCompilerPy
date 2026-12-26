interface Labels
  function label(x as int) returns string
end interface

class Base implements Labels
  function label(x as int) returns string
    return "int:" + x
  end function

  function label(x as string) returns string
    return "text:" + x
  end function

  function label(x as string, suffix as string = "?") returns string
    return "pair:" + x + suffix
  end function
  final function label(x as bool, suffix as string = "!") returns string
    return "bool" + suffix
  end function
  function pick(x as int, y) returns string
    return "left"
  end function
  function pick(x, y as int) returns string
    return "right"
  end function
end class

class Child extends Base
  override function label(x as int) returns string
    return super.label(x = x) + "!"
  end function

  function label(x as bytes) returns string
    return "bytes"
  end function

  function label(x as int, y as int) returns string
    return this.label(x) + "/" + y
  end function
end class

class Format
  // Source parameter names must survive the generated dispatcher.
  static function show(__ml_method_choice as int) returns string
    return "number:" + __ml_method_choice
  end function
  static function show(__ml_method_choice as string) returns string
    return "word:" + __ml_method_choice
  end function
end class

abstract class AbstractRenderer
  abstract function render(x as int) returns string
  function render(x as string) returns string
    return x
  end function
end class

class Renderer extends AbstractRenderer
  override function render(x as int) returns string
    return super.render("value:") + x
  end function
end class

function throughBase(value as Base, arg)
  return value.label(arg)
end function

function throughInterface(value as Labels)
  return value.label(5)
end function

function main(args)
  child = Child()
  if child.label(2) != "int:2!" then return 1 end if
  if child.label("two") != "text:two" then return 2 end if
  if child.label(2, 3) != "int:2!/3" then return 3 end if
  if throughBase(child, 4) != "int:4!" then return 4 end if
  if throughBase(child, "four") != "text:four" then return 5 end if
  if typeof(try(child.label([]))) != "error" then return 6 end if
  if child.label("a", "b") != "pair:ab" then return 7 end if
  if Format.show(2) != "number:2" or Format.show(__ml_method_choice = "x") != "word:x" then return 8 end if
  if child.label(bytes(1)) != "bytes" then return 9 end if
  if typeof(try(throughBase(child, bytes(1)))) != "error" then return 10 end if
  if typeof(try(child.pick(1, 2))) != "error" then return 11 end if
  if child.pick(1, "x") != "left" or child.pick("x", 1) != "right" then return 12 end if
  if throughInterface(child) != "int:5!" then return 13 end if
  if child.label(true) != "bool!" then return 14 end if
  renderer = Renderer()
  if renderer.render(7) != "value:7" then return 15 end if
  print "[OK] method overloads"
  return 0
end function
