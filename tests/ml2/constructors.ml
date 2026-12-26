class Person
  private name as string
  age as int
  enabled as bool
  weight as float
  note as string?
  data
  visits as int = 7

  public function Person()
    this("unknown", 18)
  end function

  public function Person(name as string)
    this.name = name
  end function

  public function Person(age as int)
    this.age = age
  end function

  protected function Person(name as string, age as int)
    this.name = name
    this.age = age
  end function

  function label() returns string
    return this.name + "/" + this.age
  end function
end class

class Employee extends Person
  id as int

  function Employee(name as string, age as int, id as int = 1)
    super(name, age)
    this.id = id
  end function
end class

class Counter
  value as int
  function Counter(seed as int)
    this.value = seed + 1
  end function
end class

class Holder
  private person as Person

  private function Holder(person as Person)
    this.person = person
  end function

  public static function make(person as Person)
    return Holder(person)
  end function

  function read()
    return this.person.label()
  end function
end class

class Legacy
  value as int
  function init()
  end function
end class

class Required
  owner as Person
  function Required()
  end function
end class

class Point
  x as int
end class

class Offset extends Point
  function Offset(x as int)
    super(x)
  end function
end class

function makePerson(arg)
  return Person(arg)
end function

function main(args)
  a = Person()
  if a.label() != "unknown/18" or a.enabled or a.visits != 7 then return 1 end if
  if typeof(a.weight) != "float" or a.weight != 0.0 or a.note != void or a.data != void then return 2 end if
  if Person("Ada").label() != "Ada/0" or Person(42).label() != "/42" then return 3 end if
  if makePerson("Bea").label() != "Bea/0" or makePerson(17).label() != "/17" then return 4 end if
  factory = Person
  if factory(23).label() != "/23" or factory("Bob").label() != "Bob/0" then return 5 end if
  employee = Employee(age = 29, name = "Cal")
  if employee.id != 1 or employee.label() != "Cal/29" then return 6 end if
  if Holder.make(employee).read() != "Cal/29" then return 7 end if
  counter = Counter(10)
  if counter.value != 11 or Counter(12).value != 13 then return 8 end if
  if typeof(try(factory(true))) != "error" then return 9 end if
  if Legacy().value != 0 then return 10 end if
  missing = try(Required())
  if typeof(missing) != "error" or missing.code != 1308 then return 11 end if
  if Offset(9).x != 9 then return 12 end if
  print "[OK] overloaded class constructors"
  return 0
end function
