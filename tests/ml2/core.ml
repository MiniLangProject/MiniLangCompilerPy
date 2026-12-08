// This is an independently maintained Classic/Modern semantic pair.
calls = 0
trace = ""

function bound(value)
  global calls
  calls += 1
  return value
end function

function log(value)
  global trace
  trace = trace + str(value)
end function

function deferred()
  value = 1
  defer log(value)
  value = 2
  if true then
    defer log(value)
  end if
  log(3)
  return 7
end function

function sum(first as int, second as int = 2, rest...) returns int
  value = first + second
  for each item in rest
    value += item
  end for
  return value
end function

function main(args)
  total = 0
  for i = bound(3) to bound(1)
    if i == 2 then continue end if
    total += i
  end for
  if calls != 2 or total != 4 then return 1 end if
  total = 0
  for i = 0 to -1
    total += 1
  end for
  if total != 2 then return 2 end if
  i = 0
  loop
    i += 1
  end loop while i < 3
  while i < 5
    i += 1
  end while
  if i != 5 then return 3 end if
  switch i
    case 1, 2
      return 4
    end case
    case 3 to 5
      total = 10
    end case
    case default
      return 5
    end case
  end switch
  if total != 10 then return 6 end if
  value as int = 4
  value = "dynamic afterwards"
  var fixed as int = 6
  fixed += 1
  if value != "dynamic afterwards" or fixed != 7 then return 7 end if
  var values as array<int> = array<int>([2, 3])
  values[0] = values[0] + 5
  if values[0] != 7 then return 8 end if
  var nullable as string? = void
  if (nullable ?? "fallback") != "fallback" then return 9 end if
  twice = function(x as int) returns int => x * 2
  if twice(9) != 18 then return 10 end if
  if sum(second = 4, first = 5) != 9 or sum(1, 2, 3, 4) != 10 then return 11 end if
  if deferred() != 7 or trace != "321" then return 12 end if
  if not (fixed is int) or fixed is not int then return 13 end if
  text = "braces { } and // not a comment; \\ \q"
  if len(text) < 10 then return 14 end if
  print "[OK] ML2 core"
  return 0
end function
