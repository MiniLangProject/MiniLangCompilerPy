// Independent Classic reference: ordinary while loops with explicit updates.
trace = ""
ticks = 0
notCalls = 0

struct Gate
  value as int
  operator not(value as Gate) returns bool
    global notCalls
    notCalls += 1
    return true
  end operator
end struct

function mark(value)
  global trace
  trace = trace + value
end function

function initialize() mark("I") return 0 end function
function condition(value) mark("C") return value < 3 end function
function advance(value) mark("U") return value + 1 end function
function badInit() mark("I") return error(774, "initializer") end function
function badCondition() mark("E") return error(773, "condition") end function
function badUpdate(value) mark("E") return error(772, "update") end function

function earlyReturn()
  if true then
    var value as int = initialize()
    while condition(value)
      mark("R")
      return 11
      value = advance(value)
    end while
  end if
  return -1
end function

function initFailure()
  if true then
    var value as int = badInit()
    while condition(value)
      mark("B")
      value = advance(value)
    end while
  end if
  return -1
end function

function conditionFailure()
  if true then
    var value as int = initialize()
    while badCondition()
      mark("B")
      value = advance(value)
    end while
  end if
  return -1
end function

function updateFailure()
  defer mark("D")
  if true then
    var value as int = initialize()
    while condition(value)
      mark("B")
      value = badUpdate(value)
    end while
  end if
  return -1
end function

function tick()
  global ticks
  ticks += 1
end function

function less(value, limit) return value < limit end function

function accumulated(limit as int = 3) returns int
  var total as int = 0
  if true then
    var value as int = 0
    while value < limit
      total += value
      value += 1
    end while
  end if
  return total
end function

lazy iterator function oddValues(limit as int) returns int
  if true then
    var value as int = 0
    while value < limit
      if value % 2 == 0 then
        value += 1
        continue
      end if
      yield value
      value += 1
    end while
  end if
end function

function main(args)
  global trace
  trace = ""
  if true then
    var value as int = initialize()
    while condition(value)
      mark("B")
      if value == 1 then
        value = advance(value)
        continue
      end if
      mark("X")
      value = advance(value)
    end while
  end if
  if trace != "ICBXUCBUCBXUC" then return 1 end if

  trace = ""
  if true then
    var value as int = initialize()
    while condition(value)
      mark("B")
      break
      value = advance(value)
    end while
  end if
  if trace != "ICB" then return 2 end if
  trace = ""
  if earlyReturn() != 11 or trace != "ICR" then return 3 end if

  trace = ""
  initError = try(initFailure())
  if initError.code != 774 or trace != "I" then return 4 end if
  trace = ""
  conditionError = try(conditionFailure())
  if conditionError.code != 773 or trace != "IE" then return 5 end if
  trace = ""
  updateError = try(updateFailure())
  if updateError.code != 772 or trace != "ICBED" then return 6 end if

  var total as int = 0
  if true then
    var first as int = 0
    var last as int = 4
    while first < last
      total += first * 10 + last
      first += 1
      last -= 1
    end while
  end if
  if total != 17 then return 7 end if

  var index as int = 9
  var other as int = 9
  trace = ""
  if true then
    mark("I")
    index = 0
    other = 0
    while index < 2
      mark("X")
      mark("A")
      index += 1
      mark("B")
      other += 2
    end while
  end if
  if trace != "IXABXAB" or index != 2 or other != 4 then return 8 end if

  var spin as int = 0
  while true
    spin += 1
    if spin == 4 then break end if
  end while
  while spin > 0
    spin -= 1
  end while
  if spin != 0 then return 9 end if
  spin += 1
  spin += 1
  spin -= 1
  spin -= 1
  if spin != 0 then return 10 end if

  total = 0
  if true then
    var outer as int = 0
    while outer < 3
      for inner = 1 to 3
        if inner == 2 then continue end if
        total += 1
      end for
      if outer == 1 then
        outer += 1
        continue
      end if
      total += 10
      outer += 1
    end while
  end if
  if total != 26 then return 11 end if

  total = 0
  if true then
    var selected as int = 0
    while selected < 3
      switch selected
        case 1
          selected += 1
          continue
        end case
        case default
          total += selected
        end case
      end switch
      total += 10
      selected += 1
    end while
  end if
  if total != 22 then return 12 end if

  total = 0
  if true then
    var outer as int = 0
    while outer < 3
      while true
        total += 1
        break 2
      end while
      total += 100
      outer += 1
    end while
  end if
  if total != 1 then return 13 end if

  if true then
    var scoped as int = 0
    while scoped < 2
      scoped += 1
    end while
  end if
  var scoped as int = 42
  if scoped != 42 then return 14 end if
  if true then
    var scopedIndex as int = 0
    while less(scopedIndex, 2)
      if true then
        var tick as int = 99
        var less as int = 99
        if tick + less != 198 then return 15 end if
      end if
      tick()
      scopedIndex += 1
    end while
  end if
  if ticks != 2 then return 16 end if

  if accumulated() != 3 or accumulated(limit = 4) != 6 then return 17 end if
  next = oddValues(6)
  if next() != 1 or next() != 3 or next() != 5 or next() != void then return 18 end if
  var gate as Gate = Gate(0)
  var visits as int = 0
  while gate
    visits += 1
    break
  end while
  if visits != 1 or notCalls != 0 then return 19 end if
  print "[OK] ML2 three-clause for"
  return 0
end function
