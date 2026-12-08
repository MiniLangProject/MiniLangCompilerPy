async function doubled(value as int) returns int
  return value * 2
end function

iterator function numbers(limit as int) returns int
  for i = 0 to limit
    yield i
  end for
end function

function main(args)
  one = doubled(10)
  two = doubled(value = 11)
  winner = select(one, two)
  if winner < 0 or winner > 1 then return 1 end if
  if await one != 20 or await two != 22 then return 2 end if
  values = numbers(4)
  if len(values) != 5 or values[4] != 4 then return 3 end if
  print "[OK] ML2 async and iterator"
  return 0
end function
