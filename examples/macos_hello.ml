// Native scalar smoke program for --target macos-arm64.
// It also runs unchanged on the established x64 targets.
function fibonacci(value as int) returns int
  if value < 2 then return value end if
  return fibonacci(value - 1) + fibonacci(value - 2)
end function

function main(args)
  print "Hello from native MiniLang — Grüße!"
  print fibonacci(10)
  print -7 div 3
  print -7 % 3
  total = 0
  for index = 3 to 1
    total += index
  end for
  print total
  return 0
end function
