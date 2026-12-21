// User methods whose names overlap native Thread methods retain normal dispatch.
import dispatch_fixture as collisionLib

struct HostThree
  value
  function Status(first, second, third)
    return this.value + first + second + third
  end function
  function Stop()
    return this.value + 20
  end function
  function Close()
    return this.value + 90
  end function
end struct

struct HostZero
  value
  function Status()
    return this.value
  end function
end struct

trace = ""
checks = 0
function expect(condition, message)
  global checks
  if not condition then return error(7909, "Thread method dispatch: " + message) end if
  checks = checks + 1
end function
function observedReceiver(value)
  global trace
  trace = trace + "R"
  gc_collect()
  return value
end function
function argument(label, value)
  global trace
  trace = trace + label
  gc_collect()
  return value
end function
function statusOf(value)
  return value.Status()
end function
function closeOf(value)
  return value.Close()
end function
function stopOf(value)
  return value.Stop()
end function
function work(value)
  return value + 1
end function
function spinner()
  while true
    threadSleep(1)
  end while
end function

function main(args)
  global trace, checks
  dynamic = collisionLib.makeNames(10)
  expect(dynamic.Start(1, 2) == 13, "custom Start with two arguments")
  expect(stopOf(dynamic) == 30, "custom Stop with native arity")
  expect(dynamic.Join("not a timeout", 9) == "not a timeout:9", "custom Join does not validate Thread timeout")
  expect(dynamic.Status(1, 2, 3) == "10:1:2:3", "custom Status with three arguments")
  expect(dynamic.IsAlive(4) == 14, "custom IsAlive")
  expect(dynamic.Id(1, 2) == 13, "custom Id")
  expect(dynamic.LogicalId(4) == 14, "custom LogicalId")
  expect(dynamic.SetLogicalId(1, 2) == 13, "custom SetLogicalId")
  expect(dynamic.Result(1, 2) == 13, "custom Result")
  expect(closeOf(dynamic) == 100, "custom Close with native arity")

  named = collisionLib.Defaults(10)
  expect(named.Status() == 17, "custom Status default arguments")
  expect(named.Status(second = 9) == 22, "custom Status named argument and default")
  expect(named.Status(second = 9, first = 2) == 21, "custom Status reordered named arguments")
  expect(named.Close() == 18, "custom Close default argument")
  expect(named.Close(extra = 1) == 11, "custom Close named argument")

  trace = ""
  result = observedReceiver(collisionLib.makeNames(10)).Status(argument("A", "alpha"), argument("B", "beta"), argument("C", "gamma"))
  expect(result == "10:alpha:beta:gamma" and trace == "RABC", "dynamic receiver and rooted arguments evaluated once in order")
  expect(observedReceiver(dynamic).Close() == 100, "rooted receiver survives nested argument collection")

  host = HostThree(100)
  expect(collisionLib.statusThree(host, 1, 2, 3) == 106, "source-free library dispatch to host Status3")
  expect(collisionLib.closeZero(host) == 190, "source-free library dispatch to host Close0")
  expect(collisionLib.stopZero(host) == 120, "source-free library dispatch to host Stop0")
  expect(collisionLib.statusThree(dynamic, 1, 2, 3) == "10:1:2:3", "source-free library dispatch to library Status3")
  expect(collisionLib.statusZero(HostZero(23)) == 23, "source-free library dispatch to host Status0")
  expect(statusOf(collisionLib.makeZero(24)) == 24, "host dynamic dispatch to library Status0")

  worker = Thread(work, "original")
  expect(statusOf(worker) == "Created", "real Thread Status0 mixed with custom Status0")
  expect(not worker.IsAlive() and worker.Id() == 0, "real Thread creation state")
  expect(worker.LogicalId() == "original" and worker.SetLogicalId("renamed"), "real Thread logical identifiers")
  expect(not stopOf(worker), "real Thread Stop before Start")
  trace = ""
  failed = try(observedReceiver(worker).Status(argument("A", 1), argument("B", 2), argument("C", 3)))
  expect(typeof(failed) == "error" and trace == "RABC", "native signature errors preserve once-only argument evaluation")
  expect(typeof(try(worker.Join(-1))) == "error", "native timeout validation remains active")
  trace = ""
  expect(observedReceiver(worker).Start(argument("P", 41)) and trace == "RP", "real Thread receiver and argument evaluated once")
  expect(worker.Join(10000) and statusOf(worker) == "Completed", "real Thread Join and completion")
  expect(worker.Result() == 42 and worker.LogicalId() == "renamed", "real Thread payload and result")
  expect(closeOf(worker) and not closeOf(worker), "real Thread Close lifecycle")

  spin = Thread(spinner)
  expect(spin.Start(), "real Thread zero-argument Start")
  expect(stopOf(spin) and spin.Join(10000), "real Thread Stop and Join")
  expect(statusOf(spin) == "Stopped" and closeOf(spin), "real Thread stopped cleanup")
  expect(typeof(try(statusOf(42))) == "error", "non-object receiver reports ordinary method failure")
  expect(typeof(try(statusOf(void))) == "error", "void receiver reports ordinary method failure")
  print "THREAD METHOD DISPATCH PASS: " + checks + " checks"
  return 0
end function
