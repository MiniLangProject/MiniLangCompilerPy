import std.cli as cli
import std.encoding.csv as csv
import std.encoding.toml as toml
import std.log as log
import std.time.rfc3339 as timestamps

received = []

function record(entry)
  global received
  received = received + [entry]
end function

function check(condition, label)
  if condition then return true end if
  print "[FAIL] " + label
  return false
end function

function main(args)
  options = [cli.Option("verbose", "v", false), cli.Option("output", "o", true), cli.Option("tag", void, true)]
  parsed = cli.parse(["-vofile", "--tag=one", "--tag", "two", "input", "--", "-x"], options)
  ok = check(parsed.has("verbose") and parsed.get("output") == "file" and parsed.all("tag") == ["one", "two"] and parsed.positional == ["input", "-x"], "CLI options, repetition and separator")
  ok = check(typeof(try(cli.parse(["--verbose=1"], options))) == "error" and typeof(try(cli.parse(["-o", "--"], options))) == "error", "CLI invalid arguments") and ok
  values = [["a", "b", ""], ["quotes \"", "a,b", "two\r\nlines"], [""]]
  ok = check(csv.parse(csv.stringify(values)) == values and csv.parse("a,\n") == [["a", ""]] and csv.parse("") == [], "CSV quoting, multiline and empty fields") and ok
  ok = check(csv.parse("one\ttwo\n", "\t") == [["one", "two"]] and typeof(try(csv.parse("\"text\"rest"))) == "error", "CSV delimiter and invalid quoted field") and ok

  stamp = timestamps.parse("1970-01-01T01:00:00.0019+01:00")
  ok = check(stamp.unixMillis() == 1 and stamp.toString() == "1970-01-01T01:00:00.001+01:00", "RFC 3339 offset and precision") and ok
  unknown = timestamps.parse("1969-12-31t23:59:59.999-00:00")
  ok = check(not unknown.offsetKnown and unknown.unixMillis() == -1 and unknown.toString() == "1969-12-31T23:59:59.999-00:00", "unknown offset and pre-epoch") and ok
  beforeEpoch = timestamps.fromUnixMillis(-1)
  ok = check(beforeEpoch.toString() == "1969-12-31T23:59:59.999Z", "pre-epoch Unix milliseconds format as UTC") and ok
  ok = check(typeof(try(timestamps.parse("2025-02-29T12:00:00Z"))) == "error" and typeof(try(timestamps.parse("2026-01-01T12:00:00+25:00"))) == "error", "invalid RFC 3339 inputs") and ok

  logger = log.create(log.Level.WARNING, record)
  ok = check(not logger.info("hidden") and logger.warning("shown") and len(received) == 1, "log level and callback") and ok
  ok = check(received[0].level == log.Level.WARNING and stringEndsWith(log.format(received[0]), " WARNING shown"), "log fields and format") and ok

  config = "title = \"Mini\\u004Cang\"\nroot.path = 'C:\\abc'\n"
  config = config + "[database]\nports = [1_000, # example\r\n 0x7d1,]\nenabled = true\nfraction = +1.25e1\n"
  config = config + "bounds = {low = -1152921504606846976, high = 1152921504606846975}\n"
  config = config + "created = 1970-01-01 01:00:00+01:00\nclock = 01:02:03.456\n"
  config = config + "note = \"\"\"\nfirst\\\n   second\n\"\"\"\n"
  config = config + "[[servers]]\nname = 'a'\n[[servers]]\nname = 'b'\n[servers.tls]\nverify = true\n"
  document = toml.parse(config)
  database = document.get("database")
  root = document.get("root")
  ok = check(document.get("title") == "MiniLang" and root.get("path") == "C:\\abc" and database.get("ports") == [1000, 2001] and database.get("fraction") == 12.5 and database.get("enabled"), "TOML keys, strings and numbers") and ok
  bounds = database.get("bounds")
  ok = check(bounds.get("low") == -1152921504606846976 and bounds.get("high") == 1152921504606846975, "TOML integer boundary") and ok
  created = database.get("created")
  clock = database.get("clock")
  ok = check(created.unixMillis() == 0 and clock.millisecond == 456 and database.get("note") == "firstsecond\n", "TOML times and multiline continuation") and ok
  servers = document.get("servers")
  last = servers[1]
  tls = last.get("tls")
  ok = check(len(servers) == 2 and last.get("name") == "b" and tls.get("verify"), "TOML arrays of tables") and ok
  for each invalid in ["x=1\nx=2", "x=01", "x=1152921504606846976", "x=1__2", "x=0x", "x='bad\nline'", "a={b=1}\na.c=2", "[a]\n[a]", "x = [1 2]"]
    ok = check(typeof(try(toml.parse(invalid))) == "error", "TOML rejects " + invalid) and ok
  end for
  if not ok then return 1 end if
  print "OK application stdlib"
  return 0
end function
