// Runtime tests for std/json: strict RFC 8259 parser, deterministic serializer,
// path access, type names, and the documented error contract (code 2701).
import std.json as json

checks = 0
failures = 0

function check(value, label)
  global checks, failures
  checks = checks + 1
  if not value then
    failures = failures + 1
    print "[FAIL] " + label
  end if
end function

// True when json.parse(doc) fails with error code 2701.
function isErr2701(doc)
  r = try(json.parse(doc))
  if typeof(r) != "error" then
    return false
  end if
  return r.code == 2701
end function

// Error message of json.parse(doc), or "NO-ERROR" when parsing succeeds.
function errMessage(doc)
  r = try(json.parse(doc))
  if typeof(r) != "error" then
    return "NO-ERROR"
  end if
  return r.message
end function

function main(args)
  // ---- type classification ------------------------------------------------
  check(json.typeName(json.parse("1")) == "int", "parse 1 is int")
  check(json.parse("1") == 1, "parse 1 value")
  check(json.typeName(json.parse("-42")) == "int", "parse -42 is int")
  check(json.parse("-42") == -42, "parse -42 value")
  check(json.typeName(json.parse("0")) == "int", "parse 0 is int")
  check(json.typeName(json.parse("1.0")) == "float", "1.0 is float")
  check(json.typeName(json.parse("1e2")) == "float", "1e2 is float")
  check(json.typeName(json.parse("2.5")) == "float", "2.5 is float")
  check(json.parse("2.5") == 2.5, "2.5 value")
  check(json.typeName(json.parse("true")) == "boolean", "true is boolean")
  check(json.parse("true") == true, "true value")
  check(json.parse("false") == false, "false value")
  check(json.typeName(json.parse("null")) == "null", "null is null")
  check(typeof(json.parse("null")) == "void", "null maps to void")
  check(json.typeName(json.parse("\"hi\"")) == "string", "string type")
  check(json.parse("\"hi\"") == "hi", "string value")
  check(json.typeName(json.parse("[]")) == "array", "empty array")
  check(len(json.parse("[]")) == 0, "empty array length")
  check(json.typeName(json.parse("{}")) == "object", "empty object")
  a = json.parse("[1,2,3]")
  check(json.typeName(a) == "array", "array type")
  check(len(a) == 3, "array length 3")
  check(a[1] == 2, "array element")

  // int range boundaries (built via toNumber: source literals near 2^60 are
  // unreliable, toNumber(string) is exact inside the int range).
  lo = toNumber("-1152921504606846976")
  hi = toNumber("1152921504606846975")
  check(json.parse("-1152921504606846976") == lo, "int lower bound")
  check(json.parse("1152921504606846975") == hi, "int upper bound")
  check(json.typeName(json.parse("1152921504606846976")) == "float",
        "2^60 becomes float")
  check(json.typeName(json.parse("9223372036854775808")) == "float",
        "2^63 becomes float")
  check(json.typeName(json.parse("12345678901234567890")) == "float",
        "20-digit integer becomes float")

  // Large magnitudes are parsed exactly (bit-assembled, no float arithmetic).
  check(json.stringify(json.parse("1500000000000000000")) == "1.5e+18",
        "1.5e18 renders")
  check(json.stringify(json.parse("1700000000000000000")) == "1.7e+18",
        "nanosecond timestamp renders")
  check(json.stringify(json.parse("9223372036854775808")) ==
        "9.223372036854776e+18", "2^63 renders")
  check(json.stringify(json.parse("12345678901234567890")) ==
        "1.2345678901234567e+19", "20-digit integer renders")
  check(json.stringify(json.parse("123456789012345678901234567890")) ==
        "1.2345678901234568e+29", "30-digit integer renders")
  ts = json.parse("1700000000000000000")
  check(json.parse(json.stringify(ts)) == ts, "large float round trip")

  // ---- number values -------------------------------------------------------
  check(json.parse("1e2") == 100, "1e2 value")
  check(json.parse("1E+2") == 100, "1E+2 value")
  check(json.parse("1.5e3") == 1500, "1.5e3 value")
  check(json.parse("-2.5") == -2.5, "-2.5 value")
  check(json.parse("0.000015") == 0.000015, "small float value")
  check(json.parse("0.5e1") == 5, "0.5e1 value")
  check(json.parse("-0.5") == -0.5, "-0.5 value")
  check(json.parse("-0") == 0, "-0 is zero")
  check(json.typeName(json.parse("-0.0")) == "float", "-0.0 is float")
  check(json.parse("-0.0") == 0, "-0.0 value")
  check(json.typeName(json.parse("1e308")) == "float", "1e308 parses")
  check(json.typeName(json.parse("1.7e308")) == "float", "1.7e308 parses")
  check(json.parse("1e-400") == 0, "1e-400 underflows to zero")
  check(json.typeName(json.parse("1e-400")) == "float", "underflow is float")
  check(json.stringify(json.parse("0.1")) == "0.1", "0.1 round trip")
  check(json.parse(json.stringify(json.parse("123.456"))) == 123.456,
        "123.456 round trip")
  check(isErr2701("1e400"), "1e400 overflow rejected")

  // ---- shortest round-trip formatting ---------------------------------------
  check(json.stringify(json.parse("0.30000000000000004")) ==
        "0.30000000000000004", "17-digit value keeps all digits")
  check(json.stringify(json.parse("5e-324")) == "5e-324",
        "smallest subnormal renders")
  check(json.stringify(json.parse("2.2250738585072014e-308")) ==
        "2.2250738585072014e-308", "smallest normal renders")
  check(json.stringify(json.parse("1.7976931348623157e308")) ==
        "1.7976931348623157e+308", "DBL_MAX renders")
  check(json.stringify(json.parse("1e17")) == "1e+17", "1e17 uses exponent form")
  check(json.stringify(json.parse("1e16")) == "10000000000000000.0",
        "1e16 uses fixed form")
  check(json.stringify(json.parse("1e-7")) == "1e-7", "1e-7 uses exponent form")
  check(json.stringify(json.parse("0.000001")) == "0.000001",
        "1e-6 uses fixed form")
  check(json.stringify(json.parse("-0.5")) == "-0.5", "negative float renders")
  check(json.stringify(json.parse("100.0")) == "100.0", "integral float keeps .0")
  check(json.stringify(json.parse("12345678901234567890")) ==
        json.stringify(json.parse("1.2345678901234567e19")), "equal values agree")
  check(json.parse("0.3") != json.parse("0.30000000000000004"),
        "distinct neighbours stay distinct")

  // ---- strings and escapes --------------------------------------------------
  check(json.parse("\"a\\nb\"") == "a\nb", "escape \\n")
  check(json.parse("\"a\\tb\"") == "a\tb", "escape \\t")
  check(json.parse("\"q\\\"q\"") == "q\"q", "escape quote")
  check(json.parse("\"s\\\\s\"") == "s\\s", "escape backslash")
  check(json.parse("\"s/s\"") == "s/s", "escape slash")
  check(json.parse("\"\\u0041\"") == "A", "escape \\u0041")
  check(json.parse("\"\\u00e9\"") == "é", "escape \\u00e9")
  v = json.parse("\"\\u20ac\"")
  check(len(v) == 3, "euro is 3 UTF-8 bytes")
  v = json.parse("\"\\ud83d\\ude00\"")
  check(len(v) == 4, "surrogate pair is 4 UTF-8 bytes")
  v = json.parse("\"Grüße 🌍\"")
  s1 = json.stringify(v)
  v2 = json.parse(s1)
  check(v2 == v, "raw UTF-8 round trip")
  check(len(v) == 12, "Grüße byte length")
  v = json.parse("\"\\u0000\"")
  check(len(v) == 1, "NUL escape yields one byte")

  // ---- escape() --------------------------------------------------------------
  check(json.escape("plain") == "plain", "escape plain")
  check(json.escape("") == "", "escape empty")
  check(json.escape("a\"b\\c\nd") == "a\\\"b\\\\c\\nd", "escape specials")
  check(json.escape("x\ty") == "x\\ty", "escape tab")
  check(json.escape("\u0001") == "\\u0001", "escape control byte")
  check(typeof(json.escape(42)) == "void", "escape non-string is void")
  tricky = "quote:\" backslash:\\ nl:\n tab:\t uni:€ emoji:é"
  v = json.parse("\"" + json.escape(tricky) + "\"")
  check(v == tricky, "escape/parse round trip")

  // ---- objects ----------------------------------------------------------------
  o = json.parse("{\"a\":1,\"a\":2}")
  check(o.get("a") == 2, "duplicate key: last wins")
  check(json.stringify(json.parse("{\"b\":1,\"a\":2,\"C\":3}")) ==
        "{\"C\":3,\"a\":2,\"b\":1}", "keys sorted by bytes")
  nested = json.parse("{\"a\":{\"b\":[10,{\"c\":true}]},\"z\":null}")
  check(json.get(nested, "a.b[1].c") == true, "get deep path")
  check(typeof(json.get(nested, "a.b[2]")) == "void", "get index out of range")
  check(typeof(json.get(nested, "a.x")) == "void", "get missing key")
  check(typeof(json.get(nested, "a.b[0].d")) == "void", "get through int")
  check(typeof(json.get(nested, "")) == "void", "get empty path")
  check(typeof(json.get(nested, "a..b")) == "void", "get malformed path")
  check(typeof(json.get(nested, 42)) == "void", "get non-string path")
  check(typeof(json.get(nested, "z")) == "void", "get null value is void")
  check(typeof(json.get(json.parse("{\"a\":1}"), "a[0]")) == "void",
        "get index through int is void")

  // ---- JSON-RPC 2.0 ------------------------------------------------------------
  req = json.parse("{\"jsonrpc\":\"2.0\",\"method\":\"sum\",\"params\":[2,3],\"id\":1}")
  check(json.get(req, "method") == "sum", "rpc method")
  check(json.get(req, "params[1]") == 3, "rpc params")
  check(json.get(req, "id") == 1, "rpc id")
  check(json.stringify(req) ==
        "{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"sum\",\"params\":[2,3]}",
        "rpc compact stringify")
  rs = json.stringify(req)
  req2 = json.parse(rs)
  check(json.stringify(req2) == rs, "rpc reparse stable")
  resp = json.parse("{\"jsonrpc\":\"2.0\",\"result\":42,\"id\":1,\"error\":null}")
  check(json.get(resp, "result") == 42, "rpc result")
  check(typeof(json.get(resp, "error")) == "void", "rpc null error field")

  // ---- stringify / stringifyPretty ----------------------------------------------
  check(json.stringify(json.parse("[1,2.5,true,null,\"x\",[],{}]")) ==
        "[1,2.5,true,null,\"x\",[],{}]", "compact mixed array")
  check(json.stringify(void) == "null", "stringify void")
  check(json.stringify(42) == "42", "stringify int")
  check(json.stringify(2.5) == "2.5", "stringify float")
  check(json.stringify(true) == "true", "stringify bool")
  check(json.stringify("s") == "\"s\"", "stringify string")
  check(json.stringify(json.parse("{\"b\":{\"d\":1,\"c\":2},\"a\":[3,1]}")) ==
        "{\"a\":[3,1],\"b\":{\"c\":2,\"d\":1}}", "nested sort")
  check(json.stringifyPretty(json.parse("{\"a\":[1]}")) ==
        "{\n  \"a\": [\n    1\n  ]\n}", "pretty default indent 2")
  check(json.stringifyPretty(json.parse("[1]"), 0) == "[\n1\n]",
        "pretty indent 0")
  check(json.stringifyPretty(json.parse("{\"a\":1}"), 4) ==
        "{\n    \"a\": 1\n}", "pretty indent 4")
  check(json.stringifyPretty(json.parse("{}")) == "{}", "pretty empty object")
  check(json.stringifyPretty(json.parse("[]")) == "[]", "pretty empty array")
  check(typeof(json.stringifyPretty(json.parse("1"), -1)) == "void",
        "pretty negative indent is void")

  // ---- tryParse --------------------------------------------------------------------
  check(json.typeName(json.tryParse("[1]")) == "array", "tryParse valid")
  check(typeof(json.tryParse("{")) == "void", "tryParse invalid is void")
  check(typeof(json.tryParse(42)) == "void", "tryParse non-string is void")

  // ---- typeName ---------------------------------------------------------------------
  check(json.typeName(void) == "null", "typeName void")
  check(json.typeName(true) == "boolean", "typeName bool")
  check(json.typeName(1) == "int", "typeName int")
  check(json.typeName(1.5) == "float", "typeName float")
  check(json.typeName("s") == "string", "typeName string")
  check(json.typeName([1]) == "array", "typeName array")
  check(json.typeName(json.parse("{}")) == "object", "typeName object")
  check(json.typeName(bytes(2)) == "unknown", "typeName bytes unknown")

  // ---- whitespace -------------------------------------------------------------------
  check(len(json.parse("  [1]  ")) == 1, "leading/trailing spaces")
  check(len(json.parse("\t\n\r [1] \r\n")) == 1, "all JSON whitespace")

  // ---- nesting depth ------------------------------------------------------------------
  doc512 = stringRepeat("[", 512) + "1" + stringRepeat("]", 512)
  check(json.typeName(json.parse(doc512)) == "array", "512 nested arrays ok")
  check(isErr2701(stringRepeat("[", 513) + "1" + stringRepeat("]", 513)),
        "513 nested arrays rejected")
  check(errMessage(stringRepeat("[", 513) + "1" + stringRepeat("]", 513)) ==
        "invalid JSON at byte 512: maximum nesting depth (512) exceeded",
        "depth error message")
  obj512 = stringRepeat("{\"a\":", 512) + "1" + stringRepeat("}", 512)
  check(json.typeName(json.parse(obj512)) == "object", "512 nested objects ok")
  check(isErr2701(stringRepeat("{\"a\":", 513) + "1" + stringRepeat("}", 513)),
        "513 nested objects rejected")
  mixed = stringRepeat("[", 300) + stringRepeat("{\"a\":", 212) + "1" +
          stringRepeat("}", 212) + stringRepeat("]", 300)
  check(json.typeName(json.parse(mixed)) == "array", "512 mixed levels ok")

  // ---- invalid documents -----------------------------------------------------------------
  check(isErr2701("{,}"), "empty key object")
  check(errMessage("{,}") == "invalid JSON at byte 1: expected string key",
        "object key error offset")
  check(isErr2701("[1,]"), "trailing comma array")
  check(errMessage("[1,]") == "invalid JSON at byte 3: unexpected character",
        "trailing comma offset")
  check(isErr2701("[1 2]"), "missing comma")
  check(isErr2701("{\"a\" 1}"), "missing colon")
  check(isErr2701("// comment"), "line comment rejected")
  check(isErr2701("/* block */"), "block comment rejected")
  check(isErr2701("# c"), "hash comment rejected")
  check(isErr2701("NaN"), "NaN literal rejected")
  check(isErr2701("Infinity"), "Infinity literal rejected")
  check(isErr2701("-Infinity"), "-Infinity literal rejected")
  check(isErr2701("\"abc"), "unterminated string")
  check(errMessage("\"abc") == "invalid JSON at byte 0: unterminated string",
        "unterminated string offset")
  check(isErr2701("\"\\\""), "unterminated escape")
  check(isErr2701("\"\\u12"), "truncated unicode escape")
  check(isErr2701("\"\\u12g4\""), "non-hex unicode escape")
  check(isErr2701("01"), "leading zero")
  check(errMessage("01") == "invalid JSON at byte 1: unexpected trailing characters",
        "leading zero offset")
  check(isErr2701("1e"), "missing exponent digit")
  check(errMessage("1e") == "invalid JSON at byte 2: expected digit in exponent",
        "exponent error offset")
  check(isErr2701("1."), "missing fraction digit")
  check(isErr2701(".5"), "missing integer part")
  check(isErr2701("+1"), "plus sign rejected")
  check(isErr2701("0x10"), "hex literal rejected")
  check(isErr2701("'a'"), "single quotes rejected")
  check(isErr2701("{a:1}"), "unquoted key rejected")
  check(isErr2701("{\"a\":}"), "missing value")
  check(isErr2701("["), "unterminated array")
  check(isErr2701("{\"a\""), "unterminated object")
  check(isErr2701(""), "empty document")
  check(isErr2701("   "), "whitespace-only document")
  check(errMessage("") == "invalid JSON at byte 0: unexpected end of input",
        "empty document offset")
  check(isErr2701("1 2"), "trailing data")
  check(errMessage("1 2") == "invalid JSON at byte 2: unexpected trailing characters",
        "trailing data offset")
  check(isErr2701("tru"), "truncated true literal")
  check(isErr2701("nul"), "truncated null literal")
  check(isErr2701("\"\\ud800\""), "lone high surrogate")
  check(errMessage("\"\\ud800\"") == "invalid JSON at byte 1: lone surrogate in string",
        "lone surrogate offset")
  check(isErr2701("\"\\udc00\""), "lone low surrogate")
  check(isErr2701("\"\\ud800x\""), "high surrogate without pair")
  check(isErr2701("\"\\ud83d\\u0041\""), "invalid low surrogate")
  check(isErr2701("\"a\tb\""), "raw tab in string")
  check(errMessage("\"a\tb\"") ==
        "invalid JSON at byte 2: control character in string",
        "control character offset")
  check(isErr2701("\"a" + decode(bytes(1, 13)) + "b\""), "raw CR in string")
  check(isErr2701(json.parse("\"ok\"") + " !"), "value plus junk")
  check(isErr2701(42), "parse non-string rejected")

  // ---- summary ----------------------------------------------------------------------------
  if failures > 0 then
    print "FAIL std.json (" + str(failures) + " of " + str(checks) + " checks failed)"
    return 1
  end if
  print "[OK] std.json (all " + str(checks) + " checks passed)"
  return 0
end function
