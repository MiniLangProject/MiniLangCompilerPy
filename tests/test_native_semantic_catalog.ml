// Arguments: tests/native_semantic_catalog_input.ml and output metadata path.
import mlc.native_semantics as semantics
import mlc.native_module_metadata as metadata
import mlc.native_module_ast as ast
import mlc.native_module as wire
import mlc.minilang_parser as parser
import std.fs as fs

function same(a, b)
  if len(a) != len(b) then return false end if
  for i = 0 to len(a) - 1
    if a[i] != b[i] then return false end if
  end for
  return true
end function

function has(catalog, key)
  for each pair in catalog
    if pair[0] == key then return true end if
  end for
  return false
end function

function main(args)
  source = fs.readAllText(args[0])
  program = parser.parse_program(source, args[0])
  if typeof(program) != "array" then print "parse failed"; return 1 end if
  before = ast.encode(program)
  record = metadata.source_record("p:wire_fixture", "wire_fixture", program)
  if typeof(record) != "array" then return 2 end if
  after = ast.encode(program)
  if not same(before, after) then print "source AST mutated"; return 3 end if
  fs.writeAllBytes(args[1], wire.encode_data(record))
  requested = []
  for i = 0 to 199
    requested = requested + ["method:requested" + i + ":0"]
  end for
  prepared = semantics.prepare(program, requested)
  if typeof(prepared) != "array" then return 4 end if
  for i = 0 to 199
    if not has(prepared[1], "method:requested" + i + ":0") then print "rehash lost key"; return 5 end if
  end for
  for each key in ["binary:offset:value", "binary:size", "call:1", "call:2", "get:value", "is:wire_fixture.Item"]
    if not has(prepared[1], key) then print "missing " + key; return 6 end if
  end for
  print "native catalog and metadata smoke ok"
  return 0
end function
