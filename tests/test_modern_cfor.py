"""Three-clause Modern for: core-AST parity, syntax and binding contracts."""

import dataclasses
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

from mlc import minilang_parser as classic
from mlc import modern_parser as modern
from mlc.modern_lexer import tokenize


def parse(source):
    return modern.Parser(tokenize(source), source, "example.ml2").parse_program()


def canonical(node):
    if dataclasses.is_dataclass(node):
        return (type(node).__name__, {
            key: canonical(value) for key, value in vars(node).items()
            if key not in ("_pos", "_filename")
        })
    if isinstance(node, (list, tuple)):
        return [canonical(value) for value in node]
    return "$ml2_for_first_1" if node == "classicFirst" else node


def walk(node):
    if dataclasses.is_dataclass(node):
        yield node
        for value in vars(node).values():
            yield from walk(value)
    elif isinstance(node, (list, tuple)):
        for value in node:
            yield from walk(value)


class ModernCForParserTests(unittest.TestCase):
    def test_lowering_matches_existing_classic_control_flow(self):
        old = """if true then
var i as int = 0
var j as int = 4
classicFirst = true
while true
if classicFirst then
classicFirst = not classicFirst
else
i += 1
j -= 1
end if
if i < j then
if i == 1 then
continue
end if
print i
else
break
end if
end while
end if
"""
        new = "for(int i=0,j=4;i<j;i++,--j){if(i==1){continue;}print(i);}"
        reference = classic.Parser(classic.tokenize(old), old, "example.ml").parse_program()
        self.assertEqual(canonical(reference), canonical(parse(new)))

    def test_range_and_foreach_remain_distinct(self):
        nodes = parse("for(i in 4..=1){}foreach(v in [1,2]){}for(i=0;i<2;i++){}")
        self.assertIsInstance(nodes[0], classic.For)
        self.assertIsInstance(nodes[1], classic.ForEach)
        self.assertIsInstance(nodes[2], classic.If)

    def test_empty_header_keeps_existing_break_and_continue_nodes(self):
        outer = parse("for(;;){continue;break 2;}")[0]
        self.assertEqual(len(outer.then_body), 2)
        loop = outer.then_body[-1]
        self.assertIsInstance(loop, classic.While)
        self.assertEqual(loop.body[0].else_body, [])
        test = loop.body[1]
        self.assertEqual(test.cond, classic.Bool(True))
        self.assertIsInstance(test.then_body[0], classic.Continue)
        self.assertEqual(test.then_body[1].count, 2)
        self.assertEqual(test.else_body[0].count, 1)

    def test_declaration_lists_preserve_shared_contracts(self):
        for spelling, expected_type, write in (
            ("int", "int", 1),
            ("checked<int>", "int", 0),
            ("dynamic", None, None),
            ("array<int?>?", "array<int?>", 1),
        ):
            with self.subTest(spelling=spelling):
                nodes = parse(f"for({spelling} first=make(),last=make();false;){{}}")
                initializers = nodes[0].then_body[:2]
                self.assertEqual([node.name for node in initializers], ["first", "last"])
                self.assertEqual([node.declared_type for node in initializers], [expected_type] * 2)
                for node in initializers:
                    if write is None:
                        self.assertNotIsInstance(node.expr, classic.TypeGuard)
                    else:
                        self.assertEqual(node.expr.binding_write, write)

    def test_clause_lists_and_increment_sugar_preserve_order(self):
        outer = parse("for(setup(),i=0,j=3;i<j;tick(),i++,--j){}")[-1]
        initializers = outer.then_body[:-2]
        self.assertIsInstance(initializers[0], classic.ExprStmt)
        self.assertEqual([node.name for node in initializers[1:]], ["i", "j"])
        updates = outer.then_body[-1].body[0].else_body
        self.assertEqual(updates[0].expr.callee.name, "tick")
        self.assertEqual([(node.name, node.expr.op, node.expr.right.value)
                          for node in updates[1:]], [("i", "+", 1), ("j", "-", 1)])
        increments = parse("i++;++i;j--;--j;")
        reference = parse("i+=1;i+=1;j-=1;j-=1;")
        self.assertEqual(canonical(reference), canonical(increments))

    def test_header_and_body_keep_original_positions(self):
        source = "// λ\r\nfor (int i=0; check(i); ++i) {\r\n  visit(i);\r\n}"
        outer = parse(source)[0]
        loop = outer.then_body[-1]
        self.assertEqual(outer._pos, source.index("for"))
        self.assertEqual(outer.then_body[0]._pos, source.index("int"))
        self.assertEqual(loop.body[0].else_body[0]._pos, source.index("++i"))
        self.assertEqual(loop.body[1].cond._pos, source.index("check"))
        self.assertEqual(loop.body[1].then_body[0]._pos, source.index("visit"))

    def test_hygienic_names_are_unique_and_reset_per_source(self):
        source = "__ml2_for_first_1=7;for(;;){for(;;){break;}break;}for(;;){break;}"
        nodes = parse(source)
        hidden = {node.name for node in walk(nodes)
                  if isinstance(node, classic.Assign) and node.name.startswith("$")}
        self.assertEqual(hidden, {"$ml2_for_first_1", "$ml2_for_first_2", "$ml2_for_first_3"})
        self.assertEqual(nodes[0].name, "__ml2_for_first_1")
        self.assertEqual(parse("for(;;){break;}")[0].then_body[0].name, "$ml2_for_first_1")
        for spelling in ("$ml2_for_first_1=0;", "@$ml2_for_first_1=0;"):
            with self.subTest(spelling=spelling):
                with self.assertRaises(classic.ParseError):
                    parse(spelling)

    def test_increment_tokens_use_maximal_munch(self):
        source = 'i+++j; i---j; "++ --"; /* ++ -- */'
        values = [token.value for token in tokenize(source) if token.kind != "EOF"]
        self.assertEqual(values[:12], ["i", "++", "+", "j", ";", "i", "--", "-", "j", ";", '"++ --"', ";"])

    def test_invalid_headers_and_increment_values_are_rejected(self):
        invalid = [
            "for(i=0;i<3;i++;j++){}", "for(i=0;i<3){}", "for(i=0;i<3;i++)print(i);",
            "for(int i;i<3;i++){}", "for(int i=0,j;i<3;i++){}",
            "for(int i=0,setup();i<3;i++){}", "for(i=0,int j=1;i<3;i++){}",
            "for(i=0;i<3;int j=1){}", "for(i=0;i<3;checked<int> i=1){}",
            "for(;true;asm x64(){}){break;}", "for(;true;(tick)()){break;}",
            "for(;true;1()){break;}",
            "for(i=0,;i<3;i++){}", "for(i=0;i<3;i++,){}",
            "for(dynamic f(){return 1;};true;){}",
            "i=0;x=i++;", "i=0;x=++i;", "call(i++);", "call(++i);",
            "for(i=0;i++<3;){}", "for(i=0;i<3;x=i++){}",
            "item.value++;", "++item.value;", "items[0]--;", "--items[0];",
            "call()++;", "++call();", "++1;", "i++ += 1;", "i++++;",
        ]
        for source in invalid:
            with self.subTest(source=source):
                with self.assertRaises(classic.ParseError):
                    parse(source)


class ModernCForContractTests(unittest.TestCase):
    def compile_source(self, source, directory):
        from mlc.compiler import compile_to_exe
        path = Path(directory) / "main.ml2"
        path.write_text(source, encoding="utf-8")
        output = Path(directory) / "app"
        compile_to_exe(str(path), str(output), target="linux-x64")
        return output

    def test_new_header_binding_does_not_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            for binding in ("int i=0", "dynamic i=0", "i=0"):
                with self.subTest(binding=binding):
                    source = f"dynamic main(dynamic args){{for({binding};i<2;i++){{}}return i;}}"
                    with self.assertRaisesRegex(Exception, "Undefined variable 'i'"):
                        self.compile_source(source, directory)

    def test_typed_header_keeps_minilang_redeclaration_rules(self):
        invalid = [
            "int i=9;for(int i=0;i<2;i++){}",
            "for(int i=0;i<2;i++){for(int i=0;i<2;i++){}}",
            "for(int i=0,i=1;i<2;i++){}",
        ]
        with tempfile.TemporaryDirectory() as directory:
            for body in invalid:
                with self.subTest(body=body):
                    source = "dynamic main(dynamic args){" + body + "return 0;}"
                    with self.assertRaisesRegex(Exception, "Typed binding 'i' requires a new variable"):
                        self.compile_source(source, directory)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine().lower() in ("x86_64", "amd64"),
                         "executes the Linux x64 compiler output")
    def test_runtime_contracts_overloads_truthiness_and_lazy_state(self):
        # A user overload of ! must never replace condition truthiness. The
        # private first-iteration flag also has to survive lazy suspension and
        # nested loops. Increment uses ordinary overloaded + and - operations.
        source = """
notCalls=0;
struct Flag {
    int value;
    bool operator !(Flag x) {global notCalls;notCalls++;return true;}
}
struct Counter {
    int value;
    Counter operator +(Counter a,int step){return Counter(a.value+step);}
    Counter operator -(Counter a,int step){return Counter(a.value-step);}
}
lazy iterator int values(){
    for(int outer=0;outer<2;outer++){
        for(int inner=0;inner<3;inner++){
            if(inner==1){continue;}
            yield outer*10+inner;
        }
    }
}
dynamic main(dynamic args){
    global notCalls;
    int i=9;
    for(i=0;i<2;i++){}
    for(dynamic i=2;i<3;++i){}
    for(checked<int> i=3;i<4;i++){}
    print(i);
    __ml2_for_first_1=37;
    Counter count=Counter(0);
    count++;++count;
    for(;count.value<4;count++){}
    --count;count--;
    print(count.value);
    int visits=0;
    Flag flag=Flag(0);
    for(;flag;){visits++;break;}
    print(visits);print(notCalls);
    int sum=0;
    foreach(value in values()){sum+=value;}
    foreach(value in values()){sum+=value;}
    print(sum);
    print(__ml2_for_first_1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            executable = self.compile_source(source, directory)
            executable.chmod(0o755)
            result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "4\n2\n1\n0\n48\n37\n")


if __name__ == "__main__":
    unittest.main()
