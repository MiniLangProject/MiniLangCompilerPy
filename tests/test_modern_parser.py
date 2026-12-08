"""Modern frontend parity against the existing Classic semantic AST."""

import dataclasses
from pathlib import Path
import tempfile
import unittest

from mlc import minilang_parser as classic
from mlc import modern_parser as modern
from mlc.modern_lexer import tokenize


# Source pairs exercise AST metadata as well as node kinds, before lowering.
PAIRS = {'binding': ('var a as int = 2\n'
             'b as int? = void\n'
             'x = 3\n'
             'y = array<int>([1,2])\n'
             'var z as array<int?>? = [1, void]\n',
             'int a=2; checked<int?> b=null; dynamic x=3; y=array<int>([1,2]); array<int?>? '
             'z=[1,null];'),
 'logic': ('x = not false and true or false\n'
           'y = a ?? b ?? c\n'
           'z = x is not Foo < y\n'
           'w=x < y is Foo\n',
           'x=!false&&true||false; y=a??b??c; z=x is not Foo<y; w=x<y is Foo;'),
 'calls': ('print f(1, name="q")\nf().x=2\na[0]=4\nx += 1\n',
           'print(f(1,name:"q")); f().x=2; a[0]=4; x+=1;'),
 'control': ('if true then\n'
             ' print 1\n'
             'else if false then\n'
             ' print 2\n'
             'else\n'
             ' print 3\n'
             'end if\n'
             'while false\n'
             ' continue\n'
             'end while\n'
             'loop\n'
             ' break 0\n'
             'end loop while false\n'
             'for i=4 to 1\n'
             ' print i\n'
             'end for\n'
             'for each v in [1,2]\n'
             ' print v\n'
             'end for\n',
             'if(true){print(1);}else '
             'if(false){print(2);}else{print(3);}while(false){continue;}do{break '
             '0;}while(false);for(i in 4..=1){print(i);}foreach(v in [1,2]){print(v);}'),
 'switch': ('switch x\n'
            'case 1,2\n'
            ' print 1\n'
            'end case\n'
            'case 3 to 5\n'
            ' break 2\n'
            'end case\n'
            'case default\n'
            ' print 4\n'
            'end case\n'
            'case default\n'
            ' print 6\n'
            'end case\n'
            'end switch\n',
            'switch(x){case 1,2:{print(1);}case 3..=5:{break '
            '2;}default:{print(4);}default:{print(6);}}'),
 'function': ('function inline synchronized f(a as int,b=2,rest...) returns int\n'
              ' global x,y\n'
              ' defer done(a)\n'
              ' return a+b\n'
              'end function\n',
              'inline synchronized int f(int a,dynamic b=2,dynamic ...rest){global x,y;defer '
              'done(a);return a+b;}'),
 'lambda': ('f = function(a as int) returns int => a * 2\ng = function(a) => function(b) => a+b\n',
            'f=int (int a)=>a*2;g=(dynamic a)=>(dynamic b)=>a+b;'),
 'async': ('async function job(n as int) returns int\n'
           ' return n\n'
           'end function\n'
           'x=await job(1)\n'
           'y=select(x,x)\n'
           'iterator function nums() returns int\n'
           ' yield 1\n'
           'end function\n'
           'lazy iterator function lazyNums() returns int\n'
           ' yield 2\n'
           'end function\n',
           'async int job(int n){return n;}x=await job(1);y=select(x,x);iterator int nums(){yield '
           '1;}lazy iterator int lazyNums(){yield 2;}'),
 'sync': ('synchronized count=0\nsynchronized(lock)\n count+=1\nend synchronized\n',
          'synchronized count=0;synchronized(lock){count+=1;}'),
 'struct': ('struct Point\n'
            ' x as int=0,y as int=0\n'
            ' function sum() returns int\n'
            ' return self.x+self.y\n'
            ' end function\n'
            ' static function make(n as int)\n'
            ' return Point(n,n)\n'
            ' end function\n'
            'end struct\n',
            'struct Point{int x=0;int y=0;int sum(){return self.x+self.y;}static dynamic make(int '
            'n){return Point(n,n);}}'),
 'class': ('abstract class Base\n'
           ' protected x as int=0\n'
           ' public abstract function value() returns int\n'
           'end class\n'
           'final class Child extends Base\n'
           ' public override function value() returns int\n'
           ' return self.x\n'
           ' end function\n'
           ' private function init(n as int)\n'
           ' self.x=n\n'
           ' end function\n'
           'end class\n',
           'abstract class Base{protected int x=0;public abstract int value();}final class Child '
           'extends Base{public override int value(){return self.x;}private dynamic init(int '
           'n){self.x=n;}}'),
 'interface': ('interface Named\n'
               ' function name() returns string\n'
               'end interface\n'
               'interface Item extends Named\n'
               ' function id(n as int) returns int\n'
               'end interface\n',
               'interface Named{string name();}interface Item extends Named{int id(int n);}'),
 'binary': ('binary struct Vertex\n'
            ' x as f32,y as i32\n'
            'end struct\n'
            'binary class Record\n'
            ' value as i64\n'
            'end class\n',
            'binary struct Vertex{f32 x;i32 y;}binary class Record{i64 value;}'),
 'operator': ('struct Value\n'
              ' x as int\n'
              ' operator inline +(a as Value,b as Value) returns Value\n'
              ' return Value(a.x+b.x)\n'
              ' end operator\n'
              ' operator not(a as Value) returns bool\n'
              ' return a.x==0\n'
              ' end operator\n'
              'end struct\n',
              'struct Value{int x;inline Value operator +(Value a,Value b){return '
              'Value(a.x+b.x);}bool operator !(Value a){return a.x==0;}}'),
 'enum': ('enum Mode\n A,B=2,C="z"\nend enum\n', 'enum Mode{A,B=2,C="z",}'),
 'extern': ('extern struct Pair\n'
            ' a as i32\n'
            ' b as ptr\n'
            'end struct\n'
            'extern function Foreign(n as i32,out p as Pair) from "lib" symbol "ext" returns i64\n',
            'extern struct Pair{i32 a;ptr b;}extern i64 Foreign(i32 n,out Pair p) from "lib" '
            'symbol "ext";'),
 'asm': ('function sum(n as int) returns int\n'
         ' return asm x64(in n as int,scratch i as int) returns int\n'
         ' mov result,0\n'
         ' mov i,0\n'
         ' add result,n\n'
         ' and result,7\n'
         ' end asm\n'
         'end function\n'
         'asm unsafe x64(inout buffer as bytes,in index as int,in value as int)\n'
         ' mov byte[buffer.data+index],value\n'
         'end asm\n',
         'int sum(int n){return asm x64<int>(in int n,scratch int i){mov result,0;mov i,0;add '
         'result,n;and result,7;};}asm unsafe x64(inout bytes buffer,in int index,in int '
         'value){mov byte[buffer.data+index],value;};'),
 'namespace': ('package demo\n'
               'import other.mod as m\n'
               'namespace utilities\n'
               ' function answer() returns int\n'
               ' return 42\n'
               ' end function\n'
               ' const result=42\n'
               'end namespace\n',
               'package demo;import other.mod as m;namespace utilities{int answer(){return '
               '42;}const result=42;}'),
 'contracts': ('var a as enum=E.A\nvar b as function=f\nvar s as struct=Point(1)\n',
               'enum a=E.A;function b=f;struct s=Point(1);'),
 'escaped': ('new=1\ndynamic=2\nnull=3\nforeach=4\ndo=5\nchecked=6\nlazy=7\n',
             '@new=1;@dynamic=2;@null=3;@foreach=4;@do=5;@checked=6;lazy=7;')}


def canonical(node):
    if dataclasses.is_dataclass(node):
        return (type(node).__name__, {
            key: canonical(value) for key, value in vars(node).items()
            if key not in ("_pos", "_filename")
        })
    if isinstance(node, (list, tuple)):
        return [canonical(value) for value in node]
    return node


def parse(source, *, contracts=True):
    return modern.Parser(tokenize(source), source, "example.ml2",
                         apply_function_contracts=contracts).parse_program()


class ModernParserParityTests(unittest.TestCase):
    def test_existing_ast_families(self):
        for name, (old, new) in PAIRS.items():
            for contracts in (False, True):
                with self.subTest(family=name, contracts=contracts):
                    baseline = classic.Parser(classic.tokenize(old), old, "example.ml",
                        apply_function_contracts=contracts).parse_program()
                    self.assertEqual(canonical(baseline), canonical(parse(new, contracts=contracts)))

    def test_type_guards_and_feature_flags(self):
        classic._typed_binding_declarations_seen = False
        classic._typed_array_syntax_seen = False
        nodes = parse("checked<int> a=1; dynamic b=2; int c=3; array<int?> d=[null];")
        self.assertEqual(nodes[0].expr.binding_write, 0)
        self.assertNotIsInstance(nodes[1].expr, classic.TypeGuard)
        self.assertEqual(nodes[2].expr.binding_write, 1)
        self.assertTrue(classic.has_typed_binding_declarations())
        self.assertTrue(classic.has_typed_arrays())

    def test_nested_type_delimiters_and_shift(self):
        tight = parse("checked<array<int>> a=array<int>([1]); x=8>>1;")
        spaced = parse("checked<array<int> > a=array<int>([1]); x=8 >> 1;")
        self.assertEqual(canonical(tight), canonical(spaced))
        self.assertEqual(tight[1].expr.op, ">>")
        self.assertEqual(parse("asm x64<array<int>>() { }; ")[0].expr.result_type, "array<int>")

    def test_escaped_names_and_special_forms(self):
        nodes = parse("@new(1); x=@select(a,b); y=@null; z=@dynamic; o.@new=3;")
        self.assertEqual(nodes[0].expr.callee.name, "new")
        self.assertFalse(hasattr(nodes[0].expr, "_modern_new"))
        self.assertEqual(nodes[1].expr.callee.name, "__ml_select")
        self.assertEqual(nodes[2].expr.name, "null")
        self.assertEqual(nodes[4].field, "new")
        with self.assertRaises(classic.ParseError):
            parse("@if=1;")

    def test_contextual_names_and_lambdas(self):
        self.assertEqual(parse("lazy=1; asm=2; int(3); array(5);")[0].name, "lazy")
        node = parse("f=dynamic(dynamic x)=>dynamic(dynamic y)=>x+y;")[0].expr
        self.assertIsInstance(node, classic.Lambda)
        self.assertIsInstance(node.body[0].expr, classic.Lambda)
        self.assertIsInstance(parse("Foo(x);")[0].expr, classic.Call)
        self.assertIsInstance(parse("match(x);")[0].expr, classic.Call)
        self.assertEqual(parse("lazy inline iterator int f(){yield 1;}")[0].is_iterator, 2)
        self.assertEqual(parse("iterator lazy int f(){yield 1;}")[0].is_iterator, 2)

    def test_string_decoder_is_shared(self):
        for raw in ('"ümlaut\\n\\q\\x41\\u0042\\U00000043"', '"first\nsecond"', '"\\0\\\\\\\""'):
            with self.subTest(raw=raw):
                old = classic.Parser(classic.tokenize("x="+raw), "x="+raw, "example.ml").parse_program()
                self.assertEqual(canonical(old), canonical(parse("x="+raw+";")))

    def test_original_crlf_positions(self):
        source = "// λ\r\nint a=1;\r\nprint(a);"
        nodes = parse(source)
        self.assertEqual(nodes[0]._pos, source.index("int"))
        self.assertEqual(nodes[1]._pos, source.index("print"))
        with self.assertRaises(classic.ParseError) as caught:
            parse(source.replace("print(a);", "print(;"))
        self.assertEqual(caught.exception.pos, source.index("print")+6)

    def test_physical_crlf_string_values_match_classic_loading(self):
        from mlc.frontend import parse_program
        with tempfile.TemporaryDirectory() as directory:
            old_path = Path(directory) / 'old.ml'
            new_path = Path(directory) / 'new.ml2'
            literal = '"first\r\nsecond\\r\\nthird\r\nfourth"'
            old_path.write_bytes(('x='+literal+'\r\n').encode())
            new_source = 'x='+literal+';\r\nprint(x);'
            new_path.write_bytes(new_source.encode())
            _, old = parse_program(classic, str(old_path))
            _, new = parse_program(classic, str(new_path))
            self.assertEqual(new[0].expr.value, old[0].expr.value)
            self.assertEqual(new[0].expr.value, 'first\nsecond\r\nthird\nfourth')
            self.assertEqual(new[1]._pos, new_source.index('print'))
            token = next(token for token in tokenize(new_source) if token.kind == 'STRING')
            self.assertEqual(new_source[token.pos:token.end], literal)

    def test_invalid_modern_forms(self):
        invalid = ["print(1)", "if(true) print(1);", "{print(1);}",
                   "for(i=0;i<5;i+=1;i++){}", "int a;", "x=void;", "x=not true;",
                   "x=true and false;", "x=true or false;", "x=y is !int;",
                   "null value=1;", "checked<null> value=1;", "checked<dynamic> value=1;",
                   "x=y is null;", "x=y is foreach;", "then value=1;",
                   "x=3; y=x++;", "f(name:1,2);", "f(name=1);",
                   "dynamic f(int x=1,int y){}", "dynamic f(int ...x,int y){}",
                   "f=(int x=1)=>x;", "f=dynamic(int ...x)=>x;",
                   "namespace x{print(1);}", "global x;", "defer done();",
                   "lazy dynamic f(){}", "async iterator int f(){}",
                   "class C{async int f(){return 1;}}", "struct C{private int x;}",
                   "class C{public private int x;}", "class C{abstract static int f();}",
                   "interface I{int f(int x=1);}", "asm x64(){&& result,1;};"]
        for source in invalid:
            with self.subTest(source=source):
                with self.assertRaises(classic.ParseError):
                    parse(source)

    def test_error_recovery_preserves_following_statements(self):
        source = "int a=; print(1); if(true){print(;print(2);} print(3);"
        parser = modern.Parser(tokenize(source), source, "broken.ml2", collect_errors=True)
        nodes = parser.parse_program()
        self.assertEqual(len(parser.errors), 2)
        self.assertEqual(nodes[0].expr.value, 1)
        self.assertEqual(nodes[1].then_body[0].expr.value, 2)
        self.assertEqual(nodes[2].expr.value, 3)

    def test_directives_share_evaluation_and_offsets(self):
        source = ("#option bool ENABLED = true\r\n#if ENABLED && !false\r\n"
                  "print(7);\r\n#else\r\ninvalid {{{ \"\r\n#endif\r\n")
        filtered = modern.preprocess_compile_directives(source, "example.ml2")
        self.assertEqual(len(filtered), len(source))
        self.assertEqual(filtered.count("\r\n"), source.count("\r\n"))
        self.assertEqual(filtered.index("print"), source.index("print"))
        self.assertEqual(parse(filtered)[0].expr.value, 7)
        classic.set_compile_defines({"ENABLED": False})
        try:
            simple = "#option bool ENABLED = true\n#if ENABLED\nprint(1);\n#else\nprint(2);\n#endif\n"
            self.assertEqual(parse(modern.preprocess_compile_directives(simple))[0].expr.value, 2)
        finally:
            classic.set_compile_defines({})
        with self.assertRaises(classic.ParseError):
            modern.preprocess_compile_directives("#if true;\n#endif\n")

    def test_directives_inside_strings_and_comments_are_inert(self):
        for frontend, source in ((modern, 'x="first\n#error bad\nlast";\n'),
                                 (classic, 'x="first\n#error bad\nlast"\n')):
            self.assertEqual(frontend.preprocess_compile_directives(source), source)
        source = '/*\n#error bad\n*/\nprint("#error literal");\n'
        self.assertEqual(modern.preprocess_compile_directives(source), source)
        bom = '\ufeff#option bool ENABLED = true\r\n#if ENABLED\r\nprint(7);\r\n#endif\r\n'
        filtered = modern.preprocess_compile_directives(bom)
        self.assertEqual(len(filtered), len(bom))
        self.assertEqual(parse(filtered)[0]._pos, bom.index('print'))


class ModernConstructorValidationTests(unittest.TestCase):
    def compile_source(self, source, directory):
        from mlc.compiler import compile_to_exe
        path = Path(directory) / 'main.ml2'
        path.write_text(source, encoding='utf-8')
        return compile_to_exe(str(path), str(Path(directory) / 'app'), target='linux-x64')

    def test_constructor_names_resolve_through_shared_imports_and_namespaces(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'lib.ml').write_text(
                'package lib\nstruct Item\n value as int\nend struct\n', encoding='utf-8')
            self.compile_source('import "lib.ml" as other;'
                'struct Pair{int a;int b;} p=new Pair(2,3);'
                'namespace demo{struct Item{int x;}dynamic get(){return new Item(4);}}'
                'q=new other.Item(5);print(q.value);print(demo.get().x);', directory)

    def test_non_types_and_shadowed_types_are_rejected_even_in_dead_code(self):
        invalid = [
            'dynamic build(){return 1;} x=new build();',
            'struct T{int x;}alias=T;x=new alias(1);',
            'struct T{int x;}dynamic build(dynamic T){return new T(1);}print(1);',
            'struct T{int x;}dynamic build(){T=1;return new T(1);}print(1);',
            'dynamic build(){return 1;}if(false){x=new build();}',
            'struct T{int x;}dynamic build(){dynamic T(){return 1;}return new T();}',
        ]
        with tempfile.TemporaryDirectory() as directory:
            for source in invalid:
                with self.subTest(source=source):
                    with self.assertRaisesRegex(Exception, "statically resolved struct or class"):
                        self.compile_source(source, directory)

    def test_block_local_shadow_does_not_leak(self):
        with tempfile.TemporaryDirectory() as directory:
            self.compile_source('struct T{int x;}dynamic build(){'
                'if(false){T=1;}return new T(9);}print(build().x);', directory)

    def test_explicit_global_binding_uses_shared_constructor_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            self.compile_source('struct T{int x;}dynamic build(){'
                'global T;T=1;value=new T(9);return value;}print(build().x);', directory)


if __name__ == "__main__":
    unittest.main()
