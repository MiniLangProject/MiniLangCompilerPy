"""Independent Apple C-ABI/callback gates, using actual emitted A64 code.

The native C functions are test doubles. Their argument layout and callback
stack are specified independently of the compiler; no encoder helper computes
an expected register or stack placement. Actual Apple frameworks remain a
separate native-machine acceptance gate.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from mlc.compiler import compile_to_exe
from mlc.darwin_abi import iat_label
from mlc.darwin_callbacks import parse_signature
from macos_emulator import run_macho, NativeCallback


class SignatureTests(unittest.TestCase):
    def test_typed_signature_and_rejection(self):
        self.assertEqual(parse_signature('c:ptr,i32,double->void'), (['ptr', 'i32', 'double'], 'void'))
        self.assertEqual(parse_signature('c:->i64'), ([], 'i64'))
        for invalid in ('c:ptr', 'c:struct->int', 'c:...->int', 'c:void->int', 'c:i32->bytes'):
            with self.subTest(signature=invalid), self.assertRaises(ValueError):
                parse_signature(invalid)

    def test_typed_views_have_unambiguous_import_slots(self):
        lib = '/usr/lib/libobjc.A.dylib'
        signatures = [
            {'params': ['ptr', 'ptr'], 'ret_ty': 'ptr'},
            {'params': ['ptr', 'ptr', 'double'], 'ret_ty': 'void'},
            {'params': ['ptr', 'ptr', 'i32'], 'ret_ty': 'void'},
            {'params': ['ptr', 'ptr', 'u32'], 'ret_ty': 'void'},
            {'params': ['ptr', 'ptr', 'bool'], 'ret_ty': 'void'},
            {'params': ['ptr', 'ptr', 'i32'], 'ret_ty': 'void', 'variadic_fixed': 2},
        ]
        labels = {iat_label(lib, 'objc_msgSend', sig) for sig in signatures}
        self.assertEqual(len(labels), len(signatures))
        self.assertNotEqual(iat_label(lib, 'objc_msgSend', signatures[0]),
                            iat_label(lib + ' ', 'objc_msgSend', signatures[0]))
        self.assertNotEqual(iat_label(lib, 'objc_msgSend__p2_g8_g8_rg8_v0', signatures[0]),
                            iat_label(lib, 'objc_msgSend', signatures[0]))


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class NativeCallbacksTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='mlc_darwin_callbacks_')
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def images(self, source, extension='.ml'):
        path = self.root / ('callback' + extension)
        path.write_text(textwrap.dedent(source).lstrip(), encoding='utf-8')
        output = self.root / 'callback.macho'
        compile_to_exe(str(path), str(output), target='macos-arm64',
                       include_dirs=[str(ROOT)],
                       heap_config={'reserve_bytes': 16777216, 'commit_bytes': 65536,
                                    'gc_bytes_limit': 32768, 'grow_min_bytes': 16384})
        yield 'python', output.read_bytes()
        compiler = os.environ.get('MINILANG_MACOS_ML_COMPILER')
        if compiler:
            output = self.root / 'callback.selfhost.macho'
            result = subprocess.run([compiler, str(path), str(output), '--target', 'macos-arm64',
                                     '-I', str(ROOT), '--heap-reserve', '16m', '--heap-commit', '64k',
                                     '--heap-grow', '16k', '--gc-limit', '32k'],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode())
            yield 'self-hosted', output.read_bytes()

    def test_void_callback_does_not_swallow_unhandled_error(self):
        source = '''
            extern function invoke(fn as ptr) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_void_callback" returns void
            function fail()
              return error(42,"unhandled native callback failure")
            end function
            function main(args)
              invoke(nativeCallback(fail,"c:->void"))
              print "unreachable"
              return 0
            end function
        '''
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                trace = []
                output, status = run_macho(image, instruction_limit=5_000_000, native_trace=trace, native_functions={
                    'ml_test_void_callback': lambda uc,args: NativeCallback(args[0], foreign=True)})
                self.assertEqual(status, 127)
                self.assertNotIn(b'unreachable', output)
                self.assertTrue(any(name == '_write' and args[0] == 2 and args[2] > 0
                                    for name,args,result in trace))

    def test_managed_and_foreign_callback_gc(self):
        source = '''
            extern function invoke(fn as ptr, value as i32) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_call_i32" returns i32
            function callback(value)
              text = "callback:" + value
              data = [text, bytes("Grüße"), [value, value + 1]]
              gc_collect()
              print data[0]
              print decode(data[1])
              return data[2][1] + 6
            end function
            function main(args)
              print invoke(nativeCallback(callback, "c:i32->i32"), 35)
              gc_collect()
              print "after"
              return 0
            end function
        '''
        for compiler, image in self.images(source):
            for foreign in (False, True):
                with self.subTest(compiler=compiler, foreign=foreign):
                    trace = []
                    actual = run_macho(image, instruction_limit=8_000_000, write_chunk=2,
                                       native_trace=trace, native_functions={
                        'ml_test_call_i32': lambda uc, args: NativeCallback(args[0], (args[1],), foreign=foreign)})
                    self.assertEqual(actual, ('callback:35\nGrüße\n42\nafter\n'.encode(), 0))
                    if foreign:
                        self.assertTrue(any(name == '_calloc' for name, _, _ in trace))
                        self.assertTrue(any(name == '_free' for name, _, _ in trace))

    def test_callback_packed_integer_and_float_stack(self):
        names = [f'a{i}' for i in range(10)] + [f'f{i}' for i in range(9)]
        signature = ','.join(['i32'] * 10 + ['double'] * 9)
        source = f'''
            extern function invoke(fn as ptr) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_mixed_callback" returns double
            function callback({','.join(names)})
              keep = [{','.join(names)}]
              gc_collect()
              return {' + '.join('keep[' + str(i) + ']' for i in range(len(names)))}
            end function
            function main(args)
              print invoke(nativeCallback(callback, "c:{signature}->double"))
              return 0
            end function
        '''
        def native(uc, args):
            # Eight integer registers, then two adjacent four-byte integers;
            # eight FP registers, then one eight-byte double at stack offset8.
            return NativeCallback(args[0], tuple(range(1, 9)),
                                  tuple(i + 0.25 for i in range(1, 9)),
                                  stack=struct.pack('<iid', 9, 10, 9.25),
                                  continuation=lambda integer, floating: (0, floating), foreign=True)
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, instruction_limit=10_000_000,
                    native_functions={'ml_test_mixed_callback': native}), (b'102.25\n', 0))

    def test_nested_callbacks_retain_outer_roots(self):
        source = '''
            extern function invoke(fn as ptr, value as i32) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_call_i32" returns i32
            callbackPointer = 0
            function callback(depth)
              global callbackPointer
              text = "level:" + depth
              saved = [text, bytes(text)]
              answer = 5
              if depth > 0 then answer = invoke(callbackPointer, depth - 1) + 1 end if
              gc_collect()
              print saved[0]
              print decode(saved[1])
              return answer
            end function
            function main(args)
              global callbackPointer
              callbackPointer = nativeCallback(callback, "c:i32->i32")
              print invoke(callbackPointer, 3)
              return 0
            end function
        '''
        expected = b''.join((f'level:{i}\nlevel:{i}\n'.encode() for i in range(4))) + b'8\n'
        for compiler, image in self.images(source):
            for foreign in (False, True):
                with self.subTest(compiler=compiler, foreign=foreign):
                    self.assertEqual(run_macho(image, instruction_limit=12_000_000,
                        native_functions={'ml_test_call_i32': lambda uc, args: NativeCallback(
                            args[0], (args[1],), foreign=foreign)}), (expected, 0))

    def test_invalid_callback_return_terminates_without_false_success(self):
        source = '''
            extern function invoke(fn as ptr, value as i32) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_call_i32" returns i32
            function callback(value)
              return "not a C integer"
            end function
            function main(args)
              print invoke(nativeCallback(callback, "c:i32->i32"), 1)
              print "must not run"
              return 0
            end function
        '''
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, instruction_limit=5_000_000), (b'', 127))

    def test_multiple_signatures_of_one_native_symbol(self):
        source = '''
            extern function one(x as i32) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_views" returns i32
            extern function two(x as i32, y as double) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_views" returns double
            extern function three(x as i32, y as i32, z as i32) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_views" returns i32 variadic 1
            function main(args)
              print one(1)
              print two(2, 1.25)
              print three(3, 5, 7)
              first = one
              second = two
              print first(1)
              print second(2, 1.25)
              return 0
            end function
        '''
        def native(uc, args):
            from unicorn import arm64_const as r
            if args[0] == 1:
                return 11
            if args[0] == 2:
                value = struct.unpack('<d', struct.pack('<Q', uc.reg_read(r.UC_ARM64_REG_D0)))[0]
                self.assertEqual(value, 1.25)
                return (0, value + 20)
            self.assertEqual(args[0], 3)
            stack = uc.reg_read(r.UC_ARM64_REG_SP)
            self.assertEqual(struct.unpack('<QQ', uc.mem_read(stack, 16)), (5, 7))
            return 15
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, instruction_limit=8_000_000,
                    native_functions={'ml_test_views': native}), (b'11\n21.25\n15\n11\n21.25\n', 0))

    def test_variadic_modern_syntax(self):
        source = '''
            extern i32 native(i32 first, i32 second) from "/usr/lib/libSystem.B.dylib" symbol "ml_test_variadic" variadic 1;
            int main(array args) { print(native(7, 9)); return 0; }
        '''
        def native(uc, args):
            from unicorn import arm64_const as r
            self.assertEqual(args[0], 7)
            stack = uc.reg_read(r.UC_ARM64_REG_SP)
            self.assertEqual(struct.unpack('<Q', uc.mem_read(stack, 8))[0], 9)
            return 16
        for compiler, image in self.images(source, '.ml2'):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, native_functions={'ml_test_variadic': native}), (b'16\n', 0))


if __name__ == '__main__':
    unittest.main()
