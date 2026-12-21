"""Independent native scalar ABI probes, including Apple's tagged pointers.

The host test doubles inspect C register/stack bytes directly. No compiler
layout helper is used to construct the expected ABI. Optional Unicorn is a
test dependency only; no Apple framework implementation is emulated here.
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
from macos_emulator import run_macho, NativeCallback


def f32(value):
    return struct.unpack('<f', struct.pack('<f', value))[0]


def f32_register(value):
    """Use the test API's D-register bit transport for a native S-register."""
    return struct.unpack('<d', struct.pack('<f', value) + bytes(4))[0]


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class DarwinScalarsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='mlc_darwin_scalars_')
        self.directory = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def images(self, text):
        source = self.directory / 'scalar.ml'
        source.write_text(textwrap.dedent(text).lstrip(), encoding='utf-8')
        output = self.directory / 'scalar.macho'
        compile_to_exe(str(source), str(output), target='macos-arm64', include_dirs=[str(ROOT)],
                       heap_config={'reserve_bytes': 16777216, 'commit_bytes': 65536,
                                    'grow_min_bytes': 16384, 'gc_bytes_limit': 32768})
        yield 'python', output.read_bytes()
        compiler = os.environ.get('MINILANG_MACOS_ML_COMPILER')
        if compiler:
            output = self.directory / 'scalar.selfhost.macho'
            result = subprocess.run([compiler, str(source), str(output), '--target', 'macos-arm64',
                                     '-I', str(ROOT), '--heap-reserve', '16m', '--heap-commit', '64k',
                                     '--heap-grow', '16k', '--gc-limit', '32k'],
                                    capture_output=True, timeout=180)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode())
            yield 'self-hosted', output.read_bytes()

    def test_full_width_pointer_values_gc_out_and_stack(self):
        high = (0x8000000000001234, 0xC123456789ABCDE7, 0x4000000000000000)
        source = '''
            extern function getPtr(which as i32) from "/usr/lib/libSystem.B.dylib" symbol "probe_pointer" returns ptr
            extern function same(a as ptr,b as ptr,c as ptr,d as ptr,e as ptr,f as ptr,g as ptr,h as ptr,i as ptr) from "/usr/lib/libSystem.B.dylib" symbol "probe_pointer_many" returns bool
            extern function outPtr(out value as ptr) from "/usr/lib/libSystem.B.dylib" symbol "probe_pointer_out" returns void
            function main(args)
              values = [getPtr(0),getPtr(1),getPtr(2)]
              storage = bytes(24)
              i = 0
              while i < 3
                nativePointerWrite(nativeBytesPtr(storage) + i * 8, values[i])
                i = i + 1
              end while
              gc_collect()
              i = 0
              while i < 3
                restored = nativePointerRead(nativeBytesPtr(storage) + i * 8)
                print typeof(restored)
                print typeName(restored)
                print typeof(restored) == "pointer"
                print restored == values[i]
                print restored == getPtr(i)
                i = i + 1
              end while
              print values[0] != values[1]
              print same(values[0],values[1],values[2],values[0],values[1],values[2],values[0],values[1],values[2])
              indirect = same
              print indirect(values[0],values[1],values[2],values[0],values[1],values[2],values[0],values[1],values[2])
              print outPtr() == values[1]
              nativePointerWrite(nativeBytesPtr(storage), void)
              print nativePointerRead(nativeBytesPtr(storage))
              print typeof(try(nativePointerRead(0)))
              print typeof(try(nativePointerWrite("bad", values[0])))
              return 0
            end function
        '''
        from unicorn import arm64_const as r
        def many(uc, args):
            stack = uc.reg_read(r.UC_ARM64_REG_SP)
            actual = tuple(args) + (struct.unpack('<Q', uc.mem_read(stack, 8))[0],)
            self.assertEqual(actual, high * 3)
            return 1
        def out(uc, args):
            uc.mem_write(args[0], struct.pack('<Q', high[1]))
            return 0
        expected = (b'pointer\npointer\ntrue\ntrue\ntrue\n' * 3
                    + b'true\ntrue\ntrue\ntrue\n0\nerror\nerror\n')
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                actual = run_macho(image, instruction_limit=12_000_000, native_functions={
                    'probe_pointer': lambda uc, args: high[args[0]],
                    'probe_pointer_many': many, 'probe_pointer_out': out})
                self.assertEqual(actual, (expected, 0))

    def test_pointer_callback_roundtrip_and_foreign_gc(self):
        high = 0x923456789ABCDEF1
        source = '''
            extern function invoke(fn as ptr) from "/usr/lib/libSystem.B.dylib" symbol "probe_pointer_callback" returns ptr
            extern function getPtr() from "/usr/lib/libSystem.B.dylib" symbol "probe_pointer" returns ptr
            function callback(value)
              keep = [value,bytes("root")]
              gc_collect()
              print typeof(keep[0])
              return keep[0]
            end function
            function main(args)
              print invoke(nativeCallback(callback,"c:ptr->ptr")) == getPtr()
              return 0
            end function
        '''
        for compiler, image in self.images(source):
            for foreign in (False, True):
                def native(uc, args):
                    def check(integer, floating):
                        self.assertEqual(integer, high)
                        return integer
                    return NativeCallback(args[0], (high,), continuation=check, foreign=foreign)
                with self.subTest(compiler=compiler, foreign=foreign):
                    self.assertEqual(run_macho(image, instruction_limit=8_000_000, native_functions={
                        'probe_pointer_callback': native, 'probe_pointer': lambda uc,args: high}),
                        (b'pointer\ntrue\n', 0))

    def test_f32_register_stack_return_out_and_variadic_promotion(self):
        source = '''
            extern function fixed(a as f32,b as f32,c as f32,d as f32,e as f32,f as f32,g as f32,h as f32,i as f32,j as f32) from "/usr/lib/libSystem.B.dylib" symbol "probe_f32" returns f32
            extern function varargs(tag as i32,value as f32) from "/usr/lib/libSystem.B.dylib" symbol "probe_varf32" returns double variadic 1
            extern function outFloat(out value as f32) from "/usr/lib/libSystem.B.dylib" symbol "probe_outf32" returns void
            function main(args)
              print fixed(1.25,2.25,3.25,4.25,5.25,6.25,7.25,8.25,9.25,10.25)
              indirect = fixed
              print indirect(1.25,2.25,3.25,4.25,5.25,6.25,7.25,8.25,9.25,10.25)
              print varargs(7,0.1)
              print outFloat()
              return 0
            end function
        '''
        from unicorn import arm64_const as r
        def native(uc, args):
            actual = [struct.unpack('<f', struct.pack('<I', uc.reg_read(r.UC_ARM64_REG_S0+i)))[0] for i in range(8)]
            actual.extend(struct.unpack('<ff', uc.mem_read(uc.reg_read(r.UC_ARM64_REG_SP), 8)))
            self.assertEqual(actual, [i + 1.25 for i in range(10)])
            return 0, f32_register(sum(actual))
        def variadic(uc, args):
            self.assertEqual(args[0], 7)
            value = struct.unpack('<d', uc.mem_read(uc.reg_read(r.UC_ARM64_REG_SP), 8))[0]
            self.assertEqual(value, f32(0.1))
            return 0, value
        def out(uc, args):
            uc.mem_write(args[0], struct.pack('<f', -123.5))
            return 0
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, native_functions={
                    'probe_f32': native, 'probe_varf32': variadic, 'probe_outf32': out}),
                    (b'57.5\n57.5\n0.100000001490116\n-123.5\n', 0))

    def test_f32_callback_and_narrow_integer_signs(self):
        source = '''
            extern function invoke(fn as ptr) from "/usr/lib/libSystem.B.dylib" symbol "probe_float_callback" returns f32
            extern function narrow(a as i8,b as u8,c as i16,d as u16,e as i32,f as u32,g as i8,h as u16,i as i8,j as u16,k as i16) from "/usr/lib/libSystem.B.dylib" symbol "probe_narrow" returns i8
            extern function u16ret() from "/usr/lib/libSystem.B.dylib" symbol "probe_u16" returns u16
            extern function i16ret() from "/usr/lib/libSystem.B.dylib" symbol "probe_i16" returns i16
            function callback(a,b,c)
              gc_collect()
              return a + b + c
            end function
            function main(args)
              print invoke(nativeCallback(callback,"c:f32,i8,u16->f32"))
              print narrow(-2,254,-300,65000,-70000,4000000000,-3,65530,-4,65520,-500)
              print u16ret()
              print i16ret()
              return 0
            end function
        '''
        from unicorn import arm64_const as r
        def invoke(uc, args):
            def check(integer, floating):
                value = struct.unpack('<f', struct.pack('<d', floating)[:4])[0]
                self.assertEqual(value, 65000.25)
                return 0, f32_register(value)
            return NativeCallback(args[0], (0xFE,65000), (f32_register(2.25),), check, True)
        def narrow(uc, args):
            self.assertEqual(tuple(x & 0xFFFFFFFF for x in args),
                             (0xFFFFFFFE,254,0xFFFFFED4,65000,0xFFFEEE90,4000000000,0xFFFFFFFD,65530))
            raw = bytes(uc.mem_read(uc.reg_read(r.UC_ARM64_REG_SP), 6))
            self.assertEqual(raw[0], 252)
            self.assertEqual(struct.unpack_from('<Hh', raw, 2), (65520,-500))
            return 0xCDCDCDCD000000FE  # Only the low result byte is defined.
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, instruction_limit=8_000_000, native_functions={
                    'probe_float_callback': invoke, 'probe_narrow': narrow,
                    'probe_u16': lambda uc,args: 0xABCDFFFF,
                    'probe_i16': lambda uc,args: 0xABCD8001}),
                    (b'65000.25\n-2\n65535\n-32767\n',0))

    def test_full_range_float_formatting(self):
        source = '''
            extern function number(which as i32) from "/usr/lib/libSystem.B.dylib" symbol "probe_number" returns double
            function main(args)
              i = 0
              while i < 5
                print number(i)
                i = i + 1
              end while
              return 0
            end function
        '''
        values = (float('nan'),float('inf'),float('-inf'),1e300,1e-300)
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image, native_functions={
                    'probe_number': lambda uc,args: (0,values[args[0]])}),
                    (b'1.#QNAN\n1.#INF\n-1.#INF\n1.e+300\n1.e-300\n',0))


if __name__ == '__main__':
    unittest.main()
