"""Independent Apple aggregate argument/result ABI execution gates."""
from __future__ import annotations
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from mlc.errors import CompileError
import test_darwin_indirect as indirect
from macos_emulator import run_macho, NativeResult, NativeCallback


def fp_bits(value, width=8):
    return int.from_bytes(struct.pack('<f' if width == 4 else '<d', value), 'little')


def scalar(uc, index, width=8):
    from unicorn import arm64_const as r
    bits = uc.reg_read(r.UC_ARM64_REG_D0 + index)
    return struct.unpack('<f' if width == 4 else '<d', bits.to_bytes(8, 'little')[:width])[0]


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class Aggregates(unittest.TestCase):
    images = indirect.IndirectCalls.images

    def test_nested_hfa_arguments_and_return(self):
        source = '''
        extern struct Rect
          origin as Point
          size as Point
        end struct
        extern struct Point
          x as double
          y as double
        end struct
        extern function area(rect as Rect) from "/usr/lib/libSystem.B.dylib" symbol "probe_area" returns double
        extern function make() from "/usr/lib/libSystem.B.dylib" symbol "probe_make" returns Rect
        function main(args)
          r = Rect(Point(1.25,2.5),Point(3.75,4.0))
          print area(r)
          f = make
          p = f()
          gc_collect()
          print p.origin.x
          print p.origin.y
          print p.size.x
          print p.size.y
          return 0
        end function
        '''
        def area(uc,args):
            self.assertEqual([scalar(uc,i) for i in range(4)],[1.25,2.5,3.75,4.0])
            return 0,11.5
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={
                    'probe_area':area,
                    'probe_make':lambda uc,args:NativeResult(fp_bits={i:fp_bits(v) for i,v in enumerate([1.25,2.5,3.75,4.0])})}),
                    (b'11.5\n1.25\n2.5\n3.75\n4.\n',0))

    def test_mixed_small_struct_and_full_width_pointer(self):
        high=0xC123456789ABCDE7
        source='''
        extern struct Mixed
          n as i32
          flag as bool
          p as ptr
        end struct
        extern function pointer() from "/usr/lib/libSystem.B.dylib" symbol "probe_pointer" returns ptr
        extern function swap(m as Mixed) from "/usr/lib/libSystem.B.dylib" symbol "probe_mixed" returns Mixed
        function main(args)
          item = Mixed(-7,true,pointer())
          value = swap(item)
          print value.n
          print value.flag
          print value.p == item.p
          print typeof(try(swap([1,2,3])))
          return 0
        end function
        '''
        def mixed(uc,args):
            self.assertEqual(args[0],0x00000001fffffff9)
            self.assertEqual(args[1],high)
            return NativeResult(42,gpr={1:high})
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={
                    'probe_pointer':lambda uc,args:high,'probe_mixed':mixed}),
                    (b'42\nfalse\ntrue\nerror\n',0))

    def test_large_copy_indirect_result_and_callback_gc(self):
        from unicorn import arm64_const as r
        source='''
        extern struct Large
          a as i64
          b as i64
          c as i64
        end struct
        extern function transform(value as Large,callback as ptr) from "/usr/lib/libSystem.B.dylib" symbol "probe_large" returns Large
        function callback()
          gc_collect()
          return 0
        end function
        function main(args)
          source = Large(10,20,30)
          value = transform(source,nativeCallback(callback,"c:->void"))
          print source.a
          print value.a
          print value.b
          print value.c
          return 0
        end function
        '''
        def transform(uc,args):
            self.assertEqual(bytes(uc.mem_read(args[0],24)),struct.pack('<qqq',10,20,30))
            uc.mem_write(args[0],struct.pack('<q',99))
            output=uc.reg_read(r.UC_ARM64_REG_X8)
            def resume(integer,floating):
                uc.mem_write(output,struct.pack('<qqq',100,200,300))
                return 0
            return NativeCallback(args[1],continuation=resume)
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={'probe_large':transform}),
                                 (b'10\n100\n200\n300\n',0))

    def test_register_exhaustion_and_packed_stack(self):
        from unicorn import arm64_const as r
        source='''
        extern struct Pair
          a as i64
          b as i64
        end struct
        extern struct Floats
          a as f32
          b as f32
        end struct
        extern function ints(a as i32,b as i32,c as i32,d as i32,e as i32,f as i32,g as i32,p as Pair,last as i8) from "/usr/lib/libSystem.B.dylib" symbol "probe_spill_int" returns i32
        extern function floats(a as double,b as double,c as double,d as double,e as double,f as double,g as double,p as Floats,last as double) from "/usr/lib/libSystem.B.dylib" symbol "probe_spill_float" returns i32
        function main(args)
          print ints(1,2,3,4,5,6,7,Pair(80,90),-3)
          print floats(1.0,2.0,3.0,4.0,5.0,6.0,7.0,Floats(1.25,2.5),3.75)
          return 0
        end function
        '''
        def ints(uc,args):
            self.assertEqual(args[:7],list(range(1,8)))
            sp=uc.reg_read(r.UC_ARM64_REG_SP)
            self.assertEqual(bytes(uc.mem_read(sp,17)),struct.pack('<qqb',80,90,-3))
            return 42
        def floats(uc,args):
            self.assertEqual([scalar(uc,i) for i in range(7)],[float(i) for i in range(1,8)])
            sp=uc.reg_read(r.UC_ARM64_REG_SP)
            self.assertEqual(bytes(uc.mem_read(sp,16)),struct.pack('<ffd',1.25,2.5,3.75))
            return 43
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={
                    'probe_spill_int':ints,'probe_spill_float':floats}),(b'42\n43\n',0))

    def test_variadic_aggregate_and_omitted_out(self):
        from unicorn import arm64_const as r
        source='''
        extern struct Quad
          a as double
          b as double
          c as double
          d as double
        end struct
        extern struct Pair
          a as i32
          b as i32
        end struct
        extern function variadic(id as i32,value as Quad,last as i32) from "/usr/lib/libSystem.B.dylib" symbol "probe_variadic_aggregate" returns i32 variadic 1
        extern function outValue(input as Pair,out output as Pair) from "/usr/lib/libSystem.B.dylib" symbol "probe_aggregate_out" returns bool
        function main(args)
          print variadic(7,Quad(1.0,2.0,3.0,4.0),9)
          p = outValue(Pair(11,22))
          print p.a
          print p.b
          return 0
        end function
        '''
        def variadic(uc,args):
            self.assertEqual(args[0],7)
            sp=uc.reg_read(r.UC_ARM64_REG_SP)
            self.assertEqual(bytes(uc.mem_read(sp,40)),struct.pack('<ddddq',1,2,3,4,9))
            return 51
        def out_value(uc,args):
            self.assertEqual(args[0],11|(22<<32))
            uc.mem_write(args[1],struct.pack('<ii',33,44))
            return 1
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={
                    'probe_variadic_aggregate':variadic,'probe_aggregate_out':out_value}),(b'51\n33\n44\n',0))

class AggregateLayoutValidation(unittest.TestCase):
    def reject(self, source, target):
        with tempfile.TemporaryDirectory(prefix='mlc_aggregate_layout_') as directory:
            path = Path(directory) / 'layout.ml'
            path.write_text(source + '\nfunction main(args)\n  return 0\nend function\n')
            output = Path(directory) / 'layout'
            with self.assertRaisesRegex(CompileError, 'unsupported.*field type'):
                indirect.compile_to_exe(str(path), str(output), target=target)
            compiler = os.environ.get('MINILANG_MACOS_ML_COMPILER')
            if compiler:
                result = subprocess.run([compiler, str(path), str(output), '--target', target],
                                        capture_output=True, timeout=180)
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex((result.stdout + result.stderr).decode(), 'unsupported.*field type')

    def test_managed_binary_field_types_are_not_c_fields(self):
        for target in ('macos-arm64', 'windows-x64', 'linux-x64', 'minux-x64'):
            for field_type in ('string', 'array', 'bytes'):
                with self.subTest(target=target, field_type=field_type):
                    self.reject('extern struct Invalid\n  value as ' + field_type + '\nend struct\n', target)

    def test_old_targets_reject_nested_extern_fields(self):
        source = 'extern struct Inner\n  value as i32\nend struct\nextern struct Outer\n  value as Inner\nend struct\n'
        for target in ('windows-x64', 'linux-x64', 'minux-x64'):
            with self.subTest(target=target):
                self.reject(source, target)


if __name__ == '__main__':
    unittest.main()
