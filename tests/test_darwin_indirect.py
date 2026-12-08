"""Typed indirect Apple C calls, executed as generated A64 in both compilers."""
from __future__ import annotations
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from mlc.compiler import compile_to_exe
from macos_emulator import run_macho


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class IndirectCalls(unittest.TestCase):
    def images(self, source):
        with tempfile.TemporaryDirectory(prefix='mlc_indirect_') as directory:
            root = Path(directory)
            path = root / 'indirect.ml'
            path.write_text(textwrap.dedent(source).lstrip())
            output = root / 'indirect'
            compile_to_exe(str(path), str(output), target='macos-arm64', include_dirs=[str(ROOT)],
                           heap_config={'reserve_bytes':16777216,'commit_bytes':65536,'gc_bytes_limit':32768})
            yield 'python', output.read_bytes()
            compiler = os.environ.get('MINILANG_MACOS_ML_COMPILER')
            if compiler:
                result = subprocess.run([compiler,str(path),str(output),'--target','macos-arm64','-I',str(ROOT),
                                         '--heap-reserve','16m','--heap-commit','64k','--gc-limit','32k'],
                                        capture_output=True,timeout=180)
                self.assertEqual(result.returncode,0,(result.stdout+result.stderr).decode())
                yield 'self-hosted', output.read_bytes()

    def test_integer_stack_and_gc_reentry(self):
        source = '''
        function callback(a,b,c,d,e,f,g,h,i,j)
          gc_collect()
          return a+b+c+d+e+f+g+h+i+j
        end function
        function main(args)
          p = nativeCallback(callback,"c:i32,i32,i32,i32,i32,i32,i32,i32,i32,i32->i32")
          print nativeCall(p,"c:i32,i32,i32,i32,i32,i32,i32,i32,i32,i32->i32",1,2,3,4,5,6,7,8,9,10)
          print typeof(try(nativeCall(0,"c:->void")))
          print typeof(try(nativeCall(p,"c:i32->i32","bad")))
          return 0
        end function
        '''
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000),(b'55\nerror\nerror\n',0))

    def test_float_banks_stack_and_narrow_types(self):
        source = '''
        function add(a,b,c,d,e,f,g,h,i,j)
          return a+b+c+d+e+f+g+h+i+j
        end function
        function narrow(a,b,c,d,e)
          print a
          print b
          print c
          print d
          print e
          return -2
        end function
        function main(args)
          f = nativeCallback(add,"c:double,f32,double,f32,double,f32,double,f32,f32,double->f32")
          print nativeCall(f,"c:double,f32,double,f32,double,f32,double,f32,f32,double->f32",1.25,2.5,3.75,4.0,5.25,6.5,7.75,8.0,9.25,10.5)
          p = nativeCallback(narrow,"c:i8,u8,i16,u16,bool->i8")
          print nativeCall(p,"c:i8,u8,i16,u16,bool->i8",255,511,65534,131071,true)
          return 0
        end function
        '''
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000),(b'58.75\n-1\n255\n-2\n65535\ntrue\n-2\n',0))

    def test_pointer_and_void_completion(self):
        source = '''
        extern function getPtr() from "/usr/lib/libSystem.B.dylib" symbol "probe_high_pointer" returns ptr
        function echo(pointer)
          gc_collect()
          return pointer
        end function
        function completion(block, accepted)
          print block == getPtr()
          print accepted
          return 0
        end function
        function main(args)
          pointer = getPtr()
          echoPointer = nativeCallback(echo,"c:ptr->ptr")
          print nativeCall(echoPointer,"c:ptr->ptr",pointer) == pointer
          done = nativeCallback(completion,"c:ptr,bool->void")
          print typeof(nativeCall(done,"c:ptr,bool->void",pointer,true))
          return 0
        end function
        '''
        for compiler, image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={
                    'probe_high_pointer': lambda uc,args: 0xC123456789ABCDE7}),
                    (b'true\ntrue\ntrue\nvoid\n',0))

if __name__ == '__main__':
    unittest.main()
