"""Capturing closures with explicit C userdata and managed lifetime ownership."""
from __future__ import annotations
import importlib.util
import unittest
import test_darwin_indirect as indirect
from macos_emulator import run_macho, NativeCallback


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class ContextCallbacks(unittest.TestCase):
    images = indirect.IndirectCalls.images

    def test_independent_mutable_captures_after_gc(self):
        source = '''
        function makeCounter(start)
          value = start
          function add(delta)
            value = value + delta
            gc_collect()
            return value
          end function
          return nativeCallbackWithContext(add,"c:ptr,i32->i32")
        end function
        function main(args)
          a = makeCounter(10)
          b = makeCounter(20)
          gc_collect()
          print nativeCall(a[0],"c:ptr,i32->i32",a[1],5)
          print nativeCall(b[0],"c:ptr,i32->i32",b[1],6)
          print nativeCall(a[0],"c:ptr,i32->i32",a[1],7)
          print typeof(try(nativeCallbackWithContext(42,"c:ptr->void")))
          print typeof(try(nativeCallbackWithContext(a[1],"c:ptr->void")))
          return 0
        end function
        '''
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000),
                                 (b'15\n26\n22\nerror\nerror\n',0))

    def test_foreign_pthread_attaches_and_roots_closure(self):
        source = '''
        extern function invoke(fn as ptr,userdata as ptr,delta as i32) from "/usr/lib/libSystem.B.dylib" symbol "probe_context_foreign" returns i32
        function makeCounter(start)
          value = start
          function add(delta)
            data = [bytes("retained"),value]
            gc_collect()
            print decode(data[0])
            value = value + delta
            return value
          end function
          return nativeCallbackWithContext(add,"c:ptr,i32->i32")
        end function
        function main(args)
          binding = makeCounter(35)
          gc_collect()
          print invoke(binding[0],binding[1],7)
          print invoke(binding[0],binding[1],8)
          gc_collect()
          print "done"
          return 0
        end function
        '''
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000,native_functions={
                    'probe_context_foreign':lambda uc,args:NativeCallback(args[0],args=(args[1],args[2]),foreign=True)}),
                    (b'retained\n42\nretained\n50\ndone\n',0))

    def test_context_on_stack_and_mixed_float_argument(self):
        source = '''
        function make(start)
          value = start
          function add(a,b,c,d,e,f,g,h,i)
            gc_collect()
            value = value + a+b+c+d+e+f+g+h+i
            return value
          end function
          return nativeCallbackWithContext(add,"c:i32,i32,i32,i32,i32,i32,i32,i32,ptr,f32->double",8)
        end function
        function main(args)
          binding = make(10.5)
          print nativeCall(binding[0],"c:i32,i32,i32,i32,i32,i32,i32,i32,ptr,f32->double",1,2,3,4,5,6,7,8,binding[1],9.25)
          return 0
        end function
        '''
        for compiler,image in self.images(source):
            with self.subTest(compiler=compiler):
                self.assertEqual(run_macho(image,instruction_limit=6000000),(b'55.75\n',0))

if __name__ == '__main__':
    unittest.main()
