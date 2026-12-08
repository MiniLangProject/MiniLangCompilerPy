"""Managed-runtime differential gates for the macOS ARM64 target.

The reference programs execute as native Linux x64; the Darwin images run in
the independent test-only Mach-O/ABI emulator.  This verifies language/runtime
behavior, not Apple's loader, framework implementations or real concurrency.
Optional Unicorn and an optional self-hosted compiler are test dependencies.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from mlc.compiler import compile_to_exe
from macos_emulator import run_macho

SMALL_HEAP = {
    "reserve_bytes": 16 * 1024 * 1024,
    "commit_bytes": 64 * 1024,
    "grow_min_bytes": 16 * 1024,
    "gc_bytes_limit": 32 * 1024,
}
AVAILABLE = (importlib.util.find_spec("unicorn") is not None
             and sys.platform.startswith("linux")
             and platform.machine().lower() in ("x86_64", "amd64"))


@unittest.skipUnless(AVAILABLE, "requires Linux x64 and optional test-only Unicorn")
class ManagedRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="minilang_managed_macos_")
        cls.directory = Path(cls.temporary.name)
        cls.alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def source(self, text, suffix=""):
        source = self.directory / (self._testMethodName + suffix + ".ml")
        source.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
        return source

    def compare_file(self, source, *, limit=15_000_000, expected=None,
                     heap=None, input_data=b"", argv=(), native_libraries=None,
                     thread_quantums=(2048,), write_plan=()):
        heap = dict(SMALL_HEAP if heap is None else heap)
        stem = self.directory / source.stem
        linux = stem.with_suffix(".linux")
        compile_to_exe(str(source), str(linux), target="linux-x64",
                       include_dirs=[str(ROOT)], heap_config=heap)
        linux.chmod(0o700)
        baseline = subprocess.run([str(linux), *argv], input=input_data,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=30)
        self.assertEqual(baseline.returncode, 0,
                         (baseline.stdout + baseline.stderr).decode("utf-8", "replace"))
        self.assertEqual(baseline.stderr, b"")
        wanted = (baseline.stdout, baseline.returncode)
        if expected is not None:
            self.assertEqual(wanted, (expected, 0), "native reference fixture changed")
        image_path = stem.with_suffix(".macho")
        compile_to_exe(str(source), str(image_path), target="macos-arm64",
                       include_dirs=[str(ROOT)], heap_config=heap)
        images = [("python", image_path.read_bytes())]
        if self.alternate:
            output = stem.with_suffix(".selfhost.macho")
            command = [self.alternate, str(source), str(output), "--target", "macos-arm64",
                       "-I", str(ROOT), "--heap-reserve", str(heap.get("reserve_bytes", 16777216)),
                       "--heap-commit", str(heap.get("commit_bytes", 65536)),
                       "--heap-grow", str(heap.get("grow_min_bytes", 16384)),
                       "--gc-limit", str(heap.get("gc_bytes_limit", 32768))]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode("utf-8", "replace"))
            images.append(("self-hosted", output.read_bytes()))
        for compiler, image in images:
            for quantum in thread_quantums:
                with self.subTest(compiler=compiler, thread_quantum=quantum):
                    trace = []
                    try:
                        actual = run_macho(image, slide=0x112340000, write_chunk=3,
                                           instruction_limit=limit, input_data=input_data,
                                           argv=(str(linux), *argv), native_trace=trace,
                                           native_libraries=native_libraries,
                                           thread_quantum=quantum, write_plan=write_plan)
                    except Exception as exc:
                        self.fail(f"{source.name}: {exc}\nLast native calls: {trace[-12:]!r}")
                    self.assertEqual(actual, wanted, f"{source.name}; calls={trace[-6:]!r}")

    def fixtures(self, *names, **kwargs):
        for name in names:
            with self.subTest(fixture=name):
                self.compare_file(ROOT / "tests" / name, **kwargs)

    def test_objects_and_default_arguments(self):
        self.fixtures("language_class_features.ml", "language_class_dispatch.ml",
                      "language_default_stack_args.ml", "language_default_lambda.ml")

    def test_arrays_typed_storage_and_variadic_calls(self):
        self.fixtures("language_typed_arrays.ml", "language_packed_array.ml",
                      "language_variadic.ml")
        text = (ROOT / "tests" / "array_equality_semantics.ml").read_text()
        text = text.replace("#else\nextern function nativeSqrt", '#elif TARGET_OS == "macos"\nextern function nativeSqrt(value as double) from "/usr/lib/libSystem.B.dylib" symbol "sqrt" returns double\n#else\nextern function nativeSqrt')
        self.compare_file(self.source(text, "_array_equality"))

    def test_closure_mutation_and_iterators(self):
        self.fixtures("language_typed_bindings.ml", "language_iterator.ml")

    def test_async_tasks_and_thread_context_lifecycle(self):
        self.fixtures("language_async.ml", "gc_async_fallback.ml", limit=20_000_000)
        self.compare_file(self.source('''
            ready = array(2, 0)
            released = false
            function worker(index)
              global ready, released
              ready[index] = 1
              while not released
                threadSleep(0)
              end while
              result = void
              for iteration = 0 to 11
                result = [index, "worker:" + index, bytes(31, index + 1), iteration * 0.123456789012345]
                if (iteration % 3) == 0 then gc_collect() end if
              end for
              return result
            end function
            function main(args)
              global released
              workers = [Thread(worker), Thread(worker)]
              for index = 0 to 1
                if not workers[index].Start(index) then return 1 end if
              end for
              while ready[0] + ready[1] < 2
                threadSleep(0)
              end while
              released = true
              for index = 0 to 1
                if not workers[index].Join(10000) then return 2 end if
                value = workers[index].Result()
                if value[0] != index or value[1] != "worker:" + index then return 3 end if
                if value[2][30] != index + 1 or typeof(value[3]) != "float" then return 4 end if
                if not workers[index].Close() then return 5 end if
              end for
              gc_collect()
              print "THREAD TLS/GC/JOIN/CLOSE [OK]"
              return 0
            end function
        '''), expected=b"THREAD TLS/GC/JOIN/CLOSE [OK]\n", limit=5_000_000,
             thread_quantums=(257, 2048))

    def test_dynamic_utf8_bytes_mutable_slices_and_errors(self):
        self.compare_file(self.source('''
            function writeAt(value, index, replacement)
              value[index] = replacement
            end function
            function main(args)
              text = "Grüße " + 42 + " — 世界"
              storage = bytes(text)
              if decode(storage) != text then return 1 end if
              measure = len
              if measure(bytes("a\\0b")) != 3 then return 8 end if
              alias = storage
              alias[0] = 103
              if decode(storage) != "grüße 42 — 世界" then return 2 end if
              part = slice(storage, 0, 7)
              part[0] = 71
              if decode(part) != "Grüße" then return 3 end if
              if decode(storage) != "grüße 42 — 世界" then return 4 end if
              overlap = bytes("abcdef")
              copyBytes(overlap, 1, overlap, 0, 5)
              if decode(overlap) != "aabcde" then return 5 end if
              values = [text, storage, part, [1, 2, 3]]
              values[3][1] = 99
              gc_collect()
              if values[3][1] != 99 or decode(values[2]) != "Grüße" then return 6 end if
              bad = try(writeAt(storage, 99999, 65))
              if typeof(bad) != "error" or bad.code != 1300 then return 7 end if
              print decode(storage)
              print "BYTES/SLICES/ERRORS [OK]"
              return 0
            end function
        '''), expected="grüße 42 — 世界\nBYTES/SLICES/ERRORS [OK]\n".encode(),
             write_plan=(-4, 2, -4, 1))

    def test_small_heap_cycles_closures_and_boxed_float_roots(self):
        self.compare_file(self.source('''
            struct Node
              next
              payload
              number
            end struct
            function counter(start)
              value = start
              function increment(delta)
                previous = value
                value = previous + delta
                return value
              end function
              return increment
            end function
            function produce(index)
              return Node(void, ["node:" + index, bytes(67, index % 251), index * 0.123456789012345], index)
            end function
            moduleRoot = produce(77)
            function main(args)
              retained = array(8)
              nextValue = counter(10)
              gc_set_limit(4096)
              before = gc_stat(0)
              for index = 0 to 47
                node = produce(index)
                node.next = node
                retained[index % 8] = node
                garbage = [produce(index + 900), [bytes(53), "discard:" + index]]
                if nextValue(1) != index + 11 then return 1 end if
                if (index % 6) == 0 then gc_collect() end if
              end for
              gc_collect()
              if gc_stat(0) <= before then return 2 end if
              for index = 0 to 7
                node = retained[index]
                if node.number != index + 40 or node.next.number != node.number then return 3 end if
                if node.payload[0] != "node:" + (index + 40) then return 4 end if
                if len(node.payload[1]) != 67 or typeof(node.payload[2]) != "float" then return 5 end if
              end for
              if moduleRoot.payload[0] != "node:77" or nextValue(2) != 60 then return 6 end if
              print "GC GRAPH/CLOSURE/FLOAT ROOTS [OK]"
              return 0
            end function
        '''), expected=b"GC GRAPH/CLOSURE/FLOAT ROOTS [OK]\n", limit=35_000_000)

    def test_binary_f32_f64_and_numeric_special_values(self):
        self.fixtures("binary_layout.ml")
        self.compare_file(self.source('''
            binary struct Sample
              narrow as f32
              wide as f64
            end struct
            function step(value as float)
              return value * 0.75 + 0.123456789012345
            end function
            function main(args)
              sample = Sample(0.1, 0.123456789012345)
              gc_set_limit(4096)
              for index = 1 to 12
                sample.wide = step(sample.wide)
                sample.narrow = sample.wide
                gc_collect()
                if typeof(sample.wide) != "float" or sample.narrow <= 0.0 then return 1 end if
              end for
              nan = nativeValueFromRaw((2143289344 << 3) | 5)
              infinity = nativeValueFromRaw((2139095040 << 3) | 5)
              negativeZero = nativeValueFromRaw((2147483648 << 3) | 5)
              if nan == nan or not (nan != nan) then return 2 end if
              if infinity <= 1000000000.0 then return 3 end if
              if negativeZero != 0 then return 4 end if
              result = step(nan)
              if result == result then return 5 end if
              if typeof(toFloat(17)) != "float" then return 6 end if
              print "F32/F64/NAN/INF [OK]"
              return 0
            end function
        '''), limit=20_000_000)

    def test_portable_std_bytes_codecs_and_quote(self):
        self.compare_file(self.source(r'''
            import std.platform as platform
            import std.bytes as b
            import std.fmt as fmt
            import std.encoding.base64 as base64
            import std.compress.rle as rle
            import std.compress.lz4 as lz4
            function main(args)
            #if TARGET_OS == "macos"
              if platform.operatingSystem() != "macos" or platform.architecture() != "arm64" then return 1 end if
              if platform.dynamicLibraryExtension() != ".dylib" or not platform.isMacOS() then return 2 end if
            #endif
              left = bytes(37, 0x55)
              right = bytes(37, 0x0f)
              if not b.ctEquals(b.xor(left, right), bytes(37, 0x5a)) then return 3 end if
              b.xorInPlace(left, right)
              if not b.ctEquals(left, bytes(37, 0x5a)) then return 4 end if
              payload = bytes(257, 0)
              for index = 0 to 256
                payload[index] = ((index div 17) ^ (index % 7)) & 255
              end for
              packed = [rle.encode(payload), lz4.encode(payload), base64.toBase64(payload)]
              gc_collect()
              if not b.ctEquals(rle.decode(packed[0], len(payload)), payload) then return 5 end if
              if not b.ctEquals(lz4.decode(packed[1], len(payload)), payload) then return 6 end if
              if not b.ctEquals(base64.fromBase64(packed[2]), payload) then return 7 end if
              if base64.fromBase64("?==?") != void then return 8 end if
              if fmt.quote("a\n\t\\\"") != "\"a\\n\\t\\\\\\\"\"" then return 9 end if
              print "STD BYTES/CODECS/QUOTE [OK]"
              return 0
            end function
        '''), expected=b"STD BYTES/CODECS/QUOTE [OK]\n", limit=10_000_000)

    @unittest.skipUnless(shutil.which("cc"), "optional host C compiler builds the native FFI test oracle")
    def test_general_ffi_register_banks_packed_stack_out_variadic_and_library_identity(self):
        from unicorn import arm64_const as arm
        c_source = self.directory / "ffi_fixture.c"
        integer_params = ",".join(f"int64_t a{i}" for i in range(10))
        narrow_params = ",".join(f"int32_t a{i}" for i in range(10))
        mixed_params = ",".join(f"int32_t i{i},double d{i}" for i in range(10))
        c_source.write_text(
            '#include <stdint.h>\n#include <stdarg.h>\n'
            f'int64_t sum10({integer_params}) {{ return ' + "+".join(f"a{i}*{i+1}" for i in range(10)) + '; }\n'
            f'int64_t narrow10({narrow_params}) {{ return ' + "+".join(f"(int64_t)a{i}*{i+1}" for i in range(10)) + '; }\n'
            f'double mixed20({mixed_params}) {{ return ' + "+".join(f"i{i}*10.0+d{i}" for i in range(10)) + '; }\n'
            'double out_double(double value,double *output) { *output=value+100.0; return value/2.0; }\n'
            'int64_t varmix(int count,...) { va_list v;va_start(v,count);int64_t total=0;for(int i=0;i<count;i++){total+=va_arg(v,int64_t)*100;total+=(int64_t)(va_arg(v,double)*4);}va_end(v);return total; }\n'
            'const char *echo_string(const char *text) { return text; }\n'
            'int64_t same_name(void) { return LIB_VALUE; }\n', encoding="utf-8")
        libraries = []
        for value in (101, 202):
            library = self.directory / f"libffi_{value}.so"
            result = subprocess.run([shutil.which("cc"), "-shared", "-fPIC", "-O2", f"-DLIB_VALUE={value}", str(c_source), "-o", str(library)], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            libraries.append(library)
        declarations = (
            "extern function sum10(" + ",".join(f"a{i} as i64" for i in range(10)) + ') from FFI_A symbol "sum10" returns i64\n'
            "extern function narrow10(" + ",".join(f"a{i} as i32" for i in range(10)) + ') from FFI_A symbol "narrow10" returns i64\n'
            "extern function mixed20(" + ",".join(f"i{i} as i32,d{i} as double" for i in range(10)) + ') from FFI_A symbol "mixed20" returns double\n'
            'extern function outDouble(value as double,out output as double) from FFI_A symbol "out_double" returns double\n'
            "extern function varmix(count as i32," + ",".join(f"i{i} as i64,d{i} as double" for i in range(5)) + ') from FFI_A symbol "varmix" returns i64 variadic 1\n'
            'extern function echoString(text as cstr) from FFI_A symbol "echo_string" returns cstr\n'
            'extern function libraryA() from FFI_A symbol "same_name" returns i64\n'
            'extern function libraryB() from FFI_B symbol "same_name" returns i64\n'
        )
        integers = list(range(1, 11))
        signed = [(-1 if i % 2 == 0 else 1) * (i + 1) for i in range(10)]
        decimals = [i + 0.5 for i in range(10)]
        calls = 'function main(args)\n'
        calls += '  print sum10(' + ",".join(map(str, integers)) + ')\n'
        calls += '  print narrow10(' + ",".join(map(str, signed)) + ')\n'
        calls += '  print mixed20(' + ",".join(f"{a},{b}" for a, b in zip(signed, decimals)) + ')\n'
        calls += '  print outDouble(42.5)\n'
        calls += '  print varmix(5,' + ",".join(f"{i+1},{i+0.25}" for i in range(5)) + ')\n'
        calls += '  text = "Grüße:" + 42\n  print echoString(text)\n  print libraryA()\n  print libraryB()\n  return 0\nend function\n'
        def signed32(value):
            value &= 0xFFFFFFFF
            return value - (1 << 32) if value & 0x80000000 else value
        def fp(machine, index):
            return struct.unpack("<d", struct.pack("<Q", machine.reg_read(arm.UC_ARM64_REG_D0 + index)))[0]
        def sum10(machine, args):
            sp = machine.reg_read(arm.UC_ARM64_REG_SP)
            values = args + list(struct.unpack("<QQ", machine.mem_read(sp, 16)))
            self.assertEqual(values, integers)
            return sum(value * (i + 1) for i, value in enumerate(values))
        def narrow10(machine, args):
            sp = machine.reg_read(arm.UC_ARM64_REG_SP)
            values = list(map(signed32, args)) + list(struct.unpack("<ii", machine.mem_read(sp, 8)))
            self.assertEqual(values, signed)
            return sum(value * (i + 1) for i, value in enumerate(values))
        def mixed20(machine, args):
            sp = machine.reg_read(arm.UC_ARM64_REG_SP)
            values = list(map(signed32, args)) + [struct.unpack("<i", machine.mem_read(sp + offset, 4))[0] for offset in (0, 16)]
            floats = [fp(machine, i) for i in range(8)] + [struct.unpack("<d", machine.mem_read(sp + offset, 8))[0] for offset in (8, 24)]
            self.assertEqual(values, signed)
            self.assertEqual(floats, decimals)
            return 0, sum(value * 10 + dec for value, dec in zip(values, floats))
        def out_double(machine, args):
            value = fp(machine, 0)
            self.assertEqual(value, 42.5)
            machine.mem_write(args[0], struct.pack("<d", value + 100))
            return 0, value / 2
        def varmix(machine, args):
            self.assertEqual(args[0], 5)
            sp = machine.reg_read(arm.UC_ARM64_REG_SP)
            total = 0
            for i in range(5):
                value, dec = struct.unpack("<qd", machine.mem_read(sp + i * 16, 16))
                self.assertEqual((value, dec), (i + 1, i + 0.25))
                total += value * 100 + int(dec * 4)
            return total
        doubles = {"sum10": sum10, "narrow10": narrow10, "mixed20": mixed20,
                   "out_double": out_double, "varmix": varmix,
                   "echo_string": lambda machine, args: args[0],
                   "same_name": lambda machine, args: 101}
        mac_declarations = declarations.replace("FFI_A", '"/test/libffi_a.dylib"').replace("FFI_B", '"/test/libffi_b.dylib"')
        linux_declarations = declarations.replace("FFI_A", '"' + str(libraries[0]) + '"').replace("FFI_B", '"' + str(libraries[1]) + '"')
        conditional = '#if TARGET_OS == "macos"\n' + mac_declarations + '#else\n' + linux_declarations + '#endif\n'
        self.compare_file(self.source(conditional + calls),
                          native_libraries={"/test/libffi_a.dylib": doubles,
                                            "/test/libffi_b.dylib": {"same_name": lambda machine, args: 202}})


if __name__ == "__main__":
    unittest.main()
