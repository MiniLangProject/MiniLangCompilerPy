"""Independent scalar/CLI regressions for the experimental macOS target.

Run with ``python tests/test_macos_arm64.py`` on an x86-64 Linux host. The
semantic tests use real Linux-x64 programs as the language oracle and the
independent ``macos_emulator`` loader for the generated ARM64 instructions.
Unicorn is an optional *test-only* dependency; the CLI/container tests do not
require it. This does not substitute for running the images on a real Mac.

Set MINILANG_MACOS_ML_COMPILER to a built self-hosted compiler CLI to run every
case through that compiler as well. A compiler path, not a shell command, is
expected. Neither compiler requires a platform assembler/linker for these tests.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mlc.compiler import compile_to_exe
from macos_emulator import run_macho


@dataclass(frozen=True)
class Compiler:
    name: str
    command: tuple[str, ...]


def compilers() -> list[Compiler]:
    result = [Compiler("python", (sys.executable, str(ROOT / "mlc_win64.py")))]
    alternate = os.environ.get("MINILANG_MACOS_ML_COMPILER")
    if alternate:
        path = Path(alternate).resolve()
        if not path.is_file():
            raise AssertionError(f"MINILANG_MACOS_ML_COMPILER does not exist: {path}")
        command = (sys.executable, str(path)) if path.suffix == ".py" else (str(path),)
        result.append(Compiler("minilang", command))
    return result


def invoke(compiler: Compiler, source: Path, output: Path,
           flags: tuple[str, ...] = ("--target", "macos-arm64")):
    return subprocess.run(
        [*compiler.command, str(source), str(output), "-I", str(ROOT), *flags],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90,
    )


def diagnostic(result) -> str:
    return (result.stdout + result.stderr).decode("utf-8", errors="replace")


class WorkspaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="minilang_macos_tests_")
        cls.directory = Path(cls.temporary.name)
        cls.backends = compilers()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def source(self, text: str, suffix: str = "", *, extension: str = ".ml") -> Path:
        path = self.directory / (self._testMethodName + suffix + extension)
        path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
        return path

    def files(self, entries: dict[str, str], *, suffix: str = "") -> Path:
        """Write an isolated import graph; paths are fixed test fixture data."""
        directory = self.directory / (self._testMethodName + suffix)
        directory.mkdir()
        for name, text in entries.items():
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
        return directory

    def build(self, compiler: Compiler, source: Path, output: Path) -> bytes:
        if compiler.name == "python":
            compile_to_exe(str(source), str(output), include_dirs=[str(ROOT)],
                           target="macos-arm64")
        else:
            result = invoke(compiler, source, output)
            self.assertEqual(result.returncode, 0, diagnostic(result))
        self.assertTrue(output.is_file(), "successful compilation produced no image")
        return output.read_bytes()


HAS_UNICORN = importlib.util.find_spec("unicorn") is not None
CAN_EXECUTE_LINUX = (sys.platform.startswith("linux")
                     and platform.machine().lower() in ("x86_64", "amd64"))


@unittest.skipUnless(HAS_UNICORN and CAN_EXECUTE_LINUX,
                     "semantic differential tests require Linux x86-64 and optional Unicorn")
class ScalarSemanticsTests(WorkspaceTest):
    def compare(self, text: str, *, exit_status: int = 0,
                stdout: bytes | None = None, extension: str = ".ml") -> None:
        self.compare_file(self.source(text, extension=extension),
                          exit_status=exit_status, stdout=stdout)

    def compare_file(self, source: Path, *, exit_status: int = 0,
                     stdout: bytes | None = None) -> None:
        reference = source.with_suffix(".linux")
        compile_to_exe(str(source), str(reference), include_dirs=[str(ROOT)],
                       target="linux-x64")
        reference.chmod(0o700)
        baseline = subprocess.run([str(reference)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(baseline.returncode, exit_status,
                         (baseline.stdout + baseline.stderr).decode("utf-8", errors="replace"))
        self.assertEqual(baseline.stderr, b"", "oracle unexpectedly wrote to stderr")
        if stdout is not None:
            self.assertEqual(baseline.stdout, stdout, "the Linux oracle fixture changed")
        wanted = (baseline.stdout, baseline.returncode)
        for compiler in self.backends:
            with self.subTest(compiler=compiler.name):
                image = self.build(compiler, source, source.with_suffix("." + compiler.name + ".macho"))
                # First use the preferred address, then a random nonzero ASLR
                # slide with short writes. Both runs poison caller-saved state.
                for slide, chunk in ((0, None), (None, 3)):
                    with self.subTest(aslr=slide is None, short_write=chunk):
                        actual = run_macho(image, slide=slide, write_chunk=chunk,
                                           instruction_limit=1_000_000)
                        self.assertEqual(actual, wanted)

    def test_signed61_limits_and_overflow(self) -> None:
        self.compare("""
            function arithmetic(left as int, right as int)
              print left + right
              print left - right
              print left * right
              print -left
              print ~left
            end function
            function main(args)
              maximum = 1152921504606846975
              minimum = -1152921504606846976
              print maximum
              print minimum
              arithmetic(maximum, 1)
              arithmetic(minimum, -1)
              arithmetic(9007199254740993, 17)
              return 0
            end function
        """)

    def test_floor_division_and_modulo_signs(self) -> None:
        self.compare("""
            function quotient(left as int, right as int)
              print left div right
              print left % right
            end function
            function main(args)
              quotient(-7, 3)
              quotient(7, -3)
              quotient(-7, -3)
              quotient(7, 3)
              quotient(-6, 3)
              quotient(0, -3)
              quotient(-1152921504606846976, -1)
              return 0
            end function
        """)

    def test_bitwise_and_shift_boundaries(self) -> None:
        self.compare("""
            function shifts(value as int, count as int)
              print value << count
              print value >> count
            end function
            function main(args)
              value = -9
              mask = 255
              print value & mask
              print value | mask
              print value ^ mask
              shifts(value, 0)
              shifts(value, 3)
              shifts(value, 60)
              shifts(value, 63)
              shifts(value, 64)
              shifts(value, 65)
              return 0
            end function
        """)

    def test_negative_shift_produces_void(self) -> None:
        self.compare("""
            function shift(value as int, count as int)
              return value << count
            end function
            print "before"
            print shift(3, -1)
        """, exit_status=1)

    def test_zero_division_produces_void(self) -> None:
        self.compare("""
            function quotient(left as int, right as int)
              return left div right
            end function
            print "before"
            print quotient(7, 0)
        """, exit_status=1)

    def test_void_arithmetic_error(self) -> None:
        self.compare("""
            function main(args)
              value = 7
              value = void
              print "before"
              print value + 1
              print "unreachable"
              return 0
            end function
        """, exit_status=1)

    def test_void_condition_error(self) -> None:
        self.compare("""
            function main(args)
              value = true
              value = void
              print "before"
              if value then print "unreachable" end if
              return 0
            end function
        """, exit_status=1)

    def test_void_unary_error(self) -> None:
        self.compare("""
            function main(args)
              value = true
              value = void
              print not value
              return 0
            end function
        """, exit_status=1)

    def test_typed_return_guard(self) -> None:
        self.compare("""
            function guarded(value as int) returns int
              result = value div 0
              return result
            end function
            print guarded(7)
        """, exit_status=1)

    def test_short_circuit_and_coalesce_evaluation(self) -> None:
        self.compare("""
            calls = 0
            function touch() returns bool
              global calls
              calls += 1
              return true
            end function
            function number() returns int
              global calls
              calls += 1
              return 91
            end function
            function main(args)
              print false and touch()
              print true or touch()
              print calls
              print true and touch()
              print false or touch()
              print calls
              value = 4
              print value ?? number()
              value = void
              print value ?? number()
              print calls
              print false and void
              print true or void
              return 0
            end function
        """)

    def test_utf8_nul_strings_and_dynamic_equality(self) -> None:
        self.compare(r'''
            const greeting = "Grüße 🌍"
            function length(value as string) returns int
              return len(value)
            end function
            function same(left as string, right as string) returns bool
              return left == right
            end function
            function main(args)
              print length("")
              print length("ä")
              print length("€")
              print length("🌍")
              print length("é")
              print length("a\0🌍")
              print length(greeting)
              print same("a\0b", "a\0b")
              print same("a\0b", "a\0c")
              print same("a\0b", "a")
              print same("", "")
              print same("ä", "é")
              print "a\0🌍"
              print "Grüße " + "🌍"
              if "" then print "unreachable" else print "empty" end if
              if "\0" then print "nonempty" end if
              return 0
            end function
        ''')

    def test_scalar_equality_and_is_type(self) -> None:
        self.compare("""
            function main(args)
              one = 1
              zero = 0
              truth = true
              lie = false
              missing = void
              print truth == one
              print lie == zero
              print truth != zero
              print one == "1"
              print missing == void
              print missing != one
              print one is int
              print truth is bool
              print truth is int
              one = void
              print one is void
              print one is int
              return 0
            end function
        """)

    def test_string_ordering_is_a_language_error(self) -> None:
        self.compare("""
            function order(left as string, right as string)
              return left < right
            end function
            print order("a", "b")
        """, exit_status=1)

    def test_boolean_ordering_is_a_language_error(self) -> None:
        self.compare("""
            function order(left as bool, right as bool)
              return left < right
            end function
            print order(false, true)
        """, exit_status=1)

    def test_recursion_and_caller_locals(self) -> None:
        self.compare("""
            function fib(value as int) returns int
              if value < 2 then return value end if
              left = fib(value - 1)
              right = fib(value - 2)
              return left + right
            end function
            function main(args)
              marker = 12345
              print fib(10)
              print marker
              return 23
            end function
        """, exit_status=23, stdout=b"55\n12345\n")

    def test_global_updates_strings_and_initializer_shadow(self) -> None:
        self.compare("""
            counter = 9
            greeting = "first"
            function localCopy() returns int
              counter = counter + 1
              return counter
            end function
            function update(step as int) returns int
              global counter
              global greeting
              counter += step
              greeting = "Grüße"
              return counter
            end function
            function main(args)
              print localCopy()
              print counter
              print update(3)
              print greeting
              print update(-2)
              print counter
              return 0
            end function
        """, stdout="10\n9\n12\nGrüße\n10\n10\n".encode())

    def test_forward_return_inference_for_global_and_local_scalars(self) -> None:
        self.compare("""
            globalText = greeting()
            globalFlag = ready()
            function localValues()
              localText = greeting()
              localFlag = ready()
              print localText
              print localFlag
            end function
            function greeting()
              return "ok"
            end function
            function ready()
              return true
            end function
            print globalText
            print globalFlag
            localValues()
        """, stdout=b"ok\ntrue\nok\ntrue\n")

    def test_unary_plus_preserves_dynamic_void_results(self) -> None:
        self.compare("""
            function missing(value as int)
              return value div 0
            end function
            function boolean(value as bool)
              return value
            end function
            function text(value as string)
              return value
            end function
            function main(args)
              absent = missing(7)
              flag = boolean(true)
              message = text("ok")
              print typeof(+absent)
              print typeof(+flag)
              print typeof(+message)
              print (+absent) ?? 91
              print (+flag) ?? 92
              print (+message) ?? 93
              return 0
            end function
        """, stdout=b"void\nvoid\nvoid\n91\n92\n93\n")

    def test_for_fresh_binding_and_both_directions(self) -> None:
        self.compare("""
            function main(args)
              index = 50
              total = 0
              for index = 1 to 3
                total += index
              end for
              print total
              print index
              for index = 3 to 1
                print index
              end for
              print index
              bound = index
              for index = bound to bound
                print index
              end for
              print index
              return 0
            end function
        """, stdout=b"6\n50\n3\n2\n1\n50\n50\n50\n")

    def test_for_end_evaluated_once(self) -> None:
        self.compare("""
            calls = 0
            limit = 3
            function bound() returns int
              global calls
              calls += 1
              return limit
            end function
            function main(args)
              global limit
              for index = 1 to bound()
                print index
                limit = 7
              end for
              print calls
              print limit
              return 0
            end function
        """, stdout=b"1\n2\n3\n1\n7\n")

    def test_nested_for_break_continue_and_index_shadow(self) -> None:
        self.compare("""
            function main(args)
              index = 90
              total = 0
              for index = 1 to 3
                if index == 2 then continue end if
                for index = 4 to 1
                  if index == 3 then continue end if
                  if index == 1 then break end if
                  total += index
                end for
                print index
              end for
              print total
              print index
              for value = 1 to 100
                if value == 4 then break end if
                print value
              end for
              return 0
            end function
        """, stdout=b"1\n3\n12\n90\n1\n2\n3\n")

    def test_for_single_iteration_at_int61_boundaries(self) -> None:
        self.compare("""
            function once(value as int)
              for index = value to value
                print index
              end for
            end function
            function main(args)
              once(1152921504606846975)
              once(-1152921504606846976)
              return 0
            end function
        """, stdout=b"1152921504606846975\n-1152921504606846976\n")

    def test_while_do_and_continue_condition(self) -> None:
        self.compare("""
            function main(args)
              count = 0
              total = 0
              while count < 5
                count += 1
                if count == 2 then continue end if
                if count == 5 then break end if
                total += count
              end while
              print total
              print count
              count = 0
              skipped = 0
              loop
                count += 1
                continue
                skipped += 1
              end loop while count < 3
              print count
              print skipped
              loop
                print "once"
              end loop while false
              while false
                print "unreachable"
              end while
              return 0
            end function
        """, stdout=b"8\n5\n3\n0\nonce\n")

    def test_twelve_arguments_named_defaults_and_evaluation_order(self) -> None:
        self.compare("""
            seen = 0
            function mark(value as int) returns int
              global seen
              seen = seen * 10 + value
              return value
            end function
            function twelve(a, b, c, d = 4, e = 5, f = 6, g = 7, h = 8, i = 9, j = 10, k = 11, l = 12)
              print a
              print h
              print i
              print l
              return a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g + 8*h + 9*i + 10*j + 11*k + 12*l
            end function
            function main(args)
              global seen
              marker = 987
              print twelve(mark(1), mark(2), mark(3), mark(4), mark(5), mark(6), mark(7), mark(8), mark(9), mark(1), mark(2), mark(3))
              print seen
              print marker
              seen = 0
              print twelve(l = mark(1), k = mark(2), j = mark(3), i = mark(4), h = mark(5), g = mark(6), f = mark(7), e = mark(8), d = mark(9), c = mark(1), b = mark(2), a = mark(3))
              print seen
              print marker
              print twelve(1, 2, 3)
              print twelve(c = 3, a = 1, b = 2)
              print marker
              return 0
            end function
        """)

    def test_modern_recursion_and_basic_control_flow(self) -> None:
        self.compare("""
            int fib(int value) {
                if (value < 2) { return value; }
                return fib(value - 1) + fib(value - 2);
            }
            dynamic main(dynamic args) {
                int total = 0;
                for (index in 3..=1) {
                    if (index == 2) { continue; }
                    total += index;
                }
                while (total < 6) { total += 1; }
                do { total -= 1; } while (total > 5);
                if (total == 5 && fib(8) == 21) {
                    print("modern-ok");
                } else {
                    return 1;
                }
                print(fib(10));
                print(total);
                return 0;
            }
        """, extension=".ml2", stdout=b"modern-ok\n55\n5\n")

    def test_mixed_imports_aliases_packages_and_namespaces(self) -> None:
        directory = self.files({
            "main.ml2": """
                import "legacy.ml" as legacy_alias;
                import "modern.ml2" as modern_alias;
                dynamic main(dynamic args) {
                    print(legacy_alias.Tools.combined(2));
                    print(modern_alias.Text.length());
                    print(legacy_alias.seed);
                    return 0;
                }
            """,
            "legacy.ml": """
                package fixture.legacy
                import "modern.ml2" as modern_alias
                const seed = 7
                namespace Tools
                  function combined(value as int) returns int
                    return modern_alias.Math.twice(value) + seed
                  end function
                end namespace
            """,
            "modern.ml2": """
                package fixture.modern;
                import "leaf.ml" as leaf_alias;
                namespace Math {
                    int twice(int value) { return value * leaf_alias.factor; }
                }
                namespace Text {
                    int length() { return len("Grüße"); }
                }
            """,
            "leaf.ml": """
                package fixture.leaf
                const factor = 2
            """,
        })
        self.compare_file(directory / "main.ml2", stdout=b"11\n7\n7\n")


class CLIContractTests(WorkspaceTest):
    def test_target_conditionals_expose_darwin_arm64_macros(self) -> None:
        source = self.source("""
            #if TARGET_OS != "macos" or TARGET_ARCH != "arm64"
            #error "wrong macOS platform macros"
            #endif
            #if TARGET_ABI != "darwin" or TARGET_FORMAT != "macho" or POINTER_SIZE != 8
            #error "wrong macOS ABI, image format or pointer size"
            #endif
            #if TARGET_OS == "macos"
            print "target-macros-ok"
            #else
            import this.inactive.module.must.not.resolve
            #error "wrong active target branch"
            #endif
        """)
        for compiler in self.backends:
            with self.subTest(compiler=compiler.name):
                output = source.with_suffix("." + compiler.name + ".macho")
                result = invoke(compiler, source, output)
                self.assertEqual(result.returncode, 0, diagnostic(result))
                image = output.read_bytes()
                self.assertEqual(struct.unpack_from("<II", image), (0xFEEDFACF, 0x0100000C))
                if HAS_UNICORN:
                    self.assertEqual(run_macho(image, write_chunk=3), (b"target-macros-ok\n", 0))

    def test_project_default_incremental_cache_and_import_change(self) -> None:
        for compiler in self.backends:
            with self.subTest(compiler=compiler.name):
                directory = self.files({
                    # Incremental mode/cache directory and monolithic output
                    # use the manifest defaults, with no workaround CLI flags.
                    "project.toml": """
                        [project]
                        entry = "src/main.ml"
                        output = "build/program"
                        target = "macos-arm64"
                    """,
                    "src/main.ml": """
                        import "value.ml" as imported
                        function main(args)
                          print imported.answer()
                          return 0
                        end function
                    """,
                    "src/value.ml": """
                        package cache_fixture
                        function answer() returns int
                          return 7
                        end function
                    """,
                }, suffix="_" + compiler.name)
                manifest = directory / "project.toml"
                output = directory / "build/program"

                def build_project():
                    result = subprocess.run(
                        [*compiler.command, "--project", str(manifest)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90,
                    )
                    self.assertEqual(result.returncode, 0, diagnostic(result))
                    return result

                first_result = build_project()
                self.assertNotIn("cache hit", diagnostic(first_result))
                original = output.read_bytes()
                self.assertEqual(struct.unpack_from("<II", original), (0xFEEDFACF, 0x0100000C))
                self.assertTrue((directory / ".minilang-cache/build.state").is_file(),
                                "a default project build did not publish cache metadata")
                original_mode = output.stat().st_mode & 0o777
                if os.name != "nt":
                    self.assertTrue(original_mode & 0o111, "new Mach-O output is not executable")
                if HAS_UNICORN:
                    self.assertEqual(run_macho(original, write_chunk=3), (b"7\n", 0))

                # Deleting our disposable output proves that the next build
                # restores the final artifact, rather than merely leaving it.
                output.unlink()
                restored = build_project()
                self.assertIn("cache hit", diagnostic(restored))
                self.assertTrue(output.read_bytes() == original,
                                "the restored Mach-O differs from the original build")
                self.assertEqual(output.stat().st_mode & 0o777, original_mode)

                imported = directory / "src/value.ml"
                imported.write_text(imported.read_text(encoding="utf-8").replace("return 7", "return 9"),
                                    encoding="utf-8")
                changed = build_project()
                self.assertNotIn("cache hit", diagnostic(changed),
                                 "an imported source edit reused a stale final artifact")
                updated = output.read_bytes()
                self.assertTrue(updated != original,
                                "an imported source edit did not change the Mach-O")
                if HAS_UNICORN:
                    self.assertEqual(run_macho(updated, write_chunk=3), (b"9\n", 0))

    def test_default_target_is_still_windows(self) -> None:
        source = self.source('print "default target"\n')
        for compiler in self.backends:
            with self.subTest(compiler=compiler.name):
                output = source.with_suffix("." + compiler.name + ".exe")
                result = invoke(compiler, source, output, ())
                self.assertEqual(result.returncode, 0, diagnostic(result))
                data = output.read_bytes()
                self.assertEqual(data[:2], b"MZ")
                pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
                self.assertEqual(data[pe_offset:pe_offset + 6], b"PE\0\0\x64\x86")

    def test_last_target_overrides_cli_and_project_target(self) -> None:
        source = self.source('print "target override"\n')
        cases = (
            (("--target", "windows-x64", "--target=macos-arm64"), True),
            (("--target=macos-arm64", "--target", "windows-x64"), False),
        )
        for compiler in self.backends:
            for index, (options, expected_macho) in enumerate(cases):
                with self.subTest(compiler=compiler.name, options=options):
                    output = source.with_suffix(f".{compiler.name}.{index}.image")
                    result = invoke(compiler, source, output, options)
                    self.assertEqual(result.returncode, 0, diagnostic(result))
                    data = output.read_bytes()
                    if expected_macho:
                        self.assertEqual(struct.unpack_from("<II", data), (0xFEEDFACF, 0x0100000C))
                    else:
                        self.assertEqual(data[:2], b"MZ")
            with self.subTest(compiler=compiler.name, source="manifest override"):
                directory = self.files({
                    "project.toml": '''
                        [project]
                        entry = "main.ml"
                        output = "program"
                        target = "windows-x64"
                        incremental = false
                    ''',
                    "main.ml": 'print "project target override"\n',
                }, suffix="_" + compiler.name)
                result = subprocess.run(
                    [*compiler.command, "--project", str(directory / "project.toml"),
                     "--target", "macos-arm64"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90,
                )
                self.assertEqual(result.returncode, 0, diagnostic(result))
                self.assertEqual(struct.unpack_from("<II", (directory / "program").read_bytes()),
                                 (0xFEEDFACF, 0x0100000C))

    def test_deterministic_macho_independent_of_output_name(self) -> None:
        source = self.source('value = 7\nprint "Grüße 🌍"\nprint value\n')
        for compiler in self.backends:
            with self.subTest(compiler=compiler.name):
                first = self.build(compiler, source, source.with_suffix("." + compiler.name + ".one"))
                second = self.build(compiler, source, source.with_suffix("." + compiler.name + ".two"))
                self.assertEqual(first, second)
                self.assertEqual(struct.unpack_from("<II", first), (0xFEEDFACF, 0x0100000C))

    def test_unsupported_source_preserves_output(self) -> None:
        fixtures = ('print 1.5\n', 'values = [1, 2]\nprint values[0]\n',
                    'print bytes(4)\n',
                    'function main()\n  return 0\nend function\n',
                    '''
                        function provided()
                          return 7
                        end function
                        function receiver(value = provided())
                          return value
                        end function
                        print receiver()
                    ''')
        marker = b"existing output must survive a rejected source\0"
        for index, text in enumerate(fixtures):
            source = self.source(text, str(index))
            for compiler in self.backends:
                with self.subTest(compiler=compiler.name, source=text):
                    output = source.with_suffix("." + compiler.name + ".keep")
                    output.write_bytes(marker)
                    output.chmod(0o640)
                    result = invoke(compiler, source, output)
                    self.assertNotEqual(result.returncode, 0, diagnostic(result))
                    self.assertIn("macos-arm64", diagnostic(result))
                    self.assertTrue(output.read_bytes() == marker,
                                    "rejected source replaced an existing output")
                    if os.name != "nt":
                        self.assertEqual(output.stat().st_mode & 0o777, 0o640)
                    absent = output.with_suffix(".absent")
                    result = invoke(compiler, source, absent)
                    self.assertNotEqual(result.returncode, 0, diagnostic(result))
                    self.assertFalse(absent.exists())

    def test_unsupported_options_preserve_output(self) -> None:
        source = self.source('print "valid source"\n')
        marker = b"existing output must survive rejected CLI options\0"
        options = [
            ("--pack",), ("--emit", "library"), ("--object-pipeline",),
            ("--asm",), ("--debug-info",), ("--trace-calls",),
            ("--profile-calls",), ("--heap-commit", "64k"),
            ("--subsystem", "gui"),
        ]
        for compiler in self.backends:
            for flags in options:
                with self.subTest(compiler=compiler.name, options=flags):
                    output = source.with_suffix("." + compiler.name + ".keep")
                    output.write_bytes(marker)
                    result = invoke(compiler, source, output, ("--target", "macos-arm64", *flags))
                    self.assertNotEqual(result.returncode, 0, diagnostic(result))
                    self.assertTrue(output.read_bytes() == marker,
                                    "rejected option replaced an existing output")
        self.assertEqual(list(self.directory.glob(".mlc-macos-*")), [],
                         "a rejected build leaked a publication staging file")


if __name__ == "__main__":
    unittest.main()
