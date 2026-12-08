"""Scalar lexical semantics, checked against the established Linux backend.

Unicorn is optional and used only to execute ARM64 test images. The compiler
and scope pass have no dependency on it. Static rejection tests always run.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from mlc import minilang_parser as parser
from mlc.compiler import compile_to_exe
from mlc.errors import CompileError
from mlc.macos_arm64 import MacOSCodegen
from mlc.macos_scope import prepare
from macos_emulator import run_macho


ACCEPTED = {
    "global_read_before_local": (
        "g = 10\nfunction f()\n print g\n g = 20\n print g\nend function\nf()\nprint g\n",
        b"10\n20\n10\n"),
    "global_read_in_local_initializer": (
        "g = 10\nfunction f()\n g = g + 1\n print g\nend function\nf()\nprint g\n",
        b"11\n10\n"),
    "branch_local_shadow_expires": (
        "x = 10\nfunction f()\n if true then\n  x = 7\n  print x\n end if\n print x\nend function\nf()\nprint x\n",
        b"7\n10\n10\n"),
    "sibling_bindings_have_independent_types": (
        "function f()\n if true then\n  x = 7\n  print x\n end if\n if true then\n  x = \"s\"\n  print x\n end if\nend function\nf()\n",
        b"7\ns\n"),
    "branch_updates_existing_binding": (
        "x = 1\nif true then\n x = 7\nend if\nprint x\n",
        b"7\n"),
    "branch_constant_does_not_escape": (
        "if true then\n const x = 7\n print x\nend if\nx = 8\nprint x\n",
        b"7\n8\n"),
    "for_index_restores_outer_binding": (
        "i = 10\nfor i = 1 to 2\n print i\nend for\nprint i\n",
        b"1\n2\n10\n"),
    "parameters_keep_named_argument_spelling": (
        "x = 9\nfunction f(x)\n x = x + 1\n return x\nend function\nprint f(x=3)\nprint x\n",
        b"4\n9\n"),
    "explicit_global_is_shared": (
        "g = 9\nfunction f()\n global g\n if true then\n  g = g + 1\n end if\nend function\nf()\nprint g\n",
        b"10\n"),
}

REJECTED = {
    "branch_top_level": "if true then\n x = 7\nend if\nprint x\n",
    "branch_function": "function f()\n if true then\n  x = 7\n end if\n print x\nend function\nf()\n",
    "both_branches": "if true then\n x = 7\nelse\n x = 8\nend if\nprint x\n",
    "while_body": "while false\n x = 7\nend while\nprint x\n",
    "for_body": "for i = 1 to 2\n x = i\nend for\nprint x\n",
    "for_index": "for i = 1 to 2\n print i\nend for\nprint i\n",
    "read_before_global_write": "print x\nx = 7\n",
    "read_before_local_write": "function f()\n print x\n x = 7\nend function\nf()\n",
}


def parsed(source: str, filename: str):
    tree = parser.Parser(parser.tokenize(source), source, filename).parse_program()
    return parser.prepare_language_features(tree)


class ScalarScopeTests(unittest.TestCase):
    def test_scoped_reads_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="mlc-scope-reject-") as directory:
            for name, source in REJECTED.items():
                with self.subTest(case=name):
                    path = Path(directory) / (name + ".ml")
                    path.write_text(source, encoding="utf-8")
                    with self.assertRaises(CompileError):
                        program = prepare(parsed(source, str(path)))
                        MacOSCodegen(parser, program, filename=str(path)).compile()
                    # The existing target rejects these at compile time too.
                    with self.assertRaises(CompileError):
                        compile_to_exe(str(path), str(path.with_suffix(".elf")), target="linux-x64")

    def test_metadata_and_parameter_names_survive(self):
        source = "function f(value)\n x = value\n return x\nend function\nprint f(value=3)\n"
        program = parsed(source, "scope.ml")
        function = program[0]
        declaration = function.body[0]
        position = declaration.pos
        filename = declaration._filename
        prepare(program)
        self.assertEqual(function.params, ["value"])
        self.assertEqual(program[1].expr.arg_names, ["value"])
        self.assertTrue(declaration.name.startswith("#macscope_"))
        self.assertEqual(declaration.pos, position)
        self.assertEqual(declaration._filename, filename)
        self.assertEqual(declaration.expr.name, "value")
        self.assertEqual(function.body[1].expr.name, declaration.name)

    def test_fresh_for_self_reference_is_explicitly_rejected(self):
        source = "i = 7\nfor i = i to 8\n print i\nend for\n"
        with self.assertRaisesRegex(CompileError, "initializer references its fresh loop variable"):
            prepare(parsed(source, "for_scope.ml"))

    @unittest.skipUnless(importlib.util.find_spec("unicorn"), "optional test-only Unicorn is not installed")
    def test_runtime_matches_existing_scalar_scope_semantics(self):
        native_linux = (sys.platform.startswith("linux")
                        and platform.machine().lower() in ("x86_64", "amd64"))
        with tempfile.TemporaryDirectory(prefix="mlc-scope-run-") as directory:
            for name, (source, expected) in ACCEPTED.items():
                with self.subTest(case=name):
                    path = Path(directory) / (name + ".ml")
                    path.write_text(source, encoding="utf-8")
                    program = prepare(parsed(source, str(path)))
                    image = MacOSCodegen(parser, program, filename=str(path)).compile()
                    actual, status = run_macho(image, slide=0x112340000)
                    self.assertEqual((actual, status), (expected, 0))
                    if native_linux:
                        executable = path.with_suffix(".elf")
                        compile_to_exe(str(path), str(executable), target="linux-x64")
                        result = subprocess.run([str(executable)], capture_output=True, timeout=10)
                        self.assertEqual((actual, status), (result.stdout, result.returncode))


if __name__ == "__main__":
    unittest.main()
