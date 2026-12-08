#!/usr/bin/env python3
"""Check Modern formatter layout, exact literal bytes, idempotence and execution."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

from check_ml2 import ROOT, checked, command_for, runtime


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--target", choices=("linux-x64", "windows-x64"), default="linux-x64")
    args = parser.parse_args()
    compiler = command_for(args.compiler.resolve())
    try:
        with tempfile.TemporaryDirectory(prefix="ml2-formatter-") as temporary:
            work = Path(temporary)
            formatter = work / "mlfmt.exe"

            def build(source, image):
                checked([*compiler, str(source), str(image), "--target", args.target,
                         "-I", str(ROOT)], source.name, cwd=ROOT)

            build(ROOT / "tools/mlfmt.ml", formatter)
            runner = runtime(args.target, formatter)
            if not runner:
                raise AssertionError(f"This formatter test needs a {args.target} runtime")
            source = work / "layout.ml2"
            literal = b'a\r\n\r\nb { } //; \\"'
            # The backslash escape above is a quote inside a multiline literal.
            original = (b'#option bool ENABLE = true\n'
                        b'dynamic main(dynamic args){ // start\n'
                        b'dynamic text = "' + literal + b'"; // keep with statement\n'
                        b'dynamic total = 0;\n'
                        b'for (int i = 0 /* fake ) ; */; i < (3); i++){total += i;}\n'
                        b'++total; total--;\n'
                        b'if (total != 3){return 2;}\n'
                        b'for (;;){break;}\n'
                        b'#if ENABLE\n'
                        b'if (len(text) < 10){return 1;}\n'
                        b'#else\n'
                        b'print("inactive { }");\n'
                        b'#endif\n'
                        b'/* { fake braces } */\n'
                        b'print("[OK] ML2 formatter"); return 0;}\n')
            expected = (b'#option bool ENABLE = true\n'
                        b'dynamic main(dynamic args)\n'
                        b'{ // start\n'
                        b'    dynamic text = "' + literal + b'"; // keep with statement\n'
                        b'    dynamic total = 0;\n'
                        b'    for (int i = 0 /* fake ) ; */; i < (3); i++)\n'
                        b'    {\n'
                        b'        total += i;\n'
                        b'    }\n'
                        b'    ++total;\n'
                        b'    total--;\n'
                        b'    if (total != 3)\n'
                        b'    {\n'
                        b'        return 2;\n'
                        b'    }\n'
                        b'    for (;;)\n'
                        b'    {\n'
                        b'        break;\n'
                        b'    }\n'
                        b'#if ENABLE\n'
                        b'    if (len(text) < 10)\n'
                        b'    {\n'
                        b'        return 1;\n'
                        b'    }\n'
                        b'#else\n'
                        b'    print("inactive { }");\n'
                        b'#endif\n'
                        b'    /* { fake braces } */\n'
                        b'    print("[OK] ML2 formatter");\n'
                        b'    return 0;\n'
                        b'}\n')
            source.write_bytes(original)
            image = work / "program.exe"
            build(source, image)
            before = checked(runtime(args.target, image), "before formatting", cwd=work)
            checked([*runner, str(source), "--inplace"], "format", cwd=ROOT)
            result = source.read_bytes()
            if result != expected:
                raise AssertionError(f"Unexpected Allman layout:\n{result!r}\nExpected:\n{expected!r}")
            checked([*runner, str(source), "--inplace"], "format twice", cwd=ROOT)
            if source.read_bytes() != expected:
                raise AssertionError("Modern formatting is not idempotent")
            build(source, image)
            after = checked(runtime(args.target, image), "after formatting", cwd=work)
            if before != after or before.replace(b"\r\n", b"\n") != b"[OK] ML2 formatter\n":
                raise AssertionError("Formatting changed runtime output")
            # ASM instructions remain statement boundaries even when the ASM
            # expression occurs inside parentheses. Header semicolon handling
            # must not flatten their layout or count delimiters in comments.
            asm_source = work / "asm.ml2"
            asm_source.write_bytes(b'dynamic value = (asm x64<int>() {mov result, 7;add result, 1;});\n')
            asm_expected = (b'dynamic value = (asm x64<int>()\n{\n'
                            b'    mov result, 7;\n    add result, 1;\n}\n);\n')
            checked([*runner, str(asm_source), "--inplace"], "parenthesized ASM", cwd=ROOT)
            if asm_source.read_bytes() != asm_expected:
                raise AssertionError(f"Parenthesized ASM statement layout changed: {asm_source.read_bytes()!r}")
            checked([*runner, str(asm_source), "--inplace"], "parenthesized ASM twice", cwd=ROOT)
            if asm_source.read_bytes() != asm_expected:
                raise AssertionError("Parenthesized ASM formatting is not idempotent")
            # Directory mode chooses dialect and its default indentation per file.
            tree = work / "mixed"
            tree.mkdir()
            (tree / "classic.ml").write_bytes(b'function main(args)\nprint "classic"\nend function\n')
            (tree / "modern.ML2").write_bytes(b'dynamic main(dynamic args){print("modern");}\n')
            checked([*runner, str(tree)], "mixed tree", cwd=ROOT)
            if (tree / "classic.ml").read_bytes() != b'function main(args)\n  print "classic"\nend function\n':
                raise AssertionError("Classic directory formatting changed")
            if (tree / "modern.ML2").read_bytes() != b'dynamic main(dynamic args)\n{\n    print("modern");\n}\n':
                raise AssertionError("Modern files missing from recursive formatting")
            print("[OK] ML2 formatter: Allman, for headers, ASM, CRLF literals, comments, "
                  "directives, idempotence, runtime and mixed recursion")
    except (AssertionError, OSError, subprocess.TimeoutExpired) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
