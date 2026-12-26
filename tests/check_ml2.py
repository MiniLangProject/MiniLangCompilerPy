#!/usr/bin/env python3
"""Run independent Classic/Modern program pairs through either or both compilers.

Every program checks its own semantic results; stdout and exit status must also
match an independent golden. Source paths and source line numbers are allowed
to differ between dialects and are tested separately, never stripped from logs.
No third-party Python packages are needed.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "ml2"


def command_for(compiler: Path) -> list[str]:
    if compiler.suffix == ".py":
        return [sys.executable, str(compiler)]
    if compiler.read_bytes()[:2] == b"MZ" and os.name != "nt":
        wine = shutil.which("wine") or shutil.which("wine64")
        if not wine:
            raise AssertionError("A Windows compiler needs Wine on this host")
        return [wine, str(compiler)]
    return [str(compiler)]


def checked(command: list[str], label: str, *, cwd: Path, timeout: int = 180) -> bytes:
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=timeout)
    if result.returncode:
        raise AssertionError(f"{label}: exit {result.returncode}\n"
                             f"{result.stdout.decode(errors='replace')}"
                             f"{result.stderr.decode(errors='replace')}")
    return result.stdout


def runtime(target: str, image: Path) -> list[str] | None:
    if target == "linux-x64":
        if not (sys.platform.startswith("linux") and
                platform.machine().lower() in ("x86_64", "amd64")):
            return None
        image.chmod(image.stat().st_mode | 0o111)
        return [str(image)]
    if os.name == "nt":
        return [str(image)]
    wine = shutil.which("wine") or shutil.which("wine64")
    return [wine, str(image)] if wine else None


def source_origin_check(command: list[str], flags: list[str], target: str,
                        work: Path, *, modern: bool) -> None:
    """Check actual .script/.line/.func values instead of erasing differences."""
    source = work / ("origin.ml2" if modern else "origin.ml")
    if modern:
        code = ('dynamic makeError()\n{\n    dynamic text = "Grüße { }";\n'
                '    return error(91, "origin");\n}\n'
                'dynamic main(dynamic args)\n{\n'
                '    dynamic failure = try(makeError());\n'
                '    if (failure.code != 91 || failure.script != "origin.ml2" || '
                'failure.line != 4 || failure.func != "makeError") { return 1; }\n'
                '    if (len(literalValue()) != 19) { return 2; }\n'
                '    print("[OK] ML2 source origins");\n    return 0;\n}\n'
                'dynamic literalValue() { return "first\nsecond\\r\\nthird"; }\n')
    else:
        code = ('function makeError()\n  text = "Grüße { }"\n'
                '  return error(91, "origin")\nend function\n'
                'function main(args)\n  failure = try(makeError())\n'
                '  if failure.code != 91 or failure.script != "origin.ml" or '
                'failure.line != 3 or failure.func != "makeError" then return 1 end if\n'
                '  if len(literalValue()) != 19 then return 2 end if\n'
                '  print "[OK] ML2 source origins"\n  return 0\nend function\n'
                'function literalValue()\n  return "first\nsecond\\r\\nthird"\nend function\n')
    source.write_bytes(code.replace("\n", "\r\n").encode("utf-8"))
    image = work / (source.name + ".exe")
    checked(command + [str(source), str(image), *flags], source.name, cwd=ROOT)
    runner = runtime(target, image)
    if runner:
        output = checked(runner, source.name, cwd=work)
        if output.replace(b"\r\n", b"\n") != b"[OK] ML2 source origins\n":
            raise AssertionError(f"Runtime source-origin mismatch: {output!r}")


def oop_errors(command: list[str], flags: list[str], work: Path) -> None:
    cases = [
        ("duplicate.ml", "class C\n function C(x as int)\n end function\n"
         " function C(y as integer)\n end function\nend class", "Duplicate constructor"),
        ("mixed.ml2", "class C { C() {} void init() {} }", "Cannot combine init"),
        ("return.ml2", "class C { C() { if (true) { return 7; } } }", "cannot return a value"),
        ("late.ml", "class C\n function C()\n x = 1\n this(1)\n end function\nend class",
         "delegation must be the first statement"),
        ("private_base.ml2", "class B { private B() {} } class C extends B { void init() {} }",
         "No accessible matching constructor"),
        ("cycle.ml", "class C\n function C()\n this(1)\n end function\n"
         " function C(x as int)\n this()\n end function\nend class", "Cyclic constructor"),
        ("private.ml2", "class C { int x; private C(int i) {this.x=i;} } print(new C(4).x);",
         "No accessible matching constructor"),
        ("protected.ml", "class C\n protected function C()\n end function\nend class\nx=C()",
         "No accessible matching constructor"),
        ("base.ml2", "class B { B(int i) {} } class C extends B { C() {} }",
         "No accessible matching constructor"),
        ("absent.ml2", "class C { C(string text) {} } print(new C());",
         "No accessible matching constructor"),
        ("ambiguous.ml2", "class C { C(string? text) {} C(int? num) {} } print(new C(null));",
         "Ambiguous constructor"),
        ("duplicate_method.ml", "class C\n function show(x as int) returns string\n return \"x\"\n end function\n"
         " function show(y as integer) returns int\n return 1\n end function\nend class",
         "Duplicate overload of method 'show'"),
        ("duplicate_method.ml2", "class C { int show(int x) { return x; } string show(int y) { return \"y\"; } }",
         "Duplicate overload of method 'show'"),
        ("final_overload.ml", "class B\n final function show(x as int)\n end function\n"
         " function show(x as string)\n end function\nend class\n"
         "class C extends B\n override function show(x as int)\n end function\nend class",
         "Cannot override final method"),
        ("final_overload.ml2", "class B { final void show(int x) {} void show(string x) {} } "
         "class C extends B { override void show(int x) {} }", "Cannot override final method"),
    ]
    for name, source, expected in cases:
        path = work / name
        path.write_text(source + "\n", encoding="utf-8")
        result = subprocess.run([*command, str(path), str(work / (name + ".exe")), *flags],
                                capture_output=True, cwd=ROOT, timeout=180)
        diagnostic = (result.stdout + result.stderr).decode(errors="replace")
        if not result.returncode or expected not in diagnostic:
            raise AssertionError(f"{name}: expected {expected!r}, received {diagnostic!r}")
    print(f"[OK] {len(cases)} invalid constructor and method cases rejected", flush=True)


def exponent_errors(command: list[str], flags: list[str], work: Path) -> None:
    for extension, template in [("ml", "print {}\n"), ("ml2", "print({});\n")]:
        for literal in ["1e", "1.0e+", "1.0E-", "1e2e3"]:
            source = work / f"invalid_exponent.{extension}"
            source.write_text(template.format(literal), encoding="ascii")
            result = subprocess.run([*command, str(source), str(work / "invalid.exe"), *flags],
                                    capture_output=True, cwd=ROOT, timeout=30)
            output = result.stdout + result.stderr
            if result.returncode == 0 or b"Invalid numeric exponent" not in output:
                raise AssertionError(f"{extension} {literal}: {output!r}")


def run(compiler: Path, target: str, work: Path, *, baseline: bool = False,
        object_pipeline: bool = False) -> int:
    command = command_for(compiler)
    flags = ["--target", target, "-I", str(ROOT)]
    if compiler.suffix != ".py":
        flags.append("--object-pipeline" if object_pipeline else "--no-object-pipeline")
    count = 0
    execution_available = True
    if not baseline:
        oop_errors(command, flags, work)
        exponent_errors(command, flags, work)
    for classic in sorted(FIXTURES.glob("*.ml")):
        if baseline and classic.stem in {"constructors", "float_print", "large_float", "method_overloads"}:
            continue  # These fixtures require newer syntax or runtime behavior.
        expected = classic.with_suffix(".expected.txt").read_bytes()
        modern = classic.with_suffix(".ml2")
        if not modern.is_file():
            raise AssertionError(f"Missing Modern pair for {classic.name}")
        for source in ([classic] if baseline else [classic, modern]):
            image = work / (source.name + ".exe")
            checked(command + [str(source), str(image), *flags],
                    f"{compiler.name} {target} {source.name}", cwd=ROOT)
            magic = b"MZ" if target == "windows-x64" else b"\x7fELF"
            if not image.read_bytes().startswith(magic):
                raise AssertionError(f"Invalid {target} executable: {image}")
            runner = runtime(target, image)
            if runner:
                output = checked(runner, source.name, cwd=work, timeout=45)
                if output.replace(b"\r\n", b"\n") != expected.replace(b"\r\n", b"\n"):
                    raise AssertionError(f"{compiler.name}/{source.name}: "
                                         f"expected {expected!r}, received {output!r}")
            else:
                execution_available = False
            count += 1
        print(f"[OK] {compiler.name} {target} {classic.stem}: "
              f"{'Classic baseline' if baseline else 'Classic + Modern'} "
              f"{'build and execution' if execution_available else 'build'}", flush=True)
    if not execution_available:
        print(f"[NOTE] {target}: runtime unavailable; image builds were checked", flush=True)
    for modern in ([False] if baseline else [False, True]):
        source_origin_check(command, flags, target, work, modern=modern)
        count += 1
    print(f"[OK] {compiler.name} {target} source origins: CRLF, Unicode, "
          "original script, line and function "
          f"({'executed' if execution_available else 'compiled checks only'})", flush=True)
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, action="append", required=True,
                        help="repeat to compare Python and self-hosted compilers")
    parser.add_argument("--baseline-compiler", type=Path,
                        help="optional unchanged compiler to verify Classic fixtures")
    parser.add_argument("--target", action="append", choices=("linux-x64", "windows-x64"))
    parser.add_argument("--object-pipeline", action="store_true",
                        help="use MLO pipeline for native compilers")
    parser.add_argument("--artifacts-dir", type=Path)
    args = parser.parse_args()
    targets = args.target or (["windows-x64"] if os.name == "nt" else ["linux-x64"])
    context = (nullcontext(str(args.artifacts_dir.resolve())) if args.artifacts_dir
               else tempfile.TemporaryDirectory(prefix="minilang-ml2-"))
    try:
        with context as folder:
            directory = Path(folder)
            directory.mkdir(parents=True, exist_ok=True)
            count = 0
            for index, compiler in enumerate(args.compiler):
                for target in targets:
                    work = directory / f"compiler-{index}-{target}"
                    work.mkdir(exist_ok=True)
                    count += run(compiler.resolve(), target, work,
                                 object_pipeline=args.object_pipeline)
            if args.baseline_compiler:
                for target in targets:
                    work = directory / ("baseline-" + target)
                    work.mkdir(exist_ok=True)
                    count += run(args.baseline_compiler.resolve(), target, work, baseline=True)
            print(f"[OK] ML2 semantic matrix: {count} successful compilations")
    except (AssertionError, OSError, subprocess.TimeoutExpired) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
