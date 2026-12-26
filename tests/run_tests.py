#!/usr/bin/env python3
"""MiniLang unified test suite.

Runs (in one command):
  - language_suite.ml (full language suite)
  - aes128_ecb_nist_kat.ml (AES-128 ECB NIST KAT)
  - namespace/import tests (existing framework if present)
  - import loader tests (cycles/self-import + declaration-only enforcement)

Default backend: native Win64 compiler + run produced .exe.

Usage:
  python run_tests.py

Options:
  --allow-skip   Exit 0 even if some tests were skipped (e.g. cannot run .exe).
  --verbose      Print full stdout/stderr for each test.
  --only PAT     Only run tests whose name contains PAT.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

# -----------------------------
# Console colors (PASS/FAIL)
# -----------------------------


ANSI_RESET = "\x1b[0m"
ANSI_RED = "\x1b[31m"
ANSI_GREEN = "\x1b[32m"
ANSI_YELLOW = "\x1b[33m"


def _enable_windows_vt_mode() -> None:
    """Enable ANSI escape sequences on Windows consoles (best-effort)."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        STD_OUTPUT_HANDLE = -11
        STD_ERROR_HANDLE = -12

        for h in (STD_OUTPUT_HANDLE, STD_ERROR_HANDLE):
            handle = kernel32.GetStdHandle(h)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) == 0:
                continue
            kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    except Exception:
        # If anything goes wrong, we just fall back to plain output.
        return


def _use_color() -> bool:
    """Return True if colored console output should be used.

    Color is disabled when output is not a TTY or when NO_COLOR is set.
    """
    if os.environ.get("NO_COLOR") is not None:
        return False
    # When output is redirected, don't emit control characters.
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    return True


def _c(text: str, color: str, enabled: bool) -> str:
    """Wrap a string with an ANSI color sequence (if enabled).

    Args:
        text: Text to colorize.
        color: ANSI color escape sequence.
        enabled: Whether coloring is enabled.

    Returns:
        The colored text, or the original text if coloring is disabled."""
    if not enabled:
        return text
    return f"{color}{text}{ANSI_RESET}"


# -----------------------------
# Small runner utilities
# -----------------------------


@dataclass
class CmdResult:
    """Result of executing a command in the test harness.

    Attributes:
        cmd: Full command (argv) that was executed.
        returncode: Process exit code.
        stdout: Captured stdout.
        stderr: Captured stderr.
    """
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str


def run_cmd(cmd: list[str], *, cwd: Optional[Path] = None, timeout_s: int = 120,
            stdin_text: Optional[str] = None) -> CmdResult:
    """Run a subprocess command and capture its output.

    Args:
        cmd: Command and arguments.
        cwd: Optional working directory.
        timeout_s: Optional timeout in seconds.
        stdin_text: Optional UTF-8 text supplied to the child process.

    Returns:
        CmdResult containing exit code, stdout and stderr."""
    p = subprocess.run(cmd, cwd=str(cwd) if cwd is not None else None, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       input=stdin_text, text=True, encoding="utf-8", errors="replace", timeout=timeout_s, )
    return CmdResult(cmd=cmd, returncode=p.returncode, stdout=p.stdout, stderr=p.stderr)


def is_windows() -> bool:
    """Return True if running on Windows."""
    return os.name == "nt"


def find_wine() -> Optional[str]:
    """Locate a wine executable on non-Windows systems (if available).

    Returns:
        Path to wine executable or None if not found."""
    return shutil.which("wine")


def can_run_windows_exe() -> tuple[bool, str]:
    """Return True if the current system can execute Windows .exe files.

    On Windows this is always True. On non-Windows, checks for Wine."""
    if is_windows():
        return True, "native"
    w = find_wine()
    if w:
        return True, "wine"
    return False, ""


def tail(s: str, max_lines: int = 80) -> str:
    """Return the last N lines of a text blob.

    Args:
        text: Input text.
        n: Number of lines.

    Returns:
        Tail of the text (joined by newlines)."""
    lines = s.splitlines()
    if len(lines) <= max_lines:
        return s
    return "\n".join(lines[-max_lines:])


def normalize_out(s: str) -> str:
    """Normalize command output for stable comparisons.

    Converts line endings and may trim volatile parts (paths) to keep tests deterministic."""
    # Normalize newlines across Windows/Linux.
    return s.replace("\r\n", "\n").replace("\r", "\n")


# -----------------------------
# Test abstractions
# -----------------------------


@dataclass
class TestResult:
    """Result of a single test.

    Attributes:
        name: Display name.
        ok: True if PASS.
        skipped: True if skipped.
        message: Short summary.
        details: Optional verbose output (e.g. tail of stdout/stderr)."""
    name: str
    status: str  # PASS | FAIL | SKIP
    details: str = ""
    stdout: str = ""
    stderr: str = ""


def find_file_by_name(root: Path, filename: str) -> Optional[Path]:
    """Search recursively for a file with a given name.

    Args:
        root: Root directory to search.
        filename: File name to match.

    Returns:
        Path to the first matching file.

    Raises:
        FileNotFoundError: If no file is found."""
    # Prefer direct hit.
    direct = root / filename
    if direct.exists():
        return direct
    # Otherwise, search.
    hits = list(root.rglob(filename))
    if len(hits) == 1:
        return hits[0]
    # If multiple, pick the shortest path (closest to root).
    if hits:
        hits.sort(key=lambda p: len(p.parts))
        return hits[0]
    return None


def find_ml_containing(root: Path, needle: str) -> Optional[Path]:
    """Find a .ml file containing a given substring.

    Args:
        root: Root directory to search.
        needle: Substring to look for.

    Returns:
        Path to the first matching .ml file, or None if no match is found."""
    for p in root.rglob("*.ml"):
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if needle in txt:
            return p
    return None


def locate_mlc_runner(root: Path) -> Optional[Path]:
    """Locate the MiniLang compiler runner script (mlc_win64.py).

    Args:
        root: Project root directory.

    Returns:
        Path to the runner script, or None if it cannot be found."""
    # Default project entrypoint.
    cand = root / "mlc_win64.py"
    if cand.exists():
        return cand
    # Some repos put tools in subfolders.
    cand2 = root / "tools" / "mlc_win64.py"
    if cand2.exists():
        return cand2
    return None


# -----------------------------
# Native compiler helpers
# -----------------------------


def compile_native(mlc_runner: Path, input_ml: Path, output_exe: Path, *, extra_args: Optional[list[str]] = None,
                   timeout_s: int = 180) -> CmdResult:
    """Compile a MiniLang source file to a native Windows x64 executable.

    Args:
        mlc_runner: Path to the compiler runner script (mlc_win64.py).
        input_ml: Path to the input .ml file.
        output_exe: Output executable path.
        extra_args: Optional extra CLI args forwarded to the compiler.
        timeout_s: Timeout in seconds for the compile step.

    Returns:
        CmdResult from the compiler invocation.
    """
    extra = extra_args or []
    # Always include project root as an import path so tests can `import std.*` from anywhere.
    root_inc = str(mlc_runner.parent.resolve())
    extra = ["-I", root_inc] + extra
    cmd = [sys.executable, str(mlc_runner), str(input_ml), str(output_exe)] + extra
    return run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=timeout_s)


def run_exe(exe_path: Path, *, exe_args: Optional[list[str]] = None, timeout_s: int = 180,
            stdin_text: Optional[str] = None) -> CmdResult:
    """Run a compiled executable and capture its output.

    Args:
        exe_path: Path to the executable.
        exe_args: Optional list of command-line arguments.
        timeout_s: Timeout in seconds for the run step.
        stdin_text: Optional UTF-8 text supplied to the executable.

    Returns:
        CmdResult containing exit code, stdout and stderr.
    """
    ok, mode = can_run_windows_exe()
    if not ok:
        return CmdResult(cmd=[str(exe_path)], returncode=999, stdout="",
                         stderr="Cannot run Windows .exe (not Windows, and wine not found).")

    args = exe_args or []
    if mode == "native":
        cmd = [str(exe_path)] + args
    else:
        cmd = [find_wine() or "wine", str(exe_path)] + args
    return run_cmd(cmd, cwd=exe_path.parent, timeout_s=timeout_s, stdin_text=stdin_text)


def test_asm_listing_cli(*, name: str, mlc_runner: Path) -> TestResult:
    """The documented listing flags must create a non-empty PE/data listing."""
    with tempfile.TemporaryDirectory(prefix="mltests_asm_") as td:
        td_path = Path(td)
        src = td_path / "listing_smoke.ml"
        exe = td_path / "listing_smoke.exe"
        listing = td_path / "listing_smoke.asm"
        src.write_text('function main(args)\n  print "listing"\n  return 0\nend function\n', encoding="utf-8")
        cr = compile_native(
            mlc_runner,
            src,
            exe,
            extra_args=["--asm", "--asm-out", str(listing), "--asm-data", "--asm-pe"],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details="listing compile failed", stdout=cr.stdout, stderr=cr.stderr)
        if not listing.is_file():
            return TestResult(name=name, status="FAIL", details="compiler did not create the requested listing")
        text = listing.read_text(encoding="utf-8", errors="replace")
        missing = [marker for marker in (".text", ".rdata", ".idata") if marker not in text]
        if missing:
            return TestResult(name=name, status="FAIL", details="listing misses: " + ", ".join(missing), stdout=cr.stdout)
        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_operator_type_scaling(*, name: str, tests_root: Path) -> TestResult:
    """Prevent exponential inference without a fragile wall-time threshold."""
    result = run_cmd([sys.executable, str(tests_root / 'check_operator_type_scaling.py')], timeout_s=20)
    return TestResult(name=name, status="PASS" if result.returncode == 0 else "FAIL",
                      stdout=result.stdout, stderr=result.stderr)


def test_floor_div_codegen(*, name: str, tests_root: Path) -> TestResult:
    """Verify all power-of-two shifts independently of wall-clock performance."""
    result = run_cmd([sys.executable, str(tests_root / 'check_floor_div_codegen.py')], timeout_s=20)
    return TestResult(name=name, status="PASS" if result.returncode == 0 else "FAIL",
                      stdout=result.stdout, stderr=result.stderr)


def test_codegen_structure(*, name: str, tests_root: Path, mlc_runner: Path) -> TestResult:
    """Verify allocation elimination, loop safety and bounded specialization."""
    result = run_cmd([sys.executable, str(tests_root / 'check_codegen_structure.py'),
                      str(mlc_runner)], timeout_s=120)
    return TestResult(name=name, status="PASS" if result.returncode == 0 else "FAIL",
                      stdout=result.stdout, stderr=result.stderr)


def test_compiler_version_cli(*, name: str, mlc_runner: Path) -> TestResult:
    """Both documented version switches must print the stable release version."""
    expected = "MiniLang Compiler 1.3.48"
    outputs: list[str] = []
    for flag in ("-version", "--version"):
        result = run_cmd([sys.executable, str(mlc_runner), flag], cwd=mlc_runner.parent)
        outputs.append(result.stdout)
        if result.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"{flag} exited with {result.returncode}",
                              stdout=result.stdout, stderr=result.stderr)
        if normalize_out(result.stdout).strip() != expected:
            return TestResult(name=name, status="FAIL", details=f"unexpected {flag} output",
                              stdout=result.stdout, stderr=result.stderr)
    return TestResult(name=name, status="PASS", stdout="".join(outputs))


def test_formatter_cli(*, name: str, mlc_runner: Path, tests_root: Path) -> TestResult:
    """Run native formatter checks even on Linux hosts without Wine."""
    result = run_cmd([sys.executable, str(tests_root / "check_formatter.py"),
                      "--compiler", str(mlc_runner)], timeout_s=900)
    return TestResult(name=name, status="PASS" if result.returncode == 0 else "FAIL",
                      stdout=result.stdout, stderr=result.stderr)


def test_mltest_cli(*, name: str, mlc_runner: Path, tests_root: Path) -> TestResult:
    """Verify std.test discovery, generated execution, reports and Linux runtime."""
    project_root = mlc_runner.parent.resolve()
    tool_source = project_root / "tools" / "mltest.ml"
    framework_source = tests_root / "std_test_framework.ml"
    fixture_root = tests_root / "mltest_fixture"
    invalid_fixture_root = tests_root / "mltest_invalid_fixture"
    if (not tool_source.is_file() or not framework_source.is_file() or not fixture_root.is_dir()
            or not invalid_fixture_root.is_dir()):
        return TestResult(name=name, status="FAIL", details="std.test sources or mltest fixture are missing")

    outputs: list[str] = []

    def fail(details: str, result: Optional[CmdResult] = None) -> TestResult:
        return TestResult(name=name, status="FAIL", details=details,
                          stdout="" if result is None else result.stdout,
                          stderr="" if result is None else result.stderr)

    with tempfile.TemporaryDirectory(prefix="mltests_mltest_") as td:
        root = Path(td)
        tool_exe = root / "mltest.exe"
        built = compile_native(mlc_runner, tool_source, tool_exe, timeout_s=180)
        if built.returncode != 0:
            return fail("Windows mltest build failed", built)

        listed = run_exe(tool_exe, exe_args=["list", str(fixture_root)], timeout_s=120)
        if listed.returncode != 0 or "Discovered 3 test(s) in 1 suite(s)." not in normalize_out(listed.stdout):
            return fail("tagged test listing failed", listed)
        outputs.append(listed.stdout)

        invalid = run_exe(tool_exe, exe_args=["list", str(invalid_fixture_root)], timeout_s=120)
        if invalid.returncode == 0 or "must have zero parameters" not in normalize_out(invalid.stderr + invalid.stdout):
            return fail("invalid tagged callback was not rejected", invalid)

        invalid_sources = (
            ("duplicate-role", "/// @testmethod\n/// @testmethod\nfunction duplicateRole()\nend function\n",
             "only one test lifecycle tag"),
            ("orphan-metadata", "/// @category unit\nfunction orphanMetadata()\nend function\n",
             "require @testmethod"),
            ("empty-category", "/// @testmethod\n/// @category\nfunction emptyCategory()\nend function\n",
             "@category requires a value"),
        )
        for directory_name, declaration, expected_error in invalid_sources:
            invalid_root = root / directory_name
            invalid_root.mkdir()
            (invalid_root / "case.ml").write_text(
                "package generated.invalid\n\n" + declaration, encoding="utf-8")
            invalid_run = run_exe(tool_exe, exe_args=["list", str(invalid_root)], timeout_s=120)
            invalid_output = normalize_out(invalid_run.stderr + invalid_run.stdout)
            if invalid_run.returncode == 0 or expected_error not in invalid_output:
                return fail(f"invalid test metadata was not rejected: {directory_name}", invalid_run)

        generated_source = root / "runner.ml"
        generated = run_exe(
            tool_exe, exe_args=["generate", str(fixture_root), str(generated_source)], timeout_s=120)
        if generated.returncode != 0 or not generated_source.is_file():
            return fail("test-runner generation failed", generated)
        generated_text = normalize_out(generated_source.read_text(encoding="utf-8"))
        for expected in ("mltest_module_0.additionWorks", "StaticCases.containmentWorks",
                         ".skipped = true", ".timeout_ms = 1000",
                         '.categories = ["unit"]', '.covers = ["std.test.assertEqual"]'):
            if expected not in generated_text:
                return fail(f"generated runner lost metadata: {expected}")

        runner_exe = root / "runner.exe"
        runner_build = compile_native(mlc_runner, generated_source, runner_exe, timeout_s=180)
        if runner_build.returncode != 0:
            return fail("generated Windows test runner did not compile", runner_build)
        executed = run_exe(runner_exe, timeout_s=120)
        normalized = normalize_out(executed.stdout)
        if executed.returncode != 0 or "passed: 2, failed: 0, skipped: 1" not in normalized:
            return fail("generated Windows test runner failed", executed)
        outputs.append(executed.stdout)

        filtered = run_exe(
            runner_exe, exe_args=["--category", "unit", "--repeat", "2", "--seed", "17"], timeout_s=120)
        if filtered.returncode != 0 or "passed: 4, failed: 0, skipped: 0" not in normalize_out(filtered.stdout):
            return fail("category, repeat, or seed handling failed", filtered)

        json_path = root / "results.json"
        json_run = run_exe(
            runner_exe, exe_args=["--quiet", "--format", "json", "--output", str(json_path)], timeout_s=120)
        if json_run.returncode != 0 or not json_path.is_file():
            return fail("JSON reporter failed", json_run)
        try:
            json_report = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return fail(f"JSON reporter emitted invalid JSON: {exc}")
        if (json_report.get("passed"), json_report.get("failed"), json_report.get("skipped")) != (2, 0, 1):
            return fail("JSON reporter counts are incorrect")
        json_results = json_report.get("results", [])
        if (not json_results or json_results[0].get("categories") != ["unit"]
                or json_results[0].get("covers") != ["std.test.assertEqual"]):
            return fail("JSON reporter lost discovered test metadata")

        junit_path = root / "results.xml"
        junit_run = run_exe(
            runner_exe, exe_args=["--quiet", "--format", "junit", "--output", str(junit_path)], timeout_s=120)
        if junit_run.returncode != 0 or not junit_path.is_file():
            return fail("JUnit reporter failed", junit_run)
        junit_text = junit_path.read_text(encoding="utf-8")
        if '<testsuite name="MiniLang" tests="3" failures="0" skipped="1"' not in junit_text:
            return fail("JUnit reporter counts are incorrect")
        try:
            junit_root = ET.fromstring(junit_text)
        except ET.ParseError as exc:
            return fail(f"JUnit reporter emitted invalid XML: {exc}")
        properties = {(item.get("name"), item.get("value"))
                      for item in junit_root.findall(".//property")}
        if ("category", "slow") not in properties:
            return fail("JUnit reporter lost discovered test metadata")

        framework_exe = root / "std_test_framework.exe"
        framework_build = compile_native(mlc_runner, framework_source, framework_exe, timeout_s=180)
        if framework_build.returncode != 0:
            return fail("std.test Windows unit program did not compile", framework_build)
        framework_run = run_exe(framework_exe, timeout_s=120)
        if framework_run.returncode != 0 or "[OK] std.test framework" not in normalize_out(framework_run.stdout):
            return fail("std.test Windows unit program failed", framework_run)

        linux_tool = root / "mltest-linux"
        linux_framework = root / "std-test-linux"
        linux_tool_build = compile_native(
            mlc_runner, tool_source, linux_tool, extra_args=["--target", "linux-x64"], timeout_s=180)
        linux_framework_build = compile_native(
            mlc_runner, framework_source, linux_framework,
            extra_args=["--target", "linux-x64"], timeout_s=180)
        if linux_tool_build.returncode != 0 or linux_framework_build.returncode != 0:
            return fail("Linux std.test or mltest build failed",
                        linux_tool_build if linux_tool_build.returncode != 0 else linux_framework_build)

        if os.name == "nt":
            wsl = shutil.which("wsl.exe")
            if wsl:
                def to_wsl(path_value: Path) -> Optional[str]:
                    converted = run_cmd([wsl, "wslpath", "-a", "-u", str(path_value).replace("\\", "/")],
                                        timeout_s=30)
                    value = normalize_out(converted.stdout).strip()
                    return value if converted.returncode == 0 and value else None

                linux_tool_path = to_wsl(linux_tool)
                linux_framework_path = to_wsl(linux_framework)
                linux_fixture_path = to_wsl(fixture_root)
                if not linux_tool_path or not linux_framework_path or not linux_fixture_path:
                    return fail("WSL path conversion failed for std.test")
                run_cmd([wsl, "chmod", "+x", linux_tool_path, linux_framework_path], timeout_s=30)
                linux_list = run_cmd(
                    [wsl, "timeout", "120s", linux_tool_path, "list", linux_fixture_path], timeout_s=130)
                linux_run = run_cmd([wsl, "timeout", "120s", linux_framework_path], timeout_s=130)
                if linux_list.returncode != 0 or "Discovered 3 test(s)" not in normalize_out(linux_list.stdout):
                    return fail("Linux mltest discovery failed", linux_list)
                if linux_run.returncode != 0 or "[OK] std.test framework" not in normalize_out(linux_run.stdout):
                    return fail("Linux std.test runtime failed", linux_run)
                outputs.append(linux_list.stdout + linux_run.stdout)
            else:
                outputs.append("Linux std.test runtime check skipped: WSL is unavailable.\n")
        else:
            linux_tool.chmod(0o755)
            linux_framework.chmod(0o755)
            linux_list = run_cmd([str(linux_tool), "list", str(fixture_root)], timeout_s=120)
            linux_run = run_cmd([str(linux_framework)], timeout_s=120)
            if linux_list.returncode != 0 or "Discovered 3 test(s)" not in normalize_out(linux_list.stdout):
                return fail("native Linux mltest discovery failed", linux_list)
            if linux_run.returncode != 0 or "[OK] std.test framework" not in normalize_out(linux_run.stdout):
                return fail("native Linux std.test runtime failed", linux_run)
            outputs.append(linux_list.stdout + linux_run.stdout)

        return TestResult(name=name, status="PASS", stdout="".join(outputs))


def test_object_pipeline_compat_cli(*, name: str, mlc_runner: Path) -> TestResult:
    """Pipeline/worker compatibility switches must preserve Python target bytes."""
    with tempfile.TemporaryDirectory(prefix="mltests_object_compat_") as td:
        td_path = Path(td)
        source = td_path / "object_compat.ml"
        normal_exe = td_path / "normal.exe"
        variants = (
            ("object", ["--object-pipeline"]),
            ("monolithic", ["--no-object-pipeline"]),
        )
        source.write_text(
            "function add(a, b)\n  return a + b\nend function\n"
            "function main(args)\n  print add(2, 3)\n  return 0\nend function\n",
            encoding="utf-8",
        )
        normal = compile_native(mlc_runner, source, normal_exe)
        if normal.returncode != 0:
            return TestResult(name=name, status="FAIL", details="normal compile failed",
                              stdout=normal.stdout, stderr=normal.stderr)
        outputs = [normal.stdout]
        expected = normal_exe.read_bytes()
        for suffix, extra_args in variants:
            variant_exe = td_path / f"{suffix}.exe"
            built = compile_native(mlc_runner, source, variant_exe, extra_args=extra_args)
            outputs.append(built.stdout)
            if built.returncode != 0:
                return TestResult(name=name, status="FAIL", details=f"{suffix} compatibility compile failed",
                                  stdout=built.stdout, stderr=built.stderr)
            if variant_exe.read_bytes() != expected:
                return TestResult(name=name, status="FAIL", details=f"{suffix} changed target bytes")
        conflicting = compile_native(
            mlc_runner, source, td_path / "conflicting.exe",
            extra_args=["--object-pipeline", "--no-object-pipeline"],
        )
        if conflicting.returncode == 0:
            return TestResult(name=name, status="FAIL", details="conflicting pipeline switches were accepted")
        return TestResult(name=name, status="PASS", stdout="".join(outputs))


def test_linux_x64_target(*, name: str, mlc_runner: Path, tests_root: Path) -> TestResult:
    """ELF output must run natively and retain the full thread/GC contract."""
    if os.name == "nt" and shutil.which("wsl.exe") is None:
        return TestResult(name=name, status="SKIP", details="WSL is not installed")
    fixtures = [
        (tests_root / "linux_target_smoke.ml", ["linux-target", "linux 2"], ["one", "two"]),
        (tests_root / "linux_ffi.ml", ["[OK] linux ffi strlen", "[OK] linux ffi cos"], []),
        (tests_root / "linux_ffi_out_double.ml", ["[OK] Linux FFI double out pointer"], []),
        (tests_root / "linux_ffi_whitespace_library.ml", ["[OK] exact Linux library spelling"], []),
        (tests_root / "linux_ffi_resolution_error.ml",
         ["[OK] Linux extern resolution errors are managed"], []),
        (tests_root / "linux_ffi_concurrent_resolution.ml",
         ["[OK] concurrent Linux extern resolution"], []),
        (tests_root / "linux_float_format.ml", ["[OK] Linux float formatting matches Windows"], []),
        (tests_root / "mixed_concat_overloads.ml", ["[OK] mixed concat with operator overloads"], []),
        (tests_root / "runtime_codegen.ml", ["RUNTIME CODEGEN [OK]"], []),
        (tests_root / "decode_slice_fusion.ml", ["[OK] decode/slice fusion"], []),
        (tests_root / "decode_slice_threads.ml", ["[OK] decode/slice worker GC roots"], []),
        (tests_root / "ordered_comparison.ml", ["[OK] dynamic ordered comparisons"], []),
        (tests_root / "array_equality.ml", ["ARRAY EQUALITY [OK]"], []),
        (tests_root / "array_equality_threads.ml", ["ARRAY EQUALITY THREADS [OK]"], []),
        (tests_root / "native_packing_workload.ml", ["native pack 17"], []),
        (tests_root / "memory_management.ml", ["MEMORY MANAGEMENT [OK]"], []),
        (tests_root / "memory_heap_ceiling.ml", ["MEMORY CEILING [OK]"], [],
         ["--heap-reserve", "40m", "--heap-commit", "32m"]),
        (tests_root / "gc_thread_lifetime.ml", ["GC THREAD LIFETIME [OK]"], []),
        (tests_root / "gc_handoff_lifetime.ml", ["GC HANDOFF LIFETIME [OK]"], []),
        (tests_root / "gc_bitmap_words.ml", ["GC BITMAP WORDS [OK]"], []),
        (tests_root / "ffi_cstr_return.ml", ["FFI CSTR RETURN [OK]"], []),
        (tests_root / "memory_fragmentation_cursor.ml", ["MEMORY CURSOR [OK]"], []),
        (tests_root / "memory_gc_metadata.ml", ["GC METADATA [OK]"], [],
         ["--heap-shrink", "--heap-shrink-min", "1m"]),
        (tests_root / "memory_purge.ml", ["MEMORY PURGE [OK]"], [],
         ["--heap-shrink", "--heap-shrink-min", "1m"]),
        (tests_root / "stdlib_unit_tests.ml", ["=== DONE ==="], []),
        (tests_root / "hashmap_occupied_load.ml", ["[OK] hashmap occupied load under churn"], []),
        (tests_root / "threading_stdlib.ml", ["[OK] thread-safe stdlib collections"], []),
        (tests_root / "crypto_cng.ml", ["[OK] platform crypto"], []),
        (tests_root / "random_auto_seeded.ml", ["[OK] auto-seeded random"], []),
        (tests_root / "compression_codecs.ml", ["[OK] compression codecs"], []),
        (tests_root / "ecdsa_p256.ml", ["[OK] ECDSA-P256"], []),
        (tests_root / "crypto_modern.ml", ["crypto_modern: all checks passed"], []),
        (tests_root / "shared_value.ml", ["[OK] portable native shared-value snapshots"], []),
        (tests_root / "platform_services.ml", ["=== PLATFORM SERVICES DONE ==="], []),
        (tests_root / "process_direct.ml", ["OK std.process direct subprocess"], []),
        (tests_root / "http_client.ml", ["OK std.net HTTP client"], []),
        (tests_root / "app_stdlib.ml", ["OK application stdlib"], []),
        (tests_root / "stdlib_oop_services.ml", ["STD OOP SERVICES [OK]"], []),
        (tests_root / "thread_features.ml",
         ["[OK] synchronized worker output", "[OK] native threads, global GC heap and synchronization"], []),
        (tests_root / "thread_concurrent_start.ml", ["[OK] atomic same-object Thread.Start"], []),
        (tests_root / "thread_lifecycle_races.ml",
         ["[OK] thread lifecycle publication and cleanup races"], []),
        (tests_root / "language_async_variadic.ml", ["[OK] async variadic arguments"], []),
        (tests_root / "language_default_lambda.ml", ["[OK] lowered lambda default arguments"], []),
        (tests_root / "language_default_stack_args.ml", ["[OK] default stack arguments preserve caller locals"], []),
        (tests_root / "struct_namespace_identity/arity_collision.ml", ["22"], []),
        (tests_root / "struct_namespace_identity/field_order.ml", ["22"], []),
        (tests_root / "struct_namespace_identity/typed_returns.ml", ["[OK] struct namespace declared type context"], []),
        (tests_root / "struct_namespace_identity/lexical_bindings.ml", ["[OK] struct namespace lexical identity"], []),
        (tests_root / "struct_namespace_identity/global_fallback.ml", ["[OK] struct namespace entry fallback"], []),
        (tests_root / "struct_namespace_identity/default_context.ml", ["[OK] struct namespace default declaration context"], []),
        (tests_root / "struct_namespace_identity/builtin_methods.ml", ["[OK] struct namespace builtin and method precedence"], []),
        (tests_root / "nested_constant_loops.ml", ["[OK] nested constant loops"], []),
        (tests_root / "namespace_builtins.ml", ["[OK] namespace functions with builtin names"], []),
        (tests_root / "language_imported_interface.ml", ["[OK] imported interface declarations"], []),
        (tests_root / "thread_pool.ml",
         ["[OK] thread arguments, logical ids and managed thread pool"], []),
        (tests_root / "synchronized_lock.ml", ["[OK] fine-grained synchronized(lock)"], []),
        (tests_root / "task_channel.ml",
         ["[OK] tasks, futures, cancellation and bounded channels"], []),
        (tests_root / "gc_back_to_back_safepoint.ml",
         ["[OK] back-to-back GC safepoint state publication"], []),
        (tests_root / "heap_shrink.ml", ["[OK] heap shrink decommits unused pages"], [],
         ["--heap-reserve", "128m", "--heap-commit", "64m", "--heap-shrink",
          "--heap-shrink-min", "16m", "--gc-limit", "64m"]),
    ]
    outputs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mltests_linux_") as td:
        root = Path(td)
        for index, fixture in enumerate(fixtures):
            source, markers, run_args = fixture[:3]
            target_args = fixture[3] if len(fixture) > 3 else []
            image = root / f"linux_{index}"
            compiled = compile_native(
                mlc_runner, source, image,
                extra_args=["--target", "linux-x64", "-I", str(mlc_runner.parent), *target_args],
                timeout_s=180,
            )
            if compiled.returncode != 0:
                return TestResult(name=name, status="FAIL", details=f"Linux compile failed for {source.name}",
                                  stdout=compiled.stdout, stderr=compiled.stderr)
            raw = image.read_bytes()
            if not raw.startswith(b"\x7fELF"):
                return TestResult(name=name, status="FAIL", details=f"{source.name} is not ELF64")
            if os.name == "nt":
                # WSL's argument bridge forwards backslashes to the Linux
                # command as shell escapes.  A drive-qualified path with
                # forward slashes remains an unambiguous Windows path for
                # wslpath and works from every PowerShell/cmd invocation.
                converted = run_cmd(["wsl.exe", "wslpath", "-a", "-u", str(image).replace("\\", "/")],
                                    timeout_s=30)
                linux_path = normalize_out(converted.stdout).strip()
                if converted.returncode != 0 or not linux_path:
                    return TestResult(name=name, status="FAIL", details="WSL path conversion failed",
                                      stdout=converted.stdout, stderr=converted.stderr)
                run_cmd(["wsl.exe", "chmod", "+x", linux_path], timeout_s=30)
                executed = run_cmd(["wsl.exe", "timeout", "120s", linux_path, *run_args], timeout_s=130)
            else:
                image.chmod(0o755)
                executed = run_cmd([str(image), *run_args], timeout_s=120)
            outputs.append(executed.stdout)
            if executed.returncode != 0:
                return TestResult(name=name, status="FAIL",
                                  details=f"Linux run failed for {source.name} (exit {executed.returncode})",
                                  stdout=executed.stdout, stderr=executed.stderr)
            normalized = normalize_out(executed.stdout)
            missing = [marker for marker in markers if marker not in normalized]
            if missing:
                return TestResult(name=name, status="FAIL", details="missing Linux marker(s): " + ", ".join(missing),
                                  stdout=executed.stdout, stderr=executed.stderr)
    return TestResult(name=name, status="PASS", stdout="".join(outputs))


def test_linux_shared_packing(*, name: str, mlc_runner: Path, tests_root: Path) -> TestResult:
    """A packed Linux shared object must restore exactly and stay loadable."""
    if os.name == "nt" and shutil.which("wsl.exe") is None:
        return TestResult(name=name, status="SKIP", details="WSL is not installed")
    library = "native_packing_shared"
    marker = "native shared total 55 / native shared pack [OK]"
    outputs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mltests_shared_") as td:
        root = Path(td)
        plain_dir, packed_dir, restored_dir = (root / name for name in ("plain", "packed", "restored"))
        for directory in (plain_dir, packed_dir, restored_dir):
            directory.mkdir()
        plain, packed = plain_dir / f"{library}.so", packed_dir / f"{library}.so"
        restored = restored_dir / f"{library}.so"
        source = tests_root / f"{library}.ml"
        for out, extra in ((plain, []), (packed, ["--pack"])):
            compiled = compile_native(
                mlc_runner, source, out,
                extra_args=["--emit", "library", "--target", "linux-x64", *extra],
                timeout_s=180)
            if compiled.returncode != 0:
                return TestResult(name=name, status="FAIL", details=f"Linux library emit failed for {out.name}",
                                  stdout=compiled.stdout, stderr=compiled.stderr)
            outputs.append(compiled.stdout)
        if packed.stat().st_size >= plain.stat().st_size:
            return TestResult(name=name, status="FAIL", details="packed shared object did not shrink")
        unpacked = run_cmd([sys.executable, str(mlc_runner), "--unpack-exe", str(packed), str(restored)],
                           cwd=mlc_runner.parent, timeout_s=180)
        if unpacked.returncode != 0 or restored.read_bytes() != plain.read_bytes():
            return TestResult(name=name, status="FAIL", details="packed shared object did not restore exactly",
                              stdout=unpacked.stdout, stderr=unpacked.stderr)
        consumer = root / "consumer" / "consumer.elf"
        consumer.parent.mkdir()
        consumer_source = consumer.parent / f"{library}_consumer.ml"
        consumer_source.write_bytes((tests_root / f"{library}_consumer.ml").read_bytes())
        compiled = compile_native(
            mlc_runner, consumer_source, consumer,
            extra_args=["--target", "linux-x64", "-I", str(packed_dir)], timeout_s=180)
        if compiled.returncode != 0:
            return TestResult(name=name, status="FAIL", details="consumer compile failed",
                              stdout=compiled.stdout, stderr=compiled.stderr)
        if os.name == "nt":
            def linux_path(path: Path) -> str:
                converted = run_cmd(["wsl.exe", "wslpath", "-a", "-u", str(path).replace("\\", "/")],
                                    timeout_s=30)
                return normalize_out(converted.stdout).strip()

            image = linux_path(consumer)
            library_path = linux_path(packed_dir)
            run_cmd(["wsl.exe", "chmod", "+x", image], timeout_s=30)
            executed = run_cmd(["wsl.exe", "env", f"LD_LIBRARY_PATH={library_path}", image], timeout_s=130)
        else:
            consumer.chmod(0o755)
            executed = run_cmd(["env", f"LD_LIBRARY_PATH={packed_dir}", str(consumer)], timeout_s=120)
        outputs.append(executed.stdout)
        if executed.returncode != 0 or marker not in normalize_out(executed.stdout):
            return TestResult(name=name, status="FAIL", details="packed shared object did not load",
                              stdout=executed.stdout, stderr=executed.stderr)
    return TestResult(name=name, status="PASS", stdout="".join(outputs))


def test_linux_dynamic_import_module(*, name: str, tests_root: Path) -> TestResult:
    """Run library-identity loader regressions as part of the unified suite."""
    # Discover from our directory: a site-packages package named `tests` can
    # otherwise shadow this repository's non-package test directory.
    result = run_cmd([sys.executable, "-m", "unittest", "discover", "-s", "tests",
                      "-p", "test_linux_dynamic_imports.py"],
                     cwd=tests_root.parent, timeout_s=180)
    if result.returncode != 0:
        return TestResult(name=name, status="FAIL", details="Linux loader unit module failed",
                          stdout=result.stdout, stderr=result.stderr)
    return TestResult(name=name, status="PASS", stdout=result.stdout, stderr=result.stderr)


def test_std_library_emit(*, name: str, mlc_runner: Path, tests_root: Path) -> TestResult:
    """Library consumers importing std must keep one native copy ABI per symbol.

    Regression for the 1.3.34 std: ``std.bytes._copyWords`` bound
    ``RtlMoveMemory`` with ``returns ptr`` while the compiler support helper
    binds the same symbol with ``returns void``, so every ``--emit library``
    build importing ``std.bytes`` failed with an ABI conflict.
    """
    fixture = tests_root / "std_library_abi.ml2"
    outputs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mltests_stdlib_") as td:
        root = Path(td)
        for suffix, target in (("dll", "windows-x64"), ("so", "linux-x64")):
            out = root / f"std_library_abi.{suffix}"
            compiled = compile_native(mlc_runner, fixture, out, timeout_s=240,
                                      extra_args=["--emit", "library", "--target", target])
            outputs.extend((compiled.stdout, compiled.stderr))
            if compiled.returncode != 0:
                return TestResult(name=name, status="FAIL",
                                  details=f"{target} library emit failed (exit {compiled.returncode})",
                                  stdout=compiled.stdout, stderr=compiled.stderr)
            if not out.is_file() or out.stat().st_size == 0:
                return TestResult(name=name, status="FAIL",
                                  details=f"{target} library emit produced no artifact",
                                  stdout=compiled.stdout, stderr=compiled.stderr)
    return TestResult(name=name, status="PASS", stdout="".join(outputs))


def test_library_import_binary_struct(*, name: str, mlc_runner: Path) -> TestResult:
    """Library metadata must keep the fixed-width fields of binary structs.

    Regression for 1.3.35: decoding library metadata mapped every
    ``field_types`` entry through ``_managed_type``, so the imported
    ``f32``/``f64`` carrier fields of ``std.bytes`` became
    ``__ml_native_number`` and binary layout validation rejected the module that
    imported the library. The self-hosted compiler never mapped struct fields.
    """
    with tempfile.TemporaryDirectory(prefix="mltests_libstruct_") as td:
        root = Path(td)
        producer_dir = root / "producer"
        consumer_dir = root / "consumer"
        out_dir = root / "out"
        for directory in (producer_dir, consumer_dir, out_dir):
            directory.mkdir()
        producer = producer_dir / "f32lib.ml"
        producer.write_text(
            'package f32lib\n'
            'import std.bytes as bin\n\n'
            'function readIt(buffer, offset)\n'
            '  return bin.readF32LE(buffer, offset)\n'
            'end function\n',
            encoding="utf-8")
        consumer = consumer_dir / "usesf32lib.ml"
        consumer.write_text(
            'package demo.usesf32lib\n'
            'import f32lib\n\n'
            'function answer()\n'
            '  return 1\n'
            'end function\n',
            encoding="utf-8")
        library = out_dir / "f32lib.dll"
        first = compile_native(mlc_runner, producer, library, timeout_s=240,
                               extra_args=["--emit", "library", "--target", "windows-x64"])
        if first.returncode != 0 or not library.is_file():
            return TestResult(name=name, status="FAIL", details="producer library emit failed",
                              stdout=first.stdout, stderr=first.stderr)
        consumer_library = out_dir / "usesf32lib.dll"
        second = compile_native(mlc_runner, consumer, consumer_library, timeout_s=240,
                                extra_args=["-I", str(out_dir), "--emit", "library",
                                            "--target", "windows-x64"])
        if second.returncode != 0:
            return TestResult(name=name, status="FAIL",
                              details="consumer library import failed",
                              stdout=second.stdout, stderr=second.stderr)
        if not consumer_library.is_file() or consumer_library.stat().st_size == 0:
            return TestResult(name=name, status="FAIL",
                              details="consumer library emit produced no artifact",
                              stdout=second.stdout, stderr=second.stderr)
    return TestResult(name=name, status="PASS", stdout=first.stdout + second.stdout)


def test_compaction_unit_modules(*, name: str, tests_root: Path) -> TestResult:
    """Keep encoder, native-runtime, packing and optimization proofs in local runs."""
    for pattern in ('test_codegen_compaction.py', 'test_packing.py', 'test_native_packing.py', 'test_asm_opcodes.py',
                    'test_isa_runtime.py', 'test_concurrent_gc_codegen.py'):
        result = run_cmd([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-p', pattern],
                         cwd=tests_root.parent, timeout_s=180)
        if result.returncode:
            return TestResult(name=name, status="FAIL", details=pattern,
                              stdout=result.stdout, stderr=result.stderr)
    return TestResult(name=name, status="PASS")


def test_project_manifest_cli(*, name: str, mlc_runner: Path) -> TestResult:
    """A manifest build must compile, run, restore, and invalidate safely."""
    with tempfile.TemporaryDirectory(prefix="mltests_project_") as td:
        root = Path(td)
        source_dir = root / "src"
        source_dir.mkdir()
        source = source_dir / "main.ml"
        shared = root / "shared.ml"
        output = root / "build" / "app.exe"
        manifest = root / "minilang.toml"
        shared.write_text('package shared\nfunction text()\n  return "shared v1 [OK]"\nend function\n', encoding="utf-8")
        source.write_text(
            'import "../shared.ml" as shared\n#option ENABLED: bool = false\n'
            '#if ENABLED\nprint "manifest v1 [OK] " + shared.text()\n'
            '#else\nprint "manifest disabled [OK]"\n#endif\n',
            encoding="utf-8",
        )
        manifest.write_text(
            '[project]\nentry = "src/main.ml"\noutput = "build/app.exe"\n'
            'object_pipeline = false\nincremental = true\ncache_dir = ".cache"\n'
            'compiler_args = ["--asm-cols", "addr,code"]\n\n[defines]\nENABLED = true\n', encoding="utf-8")
        cmd = [sys.executable, str(mlc_runner), "--project", str(manifest)]
        first = run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=240)
        if first.returncode != 0 or not output.is_file():
            return TestResult(name=name, status="FAIL", details="initial manifest build failed",
                              stdout=first.stdout, stderr=first.stderr)
        cache_dir = root / ".cache"
        state_lines = (cache_dir / "build.state").read_text(encoding="ascii").splitlines()
        cached_artifact = cache_dir / f"build.{state_lines[0]}.exe" if state_lines else cache_dir / "missing"
        if (len(state_lines) != 2 or not cached_artifact.is_file()
                or any(cache_dir.glob("*.tmp"))):
            return TestResult(name=name, status="FAIL", details="cache publication left incomplete files",
                              stdout=first.stdout, stderr=first.stderr)
        output.unlink()
        hit = run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=240)
        if hit.returncode != 0 or "cache hit" not in normalize_out(hit.stdout).lower() or not output.is_file():
            return TestResult(name=name, status="FAIL", details="cache restore failed",
                              stdout=hit.stdout, stderr=hit.stderr)
        run1 = run_exe(output)
        if run1.returncode != 0 or "manifest v1 [OK]" not in normalize_out(run1.stdout):
            return TestResult(name=name, status="FAIL", details="restored program failed", stdout=run1.stdout,
                              stderr=run1.stderr)

        # A damaged cached executable must be rejected rather than restored.
        output.unlink()
        cached_artifact.write_bytes(b"damaged-cache-artifact")
        damaged = run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=240)
        if damaged.returncode != 0 or "cache hit" in normalize_out(damaged.stdout).lower():
            return TestResult(name=name, status="FAIL", details="damaged cache artifact was accepted",
                              stdout=damaged.stdout, stderr=damaged.stderr)
        damaged_run = run_exe(output)
        if damaged_run.returncode != 0 or "manifest v1 [OK]" not in normalize_out(damaged_run.stdout):
            return TestResult(name=name, status="FAIL", details="damaged cache recovery failed",
                              stdout=damaged_run.stdout, stderr=damaged_run.stderr)

        # The relative import escapes src/, but remains part of the fingerprint.
        shared.write_text('package shared\nfunction text()\n  return "shared v2 [OK]"\nend function\n', encoding="utf-8")
        imported_changed = run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=240)
        if imported_changed.returncode != 0 or "cache hit" in normalize_out(imported_changed.stdout).lower():
            return TestResult(name=name, status="FAIL", details="external import change did not invalidate cache",
                              stdout=imported_changed.stdout, stderr=imported_changed.stderr)
        imported_run = run_exe(output)
        if imported_run.returncode != 0 or "shared v2 [OK]" not in normalize_out(imported_run.stdout):
            return TestResult(name=name, status="FAIL", details="external import rebuild is stale",
                              stdout=imported_run.stdout, stderr=imported_run.stderr)
        source.write_text(
            'import "../shared.ml" as shared\n#option ENABLED: bool = false\n'
            '#if ENABLED\nprint "manifest v2 [OK] " + shared.text()\n'
            '#else\nprint "manifest disabled [OK]"\n#endif\n',
            encoding="utf-8",
        )
        changed = run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=240)
        if changed.returncode != 0 or "cache hit" in normalize_out(changed.stdout).lower():
            return TestResult(name=name, status="FAIL", details="source change did not invalidate cache",
                              stdout=changed.stdout, stderr=changed.stderr)
        run2 = run_exe(output)
        if run2.returncode != 0 or "manifest v2 [OK]" not in normalize_out(run2.stdout):
            return TestResult(name=name, status="FAIL", details="rebuilt program is stale", stdout=run2.stdout,
                              stderr=run2.stderr)
        manifest.write_text(
            '[project]\nentry = "src/main.ml"\noutput = "build/app.exe"\n'
            'object_pipeline = false\nincremental = true\ncache_dir = ".cache"\n'
            'compiler_args = ["--asm-cols", "addr,code"]\n\n[defines]\nENABLED = false\n', encoding="utf-8")
        define_changed = run_cmd(cmd, cwd=mlc_runner.parent, timeout_s=240)
        if define_changed.returncode != 0 or "cache hit" in normalize_out(define_changed.stdout).lower():
            return TestResult(name=name, status="FAIL", details="define change did not invalidate cache",
                              stdout=define_changed.stdout, stderr=define_changed.stderr)
        run3 = run_exe(output)
        if run3.returncode != 0 or "manifest disabled [OK]" not in normalize_out(run3.stdout):
            return TestResult(name=name, status="FAIL", details="manifest define was not applied",
                              stdout=run3.stdout, stderr=run3.stderr)
        return TestResult(name=name, status="PASS", stdout=changed.stdout, stderr=changed.stderr)


def test_conditional_compilation_cli(*, name: str, mlc_runner: Path, tests_root: Path) -> TestResult:
    """Compile-time options must select code deterministically and reject bad input."""
    with tempfile.TemporaryDirectory(prefix="mltests_conditional_") as td:
        root = Path(td)
        fixture = tests_root / "conditional_compilation.ml"
        error_fixture = tests_root / "conditional_compilation_error.ml"
        outputs: list[str] = []

        for suffix, extra, marker in (
                ("default", [], "conditional default 6 [OK]"),
                ("enabled", ["-DFEATURE=true", '-DLABEL="enabled"'], "conditional enabled 6 [OK]")):
            exe = root / f"{suffix}.exe"
            compiled = compile_native(mlc_runner, fixture, exe, extra_args=extra)
            outputs.extend((compiled.stdout, compiled.stderr))
            if compiled.returncode != 0:
                return TestResult(name=name, status="FAIL", details=f"{suffix} compile failed",
                                  stdout=compiled.stdout, stderr=compiled.stderr)
            ran = run_exe(exe)
            outputs.extend((ran.stdout, ran.stderr))
            if ran.returncode != 0 or marker not in normalize_out(ran.stdout):
                return TestResult(name=name, status="FAIL", details=f"{suffix} branch was not selected",
                                  stdout=ran.stdout, stderr=ran.stderr)

        wrong_type = compile_native(mlc_runner, fixture, root / "wrong_type.exe",
                                    extra_args=["-DFEATURE=1"])
        if wrong_type.returncode == 0 or "expects bool, got int" not in normalize_out(
                wrong_type.stdout + wrong_type.stderr):
            return TestResult(name=name, status="FAIL", details="typed option mismatch was not rejected",
                              stdout=wrong_type.stdout, stderr=wrong_type.stderr)

        requested_error = compile_native(mlc_runner, error_fixture, root / "error.exe",
                                         extra_args=["-DFAIL=true"])
        if requested_error.returncode == 0 or "requested compile failure" not in normalize_out(
                requested_error.stdout + requested_error.stderr):
            return TestResult(name=name, status="FAIL", details="active #error did not fail compilation",
                              stdout=requested_error.stdout, stderr=requested_error.stderr)

        return TestResult(name=name, status="PASS", stdout="".join(outputs))


# -----------------------------
# Individual tests
# -----------------------------


def test_program_no_fail(*, name: str, mlc_runner: Path, ml_path: Path, must_contain: list[str],
                         timeout_compile_s: int = 240, timeout_run_s: int = 240,
                         extra_args: Optional[list[str]] = None,
                         stdin_text: Optional[str] = None, require_ok_marker: bool = True) -> TestResult:
    """Compile and run the full language suite program.

    Returns:
        TestResult indicating PASS/FAIL/SKIP."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        exe = td_path / (ml_path.stem + ".exe")

        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=timeout_compile_s, extra_args=extra_args)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, timeout_s=timeout_run_s, stdin_text=stdin_text)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr, )

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]", stdout=rr.stdout,
                              stderr=rr.stderr, )

        for m in must_contain:
            if m not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected output marker: {m!r}",
                                  stdout=rr.stdout, stderr=rr.stderr, )

        # Console tests prove execution with a marker. GUI-subsystem tests have
        # no console stream; their explicit process exit status is the contract.
        if require_ok_marker and "[OK]" not in out:
            return TestResult(name=name, status="FAIL", details="no [OK] markers found (did the test program run?)",
                              stdout=rr.stdout, stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_program_expect_exit(*, name: str, mlc_runner: Path, ml_path: Path, expected_exit: int, must_contain: list[str],
                             timeout_compile_s: int = 240, timeout_run_s: int = 240,
                             extra_args: Optional[list[str]] = None, ) -> TestResult:
    """Compile & run a program and assert a specific process exit code and output markers.

    Args:
        extra_args: Optional extra CLI args forwarded to the compiler.
    """
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        exe = td_path / (ml_path.stem + ".exe")

        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=timeout_compile_s, extra_args=extra_args)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, timeout_s=timeout_run_s)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if rr.returncode != int(expected_exit):
            return TestResult(name=name, status="FAIL", details=f"expected exit {expected_exit}, got {rr.returncode}",
                              stdout=rr.stdout, stderr=rr.stderr, )

        for m in must_contain:
            if m not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected output marker: {m!r}",
                                  stdout=rr.stdout, stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_aes_kat(*, name: str, mlc_runner: Path, aes_ml: Path) -> TestResult:
    """Compile and run the AES-128 ECB NIST KAT program.

    Returns:
        TestResult indicating PASS/FAIL/SKIP."""
    expected_pt = "00112233445566778899aabbccddeeff"
    expected_ct = "69c4e0d86a7b0430d8cdb78070b4c55a"

    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        exe = td_path / "aes.exe"

        cr = compile_native(mlc_runner, aes_ml, exe, timeout_s=240)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=240)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)

        # Extract ct/dt lines.
        m_ct = re.search(r"^ct\s*=\s*([0-9a-fA-F]+)\s*$", out, flags=re.MULTILINE)
        m_dt = re.search(r"^dt\s*=\s*([0-9a-fA-F]+)\s*$", out, flags=re.MULTILINE)
        if not m_ct:
            return TestResult(name=name, status="FAIL", details="missing 'ct = ...' line", stdout=rr.stdout,
                              stderr=rr.stderr)
        if not m_dt:
            return TestResult(name=name, status="FAIL", details="missing 'dt = ...' line", stdout=rr.stdout,
                              stderr=rr.stderr)

        ct = m_ct.group(1).lower()
        dt = m_dt.group(1).lower()

        if ct != expected_ct:
            return TestResult(name=name, status="FAIL",
                              details=f"ciphertext mismatch\n  expected: {expected_ct}\n  got:      {ct}",
                              stdout=rr.stdout, stderr=rr.stderr, )
        if dt != expected_pt:
            return TestResult(name=name, status="FAIL",
                              details=f"decrypt mismatch\n  expected: {expected_pt}\n  got:      {dt}",
                              stdout=rr.stdout, stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_unhandled_error_top_level(*, name: str, mlc_runner: Path) -> TestResult:
    """Unhandled error at top-level should abort with exit code 1 and print the error."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "unhandled_top.ml"
        ml_path.write_text("\n".join(
            ['print "=== UNHANDLED ERROR TOP ==="', 'function boom()', '  return error(7, "boom")', 'end function',
             'boom()', 'print "SHOULD NOT REACH"', ]) + "\n", encoding="utf-8", )
        return test_program_expect_exit(name=name, mlc_runner=mlc_runner, ml_path=ml_path, expected_exit=1,
                                        must_contain=["=== UNHANDLED ERROR TOP ===",
                                                      "Error occured: no=7 message=boom", ], timeout_compile_s=180,
                                        timeout_run_s=180, )


def test_unhandled_error_main_return(*, name: str, mlc_runner: Path) -> TestResult:
    """If main(args) returns an error, it should be treated as unhandled and abort."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "unhandled_main.ml"
        ml_path.write_text("\n".join(
            ['print "=== UNHANDLED ERROR MAIN ==="', 'function main(args)', '  return error(9, "boom main")',
             'end function', ]) + "\n", encoding="utf-8", )
        return test_program_expect_exit(name=name, mlc_runner=mlc_runner, ml_path=ml_path, expected_exit=1,
                                        must_contain=["=== UNHANDLED ERROR MAIN ===",
                                                      "Error occured: no=9 message=boom main", ], timeout_compile_s=180,
                                        timeout_run_s=180, )


def test_unhandled_error_origin_top_level(*, name: str, mlc_runner: Path) -> TestResult:
    """Unhandled error should include callsite origin: script/line/func."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "unhandled_origin_top.ml"
        # Keep the error call on a stable, known line for the assertion below.
        lines = [
            'print "=== UNHANDLED ORIGIN TOP ==="',
            'function boom()',
            '  x = 123',
            '  return error(7, "boom")',
            'end function',
            'boom()',
        ]
        ml_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        exe = td_path / "unhandled_origin_top.exe"
        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if rr.returncode != 1:
            return TestResult(name=name, status="FAIL", details=f"expected exit 1, got {rr.returncode}",
                              stdout=rr.stdout, stderr=rr.stderr)

        # Must include the base error line.
        for m in ["=== UNHANDLED ORIGIN TOP ===", "Error occured: no=7 message=boom"]:
            if m not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected output marker: {m!r}",
                                  stdout=rr.stdout, stderr=rr.stderr)

        # And must include an origin line. The script can be absolute, so match by basename.
        expected_line = 4  # 'return error(...)' line above (1-based)
        pat = rf"^\s*at .*unhandled_origin_top\.ml:{expected_line} in boom\s*$"
        if not re.search(pat, out, flags=re.MULTILINE):
            return TestResult(name=name, status="FAIL",
                              details=f"missing/invalid origin line (expected pattern: {pat})",
                              stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_unhandled_error_origin_main_return(*, name: str, mlc_runner: Path) -> TestResult:
    """If main(args) returns an error, the origin should point at the return site inside main."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "unhandled_origin_main.ml"
        lines = [
            'print "=== UNHANDLED ORIGIN MAIN ==="',
            'function main(args)',
            '  a = 1',
            '  return error(9, "boom main")',
            'end function',
        ]
        ml_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        exe = td_path / "unhandled_origin_main.exe"
        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if rr.returncode != 1:
            return TestResult(name=name, status="FAIL", details=f"expected exit 1, got {rr.returncode}",
                              stdout=rr.stdout, stderr=rr.stderr)

        for m in ["=== UNHANDLED ORIGIN MAIN ===", "Error occured: no=9 message=boom main"]:
            if m not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected output marker: {m!r}",
                                  stdout=rr.stdout, stderr=rr.stderr)

        expected_line = 4  # 'return error(...)' line above (1-based)
        pat = rf"^\s*at .*unhandled_origin_main\.ml:{expected_line} in main\s*$"
        if not re.search(pat, out, flags=re.MULTILINE):
            return TestResult(name=name, status="FAIL",
                              details=f"missing/invalid origin line (expected pattern: {pat})",
                              stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_unhandled_error_origin_omitted_when_cleared(*, name: str, mlc_runner: Path) -> TestResult:
    """If user code clears origin fields, the runtime must not print an empty/partial 'at' line."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "unhandled_origin_cleared.ml"
        lines = [
            'print "=== UNHANDLED ORIGIN CLEARED ==="',
            'function boom()',
            '  e = error(11, "boom cleared")',
            '  e.script = ""',
            '  e.func = ""',
            '  e.line = 0',
            '  return e',
            'end function',
            'boom()',
        ]
        ml_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        exe = td_path / "unhandled_origin_cleared.exe"
        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if rr.returncode != 1:
            return TestResult(name=name, status="FAIL", details=f"expected exit 1, got {rr.returncode}",
                              stdout=rr.stdout, stderr=rr.stderr)

        for m in ["=== UNHANDLED ORIGIN CLEARED ===", "Error occured: no=11 message=boom cleared"]:
            if m not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected output marker: {m!r}",
                                  stdout=rr.stdout, stderr=rr.stderr)

        # Ensure we do NOT print a dangling/empty location line.
        if re.search(r"^\s*at\s*$", out, flags=re.MULTILINE) or "  at " in out:
            return TestResult(name=name, status="FAIL", details="unexpected origin line printed", stdout=rr.stdout,
                              stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_reserved_identifiers(*, name: str, mlc_runner: Path) -> TestResult:
    """Identifiers 'try' and 'error' must be reserved across declarations and bindings."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        bad = td_path / "reserved_ident.ml"
        bad.write_text("\n".join([  # function name
            'function try(a)', '  return a', 'end function', '', 'function main(args)', '  x = 1', '  error = 2',
            '  return 0', 'end function', ]) + "\n", encoding="utf-8", )

        exe = td_path / "reserved_ident.exe"
        cr = compile_native(mlc_runner, bad, exe, timeout_s=180)
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        out = (cr.stdout or "") + "\n" + (cr.stderr or "")
        if "reserved" not in out.lower():
            return TestResult(name=name, status="FAIL",
                              details="compile failed, but message did not mention 'reserved'", stdout=cr.stdout,
                              stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_keep_going_reports_multiple_errors(*, name: str, mlc_runner: Path) -> TestResult:
    """--keep-going should continue after the first error and report multiple diagnostics.

    We validate this by creating a tiny import graph with two independently-broken imported
    modules. Without --keep-going, the compiler should stop at the first error. With
    --keep-going, it should print errors for *both* broken modules.
    """
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib1 = td_path / "lib_bad1.ml"
        lib2 = td_path / "lib_bad2.ml"

        # Top-level statements in imported modules are forbidden (declaration-only enforcement).
        lib1.write_text("\n".join([
            'print "BAD1"',
            'function f1()',
            '  return 1',
            'end function',
        ]) + "\n", encoding="utf-8")

        lib2.write_text("\n".join([
            'print "BAD2"',
            'function f2()',
            '  return 2',
            'end function',
        ]) + "\n", encoding="utf-8")

        main_ml = td_path / "main_keepgoing.ml"
        lib1_abs = str(lib1.resolve()).replace("\\", "\\\\")
        lib2_abs = str(lib2.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join([
            f'import "{lib1_abs}"',
            f'import "{lib2_abs}"',
            '',
            'function main(args)',
            '  return 0',
            'end function',
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_keepgoing.exe"

        # Baseline: should fail and typically only report the *first* module error.
        cr1 = compile_native(mlc_runner, main_ml, exe, timeout_s=120)
        out1 = normalize_out((cr1.stdout or "") + "\n" + (cr1.stderr or ""))
        if cr1.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile failure without --keep-going, but compile succeeded",
                              stdout=cr1.stdout, stderr=cr1.stderr)
        if "Imported module must be declaration-only" not in out1:
            return TestResult(name=name, status="FAIL",
                              details="missing expected error marker without --keep-going",
                              stdout=cr1.stdout, stderr=cr1.stderr)
        if "lib_bad1.ml" not in out1:
            return TestResult(name=name, status="FAIL",
                              details="expected first broken module to be mentioned (lib_bad1.ml)",
                              stdout=cr1.stdout, stderr=cr1.stderr)

        # Now: keep-going should report errors for *both* broken modules.
        cr2 = compile_native(mlc_runner, main_ml, exe, timeout_s=120,
                             extra_args=["--keep-going", "--max-errors", "50"])
        out2 = normalize_out((cr2.stdout or "") + "\n" + (cr2.stderr or ""))
        if cr2.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile failure with --keep-going, but compile succeeded",
                              stdout=cr2.stdout, stderr=cr2.stderr)
        if "Imported module must be declaration-only" not in out2:
            return TestResult(name=name, status="FAIL",
                              details="missing expected error marker with --keep-going",
                              stdout=cr2.stdout, stderr=cr2.stderr)
        if "lib_bad1.ml" not in out2 or "lib_bad2.ml" not in out2:
            return TestResult(name=name, status="FAIL",
                              details="--keep-going did not report both module errors (expected lib_bad1.ml + lib_bad2.ml)",
                              stdout=cr2.stdout, stderr=cr2.stderr)

        return TestResult(name=name, status="PASS", stdout=cr2.stdout, stderr=cr2.stderr)


def test_keep_going_respects_max_errors(*, name: str, mlc_runner: Path) -> TestResult:
    """--max-errors should cap the number of diagnostics reported when using --keep-going."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        libs: list[Path] = []
        for i in range(1, 6):
            p = td_path / f"lib_bad_{i}.ml"
            p.write_text("\n".join([
                f'print "BAD{i}"',
                f'function f{i}()',
                f'  return {i}',
                'end function',
            ]) + "\n", encoding="utf-8")
            libs.append(p)

        main_ml = td_path / "main_keepgoing_max.ml"
        imports = []
        for p in libs:
            pa = str(p.resolve()).replace("\\", "\\\\")
            imports.append(f'import "{pa}"')
        main_ml.write_text("\n".join(imports + [
            '',
            'function main(args)',
            '  return 0',
            'end function',
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_keepgoing_max.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=120,
                            extra_args=["--keep-going", "--max-errors", "2"])
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile failure with --keep-going, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        # Count how many times the specific marker appears; it should not exceed 2.
        n = len(re.findall(r"Imported module must be declaration-only", out))
        if n == 0:
            return TestResult(name=name, status="FAIL",
                              details="missing expected error marker with --keep-going",
                              stdout=cr.stdout, stderr=cr.stderr)
        if n > 2:
            return TestResult(name=name, status="FAIL",
                              details=f"expected <= 2 diagnostics due to --max-errors 2, but saw {n}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_package_basic(*, name: str, mlc_runner: Path) -> TestResult:
    """Basic `package X` smoke test (compile-time qualification in native compiler)."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "geom_pkg.ml"
        lib.write_text("\n".join(["package geom", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
                       encoding="utf-8", )

        main_ml = td_path / "main_pkg.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join(
            [f'import "{lib_abs}"', "", "import std.assert as t", "", "function assertEq(actual, expected, label)",
             "  return t.assertEq(actual, expected, label)", "end function", "", "print \"=== PACKAGE BASIC ===\"",
             "assertEq(geom.add(2, 3), 5, \"geom.add\")", "print \"=== DONE ===\"", ]) + "\n", encoding="utf-8", )

        exe = td_path / "main_pkg.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr, )

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]", stdout=rr.stdout,
                              stderr=rr.stderr, )
        if "=== PACKAGE BASIC ===" not in out or "=== DONE ===" not in out or "[OK]" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output markers", stdout=rr.stdout,
                              stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_package_dotted(*, name: str, mlc_runner: Path) -> TestResult:
    """`package a.b` qualifies declarations as `a.b.*`."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "geom_vec_pkg.ml"
        lib.write_text(
            "\n".join(["package geom.vec", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_pkg_dotted.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join(
            [f'import "{lib_abs}"', "", "import std.assert as t", "", "function assertEq(actual, expected, label)",
             "  return t.assertEq(actual, expected, label)", "end function", "", "print \"=== PACKAGE DOTTED ===\"",
             "assertEq(geom.vec.add(2, 3), 5, \"geom.vec.add\")", "print \"=== DONE ===\"", ]) + "\n",
                           encoding="utf-8", )

        exe = td_path / "main_pkg_dotted.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr, )

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]", stdout=rr.stdout,
                              stderr=rr.stderr, )
        if "=== PACKAGE DOTTED ===" not in out or "=== DONE ===" not in out or "[OK]" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output markers", stdout=rr.stdout,
                              stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_import_as_alias(*, name: str, mlc_runner: Path) -> TestResult:
    """`import "file.ml" as alias` should allow using alias.* for the imported package."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "geom_alias.ml"
        lib.write_text(
            "\n".join(["package geom.vec", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_import_as.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join(
            [f'import "{lib_abs}" as g', "", "import std.assert as t", "", "function assertEq(actual, expected, label)",
             "  return t.assertEq(actual, expected, label)", "end function", "", "print \"=== IMPORT AS ===\"",
             "assertEq(g.add(2, 3), 5, \"g.add\")", "print \"=== DONE ===\"", ]) + "\n", encoding="utf-8", )

        exe = td_path / "main_import_as.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr, )

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]", stdout=rr.stdout,
                              stderr=rr.stderr, )
        if "=== IMPORT AS ===" not in out or "=== DONE ===" not in out or "[OK]" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output markers", stdout=rr.stdout,
                              stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_import_alias_scopes_are_file_local(*, name: str, mlc_runner: Path) -> TestResult:
    """`import ... as X` is file-local: equal aliases in different files must not collide."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        (td_path / "liba").mkdir(parents=True, exist_ok=True)
        (td_path / "libb").mkdir(parents=True, exist_ok=True)
        (td_path / "libmid").mkdir(parents=True, exist_ok=True)

        (td_path / "liba" / "pkg_a.ml").write_text(
            "\n".join(["package liba.pkg_a", "", "function a1(x)", "  return x + 1", "end function", ]) + "\n",
            encoding="utf-8", )
        (td_path / "libb" / "pkg_b.ml").write_text(
            "\n".join(["package libb.pkg_b", "", "function b1(x)", "  return x + 2", "end function", ]) + "\n",
            encoding="utf-8", )
        # `memory` in this file means libb.pkg_b. The entry file below reuses
        # the same alias name for liba.pkg_a. Without file-local alias scopes
        # this was a hard "alias refers to multiple packages" collision.
        (td_path / "libmid" / "mid.ml").write_text(
            "\n".join(["package libmid.mid", "", "import libb.pkg_b as memory", "", "function call(x)",
                       "  return memory.b1(x)", "end function", ]) + "\n", encoding="utf-8", )

        main_ml = td_path / "main_alias_scopes.ml"
        main_ml.write_text("\n".join([
            "import liba.pkg_a as memory",
            "import libmid.mid as mid",
            "import std.assert as t",
            "",
            "function assertEq(actual, expected, label)",
            "  return t.assertEq(actual, expected, label)",
            "end function",
            "",
            'print "=== ALIAS SCOPES ==="',
            'assertEq(memory.a1(41), 42, "entry alias memory -> liba.pkg_a")',
            'assertEq(mid.call(40), 42, "mid alias memory -> libb.pkg_b")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_alias_scopes.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr, )

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]", stdout=rr.stdout,
                              stderr=rr.stderr, )
        if "=== ALIAS SCOPES ===" not in out or "=== DONE ===" not in out or "[OK]" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output markers", stdout=rr.stdout,
                              stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_import_alias_not_visible_to_importers(*, name: str, mlc_runner: Path) -> TestResult:
    """An alias declared in an imported file must not leak into the importing file."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        (td_path / "liba").mkdir(parents=True, exist_ok=True)
        (td_path / "libmid").mkdir(parents=True, exist_ok=True)

        (td_path / "liba" / "pkg_a.ml").write_text(
            "\n".join(["package liba.pkg_a", "", "function a1(x)", "  return x + 1", "end function", ]) + "\n",
            encoding="utf-8", )
        (td_path / "libmid" / "mid.ml").write_text(
            "\n".join(["package libmid.mid", "", "import liba.pkg_a as helper", "", "function call(x)",
                       "  return helper.a1(x)", "end function", ]) + "\n", encoding="utf-8", )

        # `helper` is only declared inside libmid/mid.ml, so the entry file must
        # not resolve it (previously the alias leaked into every file).
        main_ml = td_path / "main_alias_leak.ml"
        main_ml.write_text("\n".join([
            "import libmid.mid as mid",
            "",
            "function main(args)",
            '  print "leak=" + helper.a1(1)',
            "  return 0",
            "end function",
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_alias_leak.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile to fail: alias helper must not be visible in the entry file",
                              stdout=cr.stdout, stderr=cr.stderr, )

        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))
        if "Undefined variable" not in out or "helper" not in out:
            return TestResult(name=name, status="FAIL",
                              details="compile failed, but not with an undefined-alias diagnostic",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_import_alias_duplicate_same_file_rejected(*, name: str, mlc_runner: Path) -> TestResult:
    """The same alias for two packages inside one file remains an error."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        (td_path / "liba").mkdir(parents=True, exist_ok=True)
        (td_path / "libb").mkdir(parents=True, exist_ok=True)

        (td_path / "liba" / "pkg_a.ml").write_text(
            "\n".join(["package liba.pkg_a", "", "function a1(x)", "  return x + 1", "end function", ]) + "\n",
            encoding="utf-8", )
        (td_path / "libb" / "pkg_b.ml").write_text(
            "\n".join(["package libb.pkg_b", "", "function b1(x)", "  return x + 2", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_alias_dup.ml"
        main_ml.write_text("\n".join([
            "import liba.pkg_a as dup",
            "import libb.pkg_b as dup",
            "",
            "function main(args)",
            "  return dup.a1(1)",
            "end function",
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_alias_dup.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile to fail due to duplicate alias in one file",
                              stdout=cr.stdout, stderr=cr.stderr, )

        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))
        if "refers to multiple packages" not in out or "dup" not in out:
            return TestResult(name=name, status="FAIL",
                              details="compile failed, but not with a duplicate-alias diagnostic",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_import_module_package_mismatch(*, name: str, mlc_runner: Path) -> TestResult:
    """`import foo.bar` should reject a file that declares a different `package`. (compile-time only)"""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        pkg_dir = td_path / "foo"
        pkg_dir.mkdir(parents=True, exist_ok=True)

        lib = pkg_dir / "bar.ml"
        lib.write_text(
            "\n".join(["package other", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_import_mod.ml"
        main_ml.write_text(
            "\n".join(["import foo.bar", "", "function main(args)", "  return 0", "end function", ]) + "\n",
            encoding="utf-8", )

        exe = td_path / "main_import_mod.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile to fail, but it succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        out = (cr.stdout or "") + "\n" + (cr.stderr or "")
        if "declaring package" not in out and "package" not in out:
            return TestResult(name=name, status="FAIL",
                              details="compile failed, but error message did not mention package mismatch",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_import_package_path_mismatch(*, name: str, mlc_runner: Path) -> TestResult:
    """If a file declares `package foo.bar`, it must live at foo/bar.ml relative to its import root."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        libroot = td_path / "libroot"
        (libroot / "foo").mkdir(parents=True, exist_ok=True)

        # NOTE: file path implies package foo.qux, but it declares foo.bar
        lib = libroot / "foo" / "qux.ml"
        lib.write_text(
            "\n".join(["package foo.bar", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_import_path_pkg_mismatch.ml"
        main_ml.write_text("\n".join(
            ['import "foo/qux.ml"', "", "function main(args)", "  return foo.bar.add(2, 3)", "end function", ]) + "\n",
                           encoding="utf-8", )

        exe = td_path / "main_import_path_pkg_mismatch.exe"
        cr = compile_native(mlc_runner, main_ml, exe, extra_args=["-I", str(libroot)], timeout_s=180)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile to fail due to package/path mismatch, but it succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        if ("declares package" not in out) and ("was found as" not in out):
            return TestResult(name=name, status="FAIL",
                              details="compile failed, but error message did not mention package/path mismatch",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_import_alias_file_skips_package_path_check(*, name: str, mlc_runner: Path) -> TestResult:
    """`import "file.ml" as alias` may import code-behind files outside package-shaped paths."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        impl_dir = td_path / "feature-codebehind"
        impl_dir.mkdir(parents=True, exist_ok=True)
        impl = impl_dir / "app.ml"
        impl.write_text(
            "\n".join([
                "package app_impl",
                "",
                "function answer()",
                "  return 42",
                "end function",
            ]) + "\n",
            encoding="utf-8",
        )

        impl_abs = str(impl.resolve()).replace("\\", "\\\\")
        main_ml = td_path / "main_alias_file.ml"
        main_ml.write_text(
            "\n".join([
                f'import "{impl_abs}" as CodeBehind',
                "",
                "function main(args)",
                "  print CodeBehind.answer()",
                "  return 0",
                "end function",
            ]) + "\n",
            encoding="utf-8",
        )

        return test_program_expect_exit(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            expected_exit=0,
            must_contain=["42"],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_import_ambiguous_include_paths(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure ambiguous include paths are rejected with a clear error message."""
    # If both the importing directory and an include root provide the same module, the compiler should reject it as ambiguous.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        # Local copy next to main (base_dir/foo/bar.ml)
        local_pkg_dir = td_path / "foo"
        local_pkg_dir.mkdir(parents=True, exist_ok=True)
        local_lib = local_pkg_dir / "bar.ml"
        local_lib.write_text(
            "\n".join(["package foo.bar", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        # Second copy via -I include root (libroot/foo/bar.ml)
        libroot = td_path / "libroot"
        inc_pkg_dir = libroot / "foo"
        inc_pkg_dir.mkdir(parents=True, exist_ok=True)
        inc_lib = inc_pkg_dir / "bar.ml"
        inc_lib.write_text(
            "\n".join(["package foo.bar", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_import_ambig.ml"
        main_ml.write_text("\n".join(
            ["import foo.bar", "", "function main(args)", "  return foo.bar.add(2, 3)", "end function", ]) + "\n",
                           encoding="utf-8", )

        exe = td_path / "main_import_ambig.exe"

        # Without -I it should succeed (resolves to local file).
        cr0 = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr0.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed without -I (exit {cr0.returncode})",
                              stdout=cr0.stdout, stderr=cr0.stderr, )

        # With -I it should fail due to ambiguity.
        cr = compile_native(mlc_runner, main_ml, exe, extra_args=["-I", str(libroot)], timeout_s=180)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL",
                              details="expected compile to fail with -I due to ambiguous import, but it succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        if "Ambiguous import" not in out:
            return TestResult(name=name, status="FAIL",
                              details="compile failed, but error message did not mention ambiguous import",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_import_include_paths(*, name: str, mlc_runner: Path) -> TestResult:
    """Verify include path search order and successful imports."""
    # `-I/--import-path` should allow resolving module imports outside the main file's directory. (compile-time only)
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        libroot = td_path / "libroot"
        pkg_dir = libroot / "foo"
        pkg_dir.mkdir(parents=True, exist_ok=True)

        lib = pkg_dir / "bar.ml"
        lib.write_text(
            "\n".join(["package foo.bar", "", "function add(a, b)", "  return a + b", "end function", ]) + "\n",
            encoding="utf-8", )

        main_ml = td_path / "main_import_I.ml"
        main_ml.write_text("\n".join(
            ["import foo.bar", "", "function main(args)", "  // Reference imported symbol so resolution is required.",
             "  return foo.bar.add(2, 3)", "end function", ]) + "\n", encoding="utf-8", )

        exe = td_path / "main_import_I.exe"

        # Without -I this should fail (foo/bar.ml not next to main).
        cr0 = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr0.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile to fail without -I, but it succeeded",
                              stdout=cr0.stdout, stderr=cr0.stderr, )

        # With -I it should succeed.
        cr = compile_native(mlc_runner, main_ml, exe, extra_args=["-I", str(libroot)], timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed even with -I (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_package_not_first(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure a 'package' statement must be the first statement in a file."""
    # package must be the first statement in a file (before imports/decls).
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        bad = td_path / "pkg_not_first.ml"
        bad.write_text("\n".join(["function foo()", "  return 1", "end function", "", "package nope", ]) + "\n",
                       encoding="utf-8", )

        exe = td_path / "pkg_not_first.exe"
        cr = compile_native(mlc_runner, bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "'package' must be the first statement in the file"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_package_duplicate(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure duplicate 'package' statements are rejected."""
    # Only one package directive per file.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        bad = td_path / "pkg_dup.ml"
        bad.write_text("\n".join(["package a", "package b", "function foo()", "  return 1", "end function", ]) + "\n",
                       encoding="utf-8", )

        exe = td_path / "pkg_dup.exe"
        cr = compile_native(mlc_runner, bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "'package' may only appear once per file"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_main_in_package(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure 'main' can be resolved correctly when a package is present."""
    # main(args) must not be qualified by a package prefix.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        bad = td_path / "main_in_pkg.ml"
        bad.write_text("\n".join(["package p", "function main(args)", "  return 0", "end function", ]) + "\n",
                       encoding="utf-8", )

        exe = td_path / "main_in_pkg.exe"
        cr = compile_native(mlc_runner, bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "main(args) must be declared at top-level"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_namespace_dotted(*, name: str, mlc_runner: Path) -> TestResult:
    """`namespace a.b` qualifies declarations as `a.b.*`."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "geom_vec_ns.ml"
        lib.write_text("\n".join(
            ["namespace geom.vec", "function add(a, b)", "  return a + b", "end function", "end namespace", ]) + "\n",
                       encoding="utf-8", )

        main_ml = td_path / "main_ns_dotted.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join(
            [f'import "{lib_abs}"', "", "import std.assert as t", "", "function assertEq(actual, expected, label)",
             "  return t.assertEq(actual, expected, label)", "end function", "", 'print "=== NAMESPACE DOTTED ==="',
             'assertEq(geom.vec.add(2, 3), 5, "geom.vec.add")', 'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_ml,
                                    must_contain=["=== NAMESPACE DOTTED ===", "geom.vec.add [OK]", "=== DONE ==="],
                                    timeout_compile_s=180, timeout_run_s=180, )


def test_namespace_nested(*, name: str, mlc_runner: Path) -> TestResult:
    """Nested namespaces should work: namespace a ... namespace b ..."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "geom_vec_nested_ns.ml"
        lib.write_text("\n".join(
            ["namespace geom", "namespace vec", "function add(a, b)", "  return a + b", "end function", "end namespace",
             "end namespace", ]) + "\n", encoding="utf-8", )

        main_ml = td_path / "main_ns_nested.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join(
            [f'import "{lib_abs}"', "", "import std.assert as t", "", "function assertEq(actual, expected, label)",
             "  return t.assertEq(actual, expected, label)", "end function", "", 'print "=== NAMESPACE NESTED ==="',
             'assertEq(geom.vec.add(2, 3), 5, "geom.vec.add")', 'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_ml,
                                    must_contain=["=== NAMESPACE NESTED ===", "geom.vec.add [OK]", "=== DONE ==="],
                                    timeout_compile_s=180, timeout_run_s=180, )


def test_compile_expected_fail(*, name: str, mlc_runner: Path, entry_ml: Path, must_contain_err: str,
                               timeout_compile_s: int = 120,
                               extra_args: Optional[List[str]] = None, ) -> TestResult:
    """Compile a snippet that is expected to fail and validate the error marker."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        exe = Path(td) / (entry_ml.stem + ".exe")
        cr = compile_native(mlc_runner, entry_ml, exe, timeout_s=timeout_compile_s,
                            extra_args=list(extra_args or []))
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))
        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)
        if must_contain_err not in out:
            return TestResult(name=name, status="FAIL",
                              details=f"compile failed, but error output did not contain expected marker: {must_contain_err!r}",
                              stdout=cr.stdout, stderr=cr.stderr, )
        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_import_cycle_allowed(*, name: str, mlc_runner: Path) -> TestResult:
    """A <-> B import cycles should load once and compile successfully."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        cyc_dir = td_path / "cyc"
        cyc_dir.mkdir(parents=True, exist_ok=True)

        a_ml = cyc_dir / "a.ml"
        b_ml = cyc_dir / "b.ml"
        main_ml = td_path / "main_cycle_ok.ml"

        a_ml.write_text("\n".join([
            "package cyc.a",
            "import cyc.b",
            "function a()",
            "  return 11",
            "end function",
        ]) + "\n", encoding="utf-8")

        b_ml.write_text("\n".join([
            "package cyc.b",
            "import cyc.a",
            "function b()",
            "  return 22",
            "end function",
        ]) + "\n", encoding="utf-8")

        main_ml.write_text("\n".join([
            "import cyc.a",
            "import std.assert as t",
            'print "=== IMPORT CYCLE OK ==="',
            't.assertEq(cyc.a.a(), 11, "cyc.a.a")',
            't.assertEq(cyc.b.b(), 22, "cyc.b.b")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_cycle_ok.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]",
                              stdout=rr.stdout, stderr=rr.stderr)
        if "=== IMPORT CYCLE OK ===" not in out or "=== DONE ===" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output markers",
                              stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_import_self_ignored(*, name: str, mlc_runner: Path) -> TestResult:
    """A module importing itself should be treated as a no-op by the loader."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        doom_dir = td_path / "doom"
        doom_dir.mkdir(parents=True, exist_ok=True)

        mod_ml = doom_dir / "doomdef.ml"
        mod_ml.write_text("\n".join([
            "package doom.doomdef",
            "import doom.doomdef",
            "function answer()",
            "  return 42",
            "end function",
        ]) + "\n", encoding="utf-8")

        main_ml = td_path / "main_self_import_ok.ml"
        main_ml.write_text("\n".join([
            "import doom.doomdef",
            "import std.assert as t",
            'print "=== SELF IMPORT OK ==="',
            't.assertEq(doom.doomdef.answer(), 42, "doom.doomdef.answer")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        exe = td_path / "main_self_import_ok.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if "[FAIL]" in out:
            return TestResult(name=name, status="FAIL", details="program printed at least one [FAIL]",
                              stdout=rr.stdout, stderr=rr.stderr)
        if "=== SELF IMPORT OK ===" not in out or "=== DONE ===" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output markers",
                              stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_module_init_order(*, name: str, mlc_runner: Path) -> TestResult:
    """Imported module initializers should run before dependent modules and before main()."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        mod_dir = td_path / "mod"
        mod_dir.mkdir(parents=True, exist_ok=True)

        b_ml = mod_dir / "b.ml"
        a_ml = mod_dir / "a.ml"
        main_ml = td_path / "main_modinit_order.ml"

        b_ml.write_text("\n".join([
            "package mod.b",
            "value = 10",
            "function getValue()",
            "  return value",
            "end function",
        ]) + "\n", encoding="utf-8")

        a_ml.write_text("\n".join([
            "package mod.a",
            "import mod.b",
            "value = mod.b.getValue() + 1",
            "function getValue()",
            "  return value",
            "end function",
        ]) + "\n", encoding="utf-8")

        main_ml.write_text("\n".join([
            "import mod.a",
            "import std.assert as t",
            'print "=== MODULE INIT ORDER ==="',
            't.assertEq(mod.b.getValue(), 10, "mod.b.getValue")',
            't.assertEq(mod.a.getValue(), 11, "mod.a.getValue")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=["=== MODULE INIT ORDER ===", "mod.b.getValue [OK]", "mod.a.getValue [OK]", "=== DONE ==="],
            timeout_compile_s=180,
            timeout_run_s=180,
        )



def test_module_init_once_in_cycle(*, name: str, mlc_runner: Path) -> TestResult:
    """Cyclic imports should still run each module initializer exactly once."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        cyc_dir = td_path / "cyc"
        cyc_dir.mkdir(parents=True, exist_ok=True)

        a_ml = cyc_dir / "a.ml"
        b_ml = cyc_dir / "b.ml"
        main_ml = td_path / "main_modinit_once_cycle.ml"

        a_ml.write_text("\n".join([
            "package cyc.a",
            "import cyc.b",
            "initCount = 0",
            "initCount = initCount + 1",
            "function getInitCount()",
            "  return initCount",
            "end function",
        ]) + "\n", encoding="utf-8")

        b_ml.write_text("\n".join([
            "package cyc.b",
            "import cyc.a",
            "initCount = 0",
            "initCount = initCount + 1",
            "function getInitCount()",
            "  return initCount",
            "end function",
        ]) + "\n", encoding="utf-8")

        main_ml.write_text("\n".join([
            "import cyc.a",
            "import std.assert as t",
            'print "=== MODULE INIT ONCE CYCLE ==="',
            't.assertEq(cyc.a.getInitCount(), 1, "cyc.a init once")',
            't.assertEq(cyc.b.getInitCount(), 1, "cyc.b init once")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=["=== MODULE INIT ONCE CYCLE ===", "cyc.a init once [OK]", "cyc.b init once [OK]", "=== DONE ==="],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_import_decl_only_violation(*, name: str, mlc_runner: Path, lib_bad: Path) -> TestResult:
    """Ensure 'declaration-only' imports cannot be used at runtime."""
    # Write a tiny main that imports lib_bad.ml (which contains a top-level print).
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "main_bad.ml"

        # Use absolute import path so it works no matter where the test is run from.
        lib_bad_abs = str(lib_bad.resolve()).replace("\\", "\\\\")  # keep Windows paths safe in string literal

        main_bad.write_text("\n".join([f'import "{lib_bad_abs}"', "print \"should not reach\"", ]) + "\n",
                            encoding="utf-8", )

        exe = td_path / "main_bad.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "Imported module must be declaration-only"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_call_arity_mismatch(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure calling a function with wrong arity produces a compile-time error."""
    # Ensure calling a user function with the wrong number of arguments is a compile-time error.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "arity_bad.ml"
        main_bad.write_text("\n".join(["function foo()", "  return 1", "end function", "", "print foo(1, 2)", ]) + "\n",
                            encoding="utf-8", )

        exe = td_path / "arity_bad.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "Function foo expects"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_enum_unknown_variant(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure referencing an unknown enum variant is rejected."""
    # Ensure referencing an unknown enum variant is a compile-time error.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "enum_unknown_variant.ml"
        main_bad.write_text("\n".join(["enum Color are", "  Red", "end enum", "", "print Color.Nope", ]) + "\n",
                            encoding="utf-8", )

        exe = td_path / "enum_unknown_variant.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        marker = "has no variant"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_enum_duplicate_variant(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure duplicate enum variants are rejected."""
    # Ensure duplicate enum variants are rejected at compile time.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "enum_duplicate_variant.ml"
        main_bad.write_text("\n".join(["enum Color are", "  Red", "  Red", "end enum", "", "print 1", ]) + "\n",
                            encoding="utf-8", )

        exe = td_path / "enum_duplicate_variant.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        marker = "duplicate variant"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)

        exe = td_path / "arity_bad.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "Function foo expects"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


# -----------------------------
# regression tests: const / value-enum / constexpr imports
# -----------------------------


def test_const_reassign_rejected(*, name: str, mlc_runner: Path) -> TestResult:
    """Assigning to a `const` binding must be a compile-time error."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "const_reassign.ml"
        ml_path.write_text(
            "\n".join(['print "=== CONST REASSIGN ==="', 'const a = 1', 'a = 2', 'print "SHOULD NOT REACH"', ]) + "\n",
            encoding="utf-8", )

        exe = td_path / "const_reassign.exe"
        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        marker = "Cannot assign to const"
        if marker not in out:
            return TestResult(name=name, status="FAIL",
                              details=f"compile failed, but error output did not contain expected marker: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_enum_autoinc_ignores_strings(*, name: str, mlc_runner: Path) -> TestResult:
    """Value-enum auto-fill should ignore explicit string literals for numeric sequencing."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "enum_autoinc_ignore_strings.ml"
        ml_path.write_text(
            "\n".join(
                [
                    # baseline: int -> string -> auto continues
                    'enum E are',
                    '  A = 1',
                    '  B = "x"',
                    '  C',
                    '  D',
                    'end enum',
                    '',
                    # leading string should NOT affect numeric start (still 0)
                    'enum EHead are',
                    '  A = "x"',
                    '  B',
                    '  C',
                    'end enum',
                    '',
                    # mid string should be ignored for numeric sequencing
                    'enum EMid are',
                    '  A',
                    '  B = "x"',
                    '  C',
                    '  D',
                    'end enum',
                    '',
                    # explicit int then string then auto continues from int
                    'enum EIntStr are',
                    '  A = 5',
                    '  B = "x"',
                    '  C',
                    'end enum',
                    '',
                    # prints (raw values, stable order)
                    'print E.A',
                    'print E.B',
                    'print E.C',
                    'print E.D',
                    'print EHead.A',
                    'print EHead.B',
                    'print EHead.C',
                    'print EMid.A',
                    'print EMid.B',
                    'print EMid.C',
                    'print EMid.D',
                    'print EIntStr.A',
                    'print EIntStr.B',
                    'print EIntStr.C',
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        exe = td_path / "enum_autoinc_ignore_strings.exe"
        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=120)
        if cr.returncode != 0:
            return TestResult(
                name=name,
                status="FAIL",
                details=f"compile failed (exit {cr.returncode})",
                stdout=cr.stdout,
                stderr=cr.stderr,
            )

        rr = run_exe(exe, timeout_s=120)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(
                name=name,
                status="FAIL",
                details=f"runtime failed (exit {rr.returncode})",
                stdout=rr.stdout,
                stderr=rr.stderr,
            )

        def _norm_line(s: str) -> str:
            s = s.strip()
            if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
                return s[1:-1]
            return s

        out = normalize_out(rr.stdout)
        lines = [_norm_line(ln) for ln in out.splitlines() if ln.strip()]

        expected = ["1", "x", "2", "3", "x", "0", "1", "0", "x", "1", "2", "5", "x", "6"]
        if len(lines) < len(expected):
            return TestResult(
                name=name,
                status="FAIL",
                details=f"expected at least {len(expected)} output lines",
                stdout=rr.stdout,
                stderr=rr.stderr,
            )

        got = lines[-len(expected):]
        if got != expected:
            return TestResult(
                name=name,
                status="FAIL",
                details=f"unexpected output lines: {got!r} (expected {expected!r})",
                stdout=rr.stdout,
                stderr=rr.stderr,
            )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_typequalified_instance_method_uses_this_rejected(*, name: str, mlc_runner: Path) -> TestResult:
    """Calling an instance method via StructName.method(...) must be rejected when the method uses `this`."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "typequalified_uses_this.ml"
        ml_path.write_text(
            "\n".join(
                [
                    "struct S",
                    "  x",
                    "  function inc()",
                    "    this.x = this.x + 1",
                    "    return this.x",
                    "  end function",
                    "",
                    "  static function run()",
                    "    // illegal: missing receiver, and method uses `this`",
                    "    return S.inc()",
                    "  end function",
                    "end struct",
                    "",
                    "function main(args)",
                    "  print S.run()",
                    "end function",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return test_compile_expected_fail(
            name=name,
            mlc_runner=mlc_runner,
            entry_ml=ml_path,
            must_contain_err="without receiver because it uses 'this'",
        )


def test_member_call_arity_error_message(*, name: str, mlc_runner: Path) -> TestResult:
    """Member-call arity mismatch should report got/expected in the error message."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "member_call_arity_diag.ml"
        ml_path.write_text(
            "\n".join(
                [
                    'print "=== CALL ARITY DIAG ==="',
                    "struct Holder",
                    "  f",
                    "end struct",
                    "",
                    "function add2(a, b)",
                    "  return a + b",
                    "end function",
                    "",
                    "h = Holder(add2)",
                    "// wrong: add2 expects 2 args",
                    "h.f(1)",
                    'print "SHOULD NOT REACH"',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return test_program_expect_exit(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=ml_path,
            expected_exit=1,
            must_contain=[
                "=== CALL ARITY DIAG ===",
                "Error occured: no=1100 message=Cannot call 'h.f' with 1 args (expected 2)",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )

def test_import_initializer_behavior(*, name: str, mlc_runner: Path, kind: str) -> TestResult:
    """Imported const initializers must stay constexpr; global initializers may run at runtime."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "lib_ce_bad.ml"
        if kind == "const":
            lib.write_text(
                "\n".join(["package ce.bad", "function foo()", "  return 1", "end function", "const A = foo()", ]) + "\n",
                encoding="utf-8",
            )
            marker = "Imported module const initializer must be constexpr"
        elif kind == "global":
            lib.write_text(
                "\n".join([
                    "package ce.bad",
                    "function foo()",
                    "  return 1",
                    "end function",
                    "x = foo()",
                    "function getX()",
                    "  return x",
                    "end function",
                ]) + "\n",
                encoding="utf-8",
            )
            marker = None
        else:
            return TestResult(name=name, status="FAIL", details=f"internal: unknown kind {kind!r}")

        main_ml = td_path / "main_ce_bad.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        if kind == "const":
            main_ml.write_text(
                "\n".join([f'import "{lib_abs}"', 'print "should not reach"', ]) + "\n",
                encoding="utf-8",
            )
        else:
            main_ml.write_text(
                "\n".join([f'import "{lib_abs}"', 'print ce.bad.getX()', ]) + "\n",
                encoding="utf-8",
            )

        exe = td_path / "main_ce_bad.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if kind == "const":
            if cr.returncode == 0:
                return TestResult(
                    name=name,
                    status="FAIL",
                    details="expected compile failure, but compile succeeded",
                    stdout=cr.stdout,
                    stderr=cr.stderr,
                )
            if marker not in out:
                return TestResult(
                    name=name,
                    status="FAIL",
                    details=f"compile failed, but error output did not contain expected marker: {marker!r}",
                    stdout=cr.stdout,
                    stderr=cr.stderr,
                )
            return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)

        if cr.returncode != 0:
            return TestResult(
                name=name,
                status="FAIL",
                details=f"compile failed (exit {cr.returncode})",
                stdout=cr.stdout,
                stderr=cr.stderr,
            )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_no_newlines_required(*, name: str, mlc_runner: Path) -> TestResult:
    """Block headers should not require physical newlines or ';'.

    This is a formatting feature: a complete program (including block bodies)
    should compile and run even when written as a single line.
    """
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        ml_path = td_path / "no_newlines_required.ml"

        # Intentionally a single-line program (no '\n' in the source).
        src = (
            'enum E are A = 1, B = "x", C end enum '
            'struct S a, b static function sum(x, y) return x + y end function end struct '
            'function main(args) '
            'x = 0; while x < 2 x = x + 1 end while '
            'if x == 2 then print "ok" else print "bad" end if '
            'print E.C; print S.sum(2, 3); print "no-newlines [OK]" '
            'end function'
        )
        ml_path.write_text(src, encoding="utf-8")

        exe = td_path / "no_newlines_required.exe"
        cr = compile_native(mlc_runner, ml_path, exe, timeout_s=120)
        if cr.returncode != 0:
            return TestResult(
                name=name,
                status="FAIL",
                details=f"compile failed (exit {cr.returncode})",
                stdout=cr.stdout,
                stderr=cr.stderr,
            )

        rr = run_exe(exe, timeout_s=120)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(
                name=name,
                status="FAIL",
                details=f"runtime failed (exit {rr.returncode})",
                stdout=rr.stdout,
                stderr=rr.stderr,
            )

        out = normalize_out(rr.stdout)
        # Strings may be printed with surrounding quotes; we only need markers.
        for must in ("ok", "2", "5", "no-newlines [OK]"):
            if must not in out:
                return TestResult(
                    name=name,
                    status="FAIL",
                    details=f"missing expected output marker: {must!r}",
                    stdout=rr.stdout,
                    stderr=rr.stderr,
                )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_import_constexpr_ok(*, name: str, mlc_runner: Path) -> TestResult:
    """Imported-module constexpr initializers should be accepted (const + globals + enum values)."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        lib = td_path / "lib_ce_ok.ml"
        lib.write_text("\n".join(
            ["package ce.ok", "const A = 1 + 2", "x = 0x10 + 1", "enum Flags are", "  Read = 1", "  Write = 2",
             "  All = 3", "end enum", ]) + "\n", encoding="utf-8", )

        main_ml = td_path / "main_ce_ok.ml"
        lib_abs = str(lib.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join(
            [f'import "{lib_abs}"', "import std.assert as t", "function assertEq(actual, expected, label)",
             "  return t.assertEq(actual, expected, label)", "end function", 'print "=== IMPORT CONSTEXPR OK ==="',
             'assertEq(ce.ok.A, 3, "ce.ok.A")', 'assertEq(ce.ok.x, 17, "ce.ok.x")',
             'assertEq(ce.ok.Flags.All, 3, "ce.ok.Flags.All")', 'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_ml,
                                    must_contain=["=== IMPORT CONSTEXPR OK ===", "=== DONE ==="], timeout_compile_s=180,
                                    timeout_run_s=180, )


def test_main_args_and_exitcode(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure main(args: string[]) can read args and return an exit code."""
    # Ensure main(args) is called after top-level code, args = argv[1..], and return value sets process exit code.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "main_args.ml"
        main_ml.write_text("\n".join(
            ['print "TOP"', "", "function main(args)", '  print "MAIN"', '  print "argc=" + len(args)',
             "  if len(args) > 0 then print args[0] end if", "  if len(args) > 1 then print args[1] end if",
             "  if len(args) > 2 then print args[2] end if", "  return 7", "end function", ]) + "\n",
                           encoding="utf-8", )

        exe = td_path / "main_args.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=120)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, exe_args=["a", "b c", "d"], timeout_s=120)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)

        # return code from main()
        if rr.returncode != 7:
            return TestResult(name=name, status="FAIL", details=f"expected exit code 7, got {rr.returncode}",
                              stdout=rr.stdout, stderr=rr.stderr)

        for marker in ["TOP", "MAIN", "argc=3", "a", "b c", "d"]:
            if marker not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected output marker: {marker!r}",
                                  stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_main_void_exit0(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure void main() returns exit code 0 by default."""
    # Ensure main(args) with no return exits with code 0.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "main_void.ml"
        main_ml.write_text("\n".join(["function main(args)", '  print "ok"', "end function", ]) + "\n",
                           encoding="utf-8", )

        exe = td_path / "main_void.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=120)
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, exe_args=[], timeout_s=120)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"expected exit code 0, got {rr.returncode}",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        if "ok" not in out:
            return TestResult(name=name, status="FAIL", details="missing expected output marker: 'ok'",
                              stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_main_bad_arity0(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure main() with unexpected params is rejected."""
    # main(args) expects exactly 1 parameter.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "main_arity0.ml"
        main_bad.write_text("\n".join(["function main()", "  return 0", "end function", ]) + "\n", encoding="utf-8", )

        exe = td_path / "main_arity0.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "main(args) expects exactly 1 parameter"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_main_bad_arity2(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure main with wrong arity is rejected."""
    # main(args) expects exactly 1 parameter.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "main_arity2.ml"
        main_bad.write_text("\n".join(["function main(a, b)", "  return 0", "end function", ]) + "\n",
                            encoding="utf-8", )

        exe = td_path / "main_arity2.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "main(args) expects exactly 1 parameter"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_main_in_namespace(*, name: str, mlc_runner: Path) -> TestResult:
    """Ensure main function resolution works with namespaces."""
    # main(args) must be top-level (not inside namespace).
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_bad = td_path / "main_in_ns.ml"
        main_bad.write_text("\n".join(
            ["namespace n", "  function main(args)", "    return 0", "  end function", "end namespace", ]) + "\n",
                            encoding="utf-8", )

        exe = td_path / "main_in_ns.exe"
        cr = compile_native(mlc_runner, main_bad, exe, timeout_s=120)
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr)

        marker = "main(args) must be declared at top-level"
        if marker not in out:
            return TestResult(name=name, status="FAIL", details=f"expected error marker not found: {marker!r}",
                              stdout=cr.stdout, stderr=cr.stderr)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_heap_cli_config_applied(*, name: str, mlc_runner: Path) -> TestResult:
    """Test case: test heap cli config applied."""
    # Ensure --heap-reserve/--heap-commit are parsed and applied to the runtime heap.
    reserve_arg = "48m"
    commit_arg = "24m"
    expected_reserve = 48 * 1024 * 1024
    expected_commit = 24 * 1024 * 1024

    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "heap_cfg.ml"
        main_ml.write_text("\n".join(["print heap_bytes_reserved()", "print heap_bytes_committed()", ]) + "\n",
                           encoding="utf-8", )

        exe = td_path / "heap_cfg.exe"
        cr = compile_native(mlc_runner, main_ml, exe,
                            extra_args=["--heap-reserve", reserve_arg, "--heap-commit", commit_arg], timeout_s=120, )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr, )

        rr = run_exe(exe, exe_args=[], timeout_s=120)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        nums = [int(x) for x in re.findall(r"\b\d+\b", out)]
        if len(nums) < 2:
            return TestResult(name=name, status="FAIL",
                              details=f"expected 2 integers in output (reserved, committed), got: {out!r}",
                              stdout=rr.stdout, stderr=rr.stderr, )

        reserved, committed = nums[0], nums[1]

        # reserve aligned up to 64KiB, commit aligned up to 4KiB
        if not (expected_reserve <= reserved <= expected_reserve + 0x10000):
            return TestResult(name=name, status="FAIL",
                              details=f"reserved bytes not in expected range: got {reserved}, expected ~{expected_reserve}",
                              stdout=rr.stdout, stderr=rr.stderr, )
        if not (expected_commit <= committed <= expected_commit + 0x1000):
            return TestResult(name=name, status="FAIL",
                              details=f"committed bytes not in expected range: got {committed}, expected ~{expected_commit}",
                              stdout=rr.stdout, stderr=rr.stderr, )

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_heap_cli_invalid_size(*, name: str, mlc_runner: Path) -> TestResult:
    """Test case: test heap cli invalid size."""
    # Ensure invalid size strings are rejected by the CLI parser.
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "heap_bad.ml"
        main_ml.write_text("print 1\n", encoding="utf-8")
        exe = td_path / "heap_bad.exe"

        cr = compile_native(mlc_runner, main_ml, exe, extra_args=["--heap-reserve", "1z"], timeout_s=120, )
        out = normalize_out((cr.stdout or "") + "\n" + (cr.stderr or ""))

        if cr.returncode == 0:
            return TestResult(name=name, status="FAIL", details="expected compile failure, but compile succeeded",
                              stdout=cr.stdout, stderr=cr.stderr, )

        if ("invalid size" not in out) and ("invalid size suffix" not in out):
            return TestResult(name=name, status="FAIL", details="expected invalid size error marker not found",
                              stdout=cr.stdout, stderr=cr.stderr, )

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr=cr.stderr)


def test_ns_struct_optional(*, name: str, mlc_runner: Path, geom_ml: Optional[Path],
                            testlib_ml: Optional[Path]) -> TestResult:
    """Test case: test ns struct optional."""
    if geom_ml is None or testlib_ml is None:
        return TestResult(name=name, status="SKIP", details="geom.ml or testlib.ml not found")

    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_geom = td_path / "main_geom.ml"

        geom_abs = str(geom_ml.resolve()).replace("\\", "\\\\")
        testlib_abs = str(testlib_ml.resolve()).replace("\\", "\\\\")

        main_geom.write_text("\n".join(
            [f'import "{testlib_abs}"', f'import "{geom_abs}"', 'print "=== NS/IMPORT STRUCT ==="',
             'p = geom.Point(1, 2)', 'assertEq(p.x, 1, "geom.Point.x")', 'assertEq(p.y, 2, "geom.Point.y")',
             'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        # Reuse the generic checker
        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_geom,
                                    must_contain=["=== NS/IMPORT STRUCT ===", "=== DONE ===", "geom.Point.x [OK]",
                                                  "geom.Point.y [OK]"], timeout_compile_s=120, timeout_run_s=120, )


def test_extern_namespaced(*, name: str, mlc_runner: Path) -> TestResult:
    """Verify externs work with namespace qualification and import-as aliasing."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)

        winapi_ml = td_path / "winapi.ml"
        main_ml = td_path / "extern_ns.ml"

        # Module providing an extern via a package name (for import-as aliasing).
        winapi_ml.write_text(
            "\n".join(["package winapi", 'extern function GetTickCount() from "KERNEL32.DLL" returns u32', ]) + "\n",
            encoding="utf-8", )

        winapi_abs = str(winapi_ml.resolve()).replace("\\", "\\\\")
        main_ml.write_text("\n".join([f'import "{winapi_abs}" as w', "", 'function ok(cond, label)', '  if cond then',
                                      '    print label + " [OK]"', '  else', '    print label + " [FAIL]"', '  end if',
                                      'end function', "", 'print "=== EXTERN NAMESPACED ==="', "namespace win32",
                                      '  extern function GetCurrentProcessId() from "kernel32.dll" returns u32',
                                      "end namespace", "", "pid = win32.GetCurrentProcessId()",
                                      'ok(pid > 0, "win32.GetCurrentProcessId > 0")', "", "a = w.GetTickCount()",
                                      "b = w.GetTickCount()", 'ok(b >= a, "w.GetTickCount monotonic")',
                                      'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_ml,
                                    must_contain=["=== EXTERN NAMESPACED ===", "win32.GetCurrentProcessId > 0 [OK]",
                                                  "w.GetTickCount monotonic [OK]", "=== DONE ===", ],
                                    timeout_compile_s=120, timeout_run_s=120, )


def test_extern_value_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime smoke test: extern stubs are first-class values (store/pass/return/call + survive GC)."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "extern_value_runtime.ml"

        main_ml.write_text("\n".join(
            ['extern function GetTickCount() from "KERNEL32.DLL" returns u32', '', 'function ok(cond, label)',
             '  if cond then', '    print label + " [OK]"', '  else', '    print label + " [FAIL]"', '  end if',
             'end function', '', 'function call0(f)', '  return f()', 'end function', '', 'function make(f)',
             '  return f', 'end function', '', 'struct Box', '  fn', 'end struct', '',
             'print "=== EXTERN VALUE RUNTIME ==="', '', '// capture extern as value', 'f = GetTickCount', 'a = f()',
             'b = f()', 'ok(b >= a, "direct value call")', '', '// store in array and call via index-expression callee',
             'arr = [f]', 'c = arr[0]()', 'd = arr[0]()', 'ok(d >= c, "array element call")', '',
             '// store in struct field (note: bx.fn() is parsed as namespace call; use temp)', 'bx = Box(f)',
             'h = bx.fn', 'e = h()', 'ok(e >= a, "struct field call")', '',
             '// pass as argument / return from function', 'ok(call0(f) >= a, "passed as arg")', 'g = make(f)',
             'ok(g() >= a, "returned value")', '',
             '// allocate many ephemeral objects and run GC repeatedly, then call again', 'for i = 0 to 20000',
             '  tmp = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" + i', '  tmp2 = [tmp, i, [i, tmp]]',
             '  if (i % 200) == 0 then', '    gc_collect()', '  end if', 'end for', 'gc_collect()',
             'ok(arr[0]() >= a, "after gc_collect")', '', 'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_ml,
                                    must_contain=["=== EXTERN VALUE RUNTIME ===", "direct value call [OK]",
                                                  "array element call [OK]", "struct field call [OK]",
                                                  "passed as arg [OK]", "returned value [OK]", "after gc_collect [OK]",
                                                  "=== DONE ===", ], timeout_compile_s=180, timeout_run_s=180, )


def test_extern_out_value_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: first-class extern values keep the full declared ABI arity."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "extern_out_value_runtime.ml"

        main_ml.write_text("\n".join(
            ['import std.assert as t', '',
             # MulDiv really takes 3 scalar ints; marking the last parameter as `out`
             # exercises the callable-object arity metadata without depending on future
             # out-parameter lowering.
             'extern function MulDiv(a as int, b as int, out c as int) from "kernel32.dll" returns int', '',
             'print "=== EXTERN OUT VALUE RUNTIME ==="',
             't.assertEq(MulDiv(6, 7, 3), 14, "direct out-annotated call")', 'f = MulDiv',
             't.assertEq(f(6, 7, 3), 14, "extern value keeps full arity")', 'print "=== DONE ==="', ]) + "\n",
                           encoding="utf-8", )

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== EXTERN OUT VALUE RUNTIME ===",
                "direct out-annotated call [OK]",
                "extern value keeps full arity [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_array_initializer_builtin(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime test: array(size[, fill]) supports void/default and custom fill initialization."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "array_initializer_builtin.ml"

        main_ml.write_text("\n".join([
            'function ok(cond, label)',
            '  if cond then',
            '    print label + " [OK]"',
            '  else',
            '    print label + " [FAIL]"',
            '  end if',
            'end function',
            '',
            'function mk(n, v)',
            '  return array(n, v)',
            'end function',
            '',
            'print "=== ARRAY INIT BUILTIN ==="',
            '',
            'a = array(4)',
            'ok(len(a) == 4, "array(size): len")',
            'ok(typeName(a[0]) == "void", "array(size): fill first void")',
            'ok(typeName(a[3]) == "void", "array(size): fill last void")',
            '',
            'b = array(5, 7)',
            'ok(len(b) == 5, "array(size,fill): len")',
            'ok(b[0] == 7, "array(size,fill): first")',
            'ok(b[4] == 7, "array(size,fill): last")',
            '',
            'c = array(3, "x")',
            'ok(c[1] == "x", "array(fill string)")',
            '',
            'd = [1, 2]',
            'e = array(2, d)',
            'ok(len(e[0]) == 2, "array(fill object): elem0 len")',
            'e[0][0] = 9',
            'ok(e[1][0] == 9, "array(fill object): shared value")',
            '',
            'f = mk(3, 11)',
            'ok(f[2] == 11, "array() inside function")',
            '',
            'n1 = try(array(-1))',
            'ok(typeof(n1) == "error", "array(size): negative -> error")',
            'ok(n1.code == 1307, "array(size): negative error code")',
            '',
            'n2 = try(array("4"))',
            'ok(typeof(n2) == "error", "array(size): non-int -> error")',
            'ok(n2.code == 1307, "array(size): non-int error code")',
            '',
            'n3 = try(array(2147483648))',
            'ok(typeof(n3) == "error", "array(size): too large -> error")',
            'ok(n3.code == 1307, "array(size): too large error code")',
            '',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== ARRAY INIT BUILTIN ===",
                "array(size): len [OK]",
                "array(size): fill first void [OK]",
                "array(size): fill last void [OK]",
                "array(size,fill): len [OK]",
                "array(size,fill): first [OK]",
                "array(size,fill): last [OK]",
                "array(fill string) [OK]",
                "array(fill object): elem0 len [OK]",
                "array(fill object): shared value [OK]",
                "array() inside function [OK]",
                "array(size): negative -> error [OK]",
                "array(size): negative error code [OK]",
                "array(size): non-int -> error [OK]",
                "array(size): non-int error code [OK]",
                "array(size): too large -> error [OK]",
                "array(size): too large error code [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_callable_values_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime smoke test: first-class callables for user functions, struct ctors, and selected builtins, incl. GC."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "callable_values_runtime.ml"

        main_ml.write_text("\n".join(
            ['function ok(cond, label)', '  if cond then', '    print label + " [OK]"', '  else',
             '    print label + " [FAIL]"', '  end if', 'end function', '', 'function add1(x)', '  return x + 1',
             'end function', '', 'function apply1(f, x)', '  return f(x)', 'end function', '', 'function ident(x)',
             '  return x', 'end function', '', 'struct Pair', '  a', '  b', 'end struct', '',
             'print "=== CALLABLE VALUES RUNTIME ==="', '', '// user function as value', 'f = add1',
             'ok(f(41) == 42, "user fn direct value call")', 'arr = [f]',
             'ok(arr[0](5) == 6, "user fn array element call")', 'ok(apply1(f, 9) == 10, "user fn passed as arg")',
             'g = ident(f)', 'ok(g(7) == 8, "user fn returned value")', '', '// struct constructor as value',
             'ctor = Pair', 'p = ctor(1, 2)', 'ok(p.a == 1, "struct ctor via value (a)")',
             'ok(p.b == 2, "struct ctor via value (b)")', 'arrc = [ctor]', 'q = arrc[0](3, 4)',
             'ok(q.a == 3, "struct ctor array call")', '', '// builtin as value', 'l = len',
             'ok(l([1,2,3]) == 3, "builtin len via value (array)")',
             'ok(l("abc") == 3, "builtin len via value (string)")', 'arrl = [l]',
             'ok(arrl[0]([0,1,2,3]) == 4, "builtin len in array")', '',
             '// GC stress: allocate many temporaries, collect, and re-call values', 'for i = 0 to 20000',
             '  tmp = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" + i', '  tmp2 = [tmp, i, [i, tmp]]',
             '  if (i % 200) == 0 then', '    gc_collect()', '  end if', 'end for', 'gc_collect()',
             'ok(arr[0](41) == 42, "user fn after gc_collect")', 't = arrc[0](7, 8)',
             'ok(t.a == 7, "struct ctor after gc_collect")', 'ok(arrl[0]("abcd") == 4, "builtin len after gc_collect")',
             '', 'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(name=name, mlc_runner=mlc_runner, ml_path=main_ml,
                                    must_contain=["=== CALLABLE VALUES RUNTIME ===", "user fn direct value call [OK]",
                                                  "user fn array element call [OK]", "user fn passed as arg [OK]",
                                                  "user fn returned value [OK]", "struct ctor via value (a) [OK]",
                                                  "struct ctor via value (b) [OK]", "struct ctor array call [OK]",
                                                  "builtin len via value (array) [OK]",
                                                  "builtin len via value (string) [OK]", "builtin len in array [OK]",
                                                  "user fn after gc_collect [OK]", "struct ctor after gc_collect [OK]",
                                                  "builtin len after gc_collect [OK]", "=== DONE ===", ],
                                    timeout_compile_s=180, timeout_run_s=180, )


def test_nested_closure_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime test: nested closures, env hops, and cached tiny strings behave across GC."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "nested_closure_runtime.ml"

        main_ml.write_text("\n".join(
            ['function ok(cond, label)', '  if cond then', '    print label + " [OK]"', '  else',
             '    print label + " [FAIL]"', '  end if', 'end function', '',
             'function makeCounter(seed)',
             '  n = seed',
             '  function step()',
             '    n = n + 1',
             '    return n',
             '  end function',
             '  return step',
             'end function',
             '',
             'function makeAdder(base)',
             '  function mid(delta)',
             '    function inner(z)',
             '      return base + delta + z',
             '    end function',
             '    return inner',
             '  end function',
             '  return mid',
             'end function',
             '',
             'function makePlain()',
             '  function plus1(x)',
             '    return x + 1',
             '  end function',
             '  return plus1',
             'end function',
             '',
             'print "=== NESTED CLOSURE RUNTIME ==="',
             'ctr = makeCounter(10)',
             'ok(ctr() == 11, "counter first call")',
             'ok(ctr() == 12, "counter second call")',
             '',
             'mid = makeAdder(100)',
             'inner = mid(7)',
             'ok(inner(5) == 112, "closure captures parent + local")',
             '',
             'plain = makePlain()',
             'ok(plain(41) == 42, "non-capturing nested fn")',
             '',
             's = "AZ"',
             'ok(s[0] == "A", "string index cached char")',
             'acc = ""',
             'for each ch in s',
             '  acc = acc + ch',
             'end for',
             'ok(acc == "AZ", "string foreach cached chars")',
             '',
             'for i = 0 to 20000',
             '  tmp = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" + i',
             '  tmp2 = [tmp, i, [i, tmp]]',
             '  if (i % 200) == 0 then',
             '    gc_collect()',
             '  end if',
             'end for',
             'gc_collect()',
             'ok(ctr() == 13, "counter after gc_collect")',
             'ok(inner(6) == 113, "closure after gc_collect")',
             'ok(plain(99) == 100, "plain fn after gc_collect")',
             'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== NESTED CLOSURE RUNTIME ===",
                "counter first call [OK]",
                "counter second call [OK]",
                "closure captures parent + local [OK]",
                "non-capturing nested fn [OK]",
                "string index cached char [OK]",
                "string foreach cached chars [OK]",
                "counter after gc_collect [OK]",
                "closure after gc_collect [OK]",
                "plain fn after gc_collect [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_foreach_reentrant_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: foreach loop state must stay isolated per activation."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "foreach_reentrant_runtime.ml"

        main_ml.write_text("\n".join(
            ['import std.assert as t', '',
             'function sumTree(n)', '  total = 0', '  for each x in [1, 2, 3]', '    total = total + x',
             '    if n > 0 and x == 1 then', '      total = total + sumTree(n - 1)', '    end if', '  end for',
             '  return total', 'end function', '',
             'print "=== FOREACH REENTRANT ==="',
             't.assertEq(sumTree(1), 12, "foreach recursion keeps state isolated")', 'print "=== DONE ==="', ]) + "\n",
                           encoding="utf-8", )

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== FOREACH REENTRANT ===",
                "foreach recursion keeps state isolated [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_foreach_gc_root_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: foreach must keep temporary iterables alive across GC."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "foreach_gc_root_runtime.ml"

        main_ml.write_text("\n".join(
            ['import std.assert as t', '',
             'print "=== FOREACH GC ROOT ==="', 'gc_set_limit(65536)', 'sum = 0', 'for each x in [1, 2, 3, 4]',
             '  tmp = array(2000, 123)', '  gc_collect()', '  sum = sum + x', 'end for',
             't.assertEq(sum, 10, "foreach keeps iterable alive across gc")', 'print "=== DONE ==="', ]) + "\n",
                           encoding="utf-8", )

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== FOREACH GC ROOT ===",
                "foreach keeps iterable alive across gc [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_for_reentrant_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: for-loop end/step state must stay isolated per activation."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "for_reentrant_runtime.ml"

        main_ml.write_text("\n".join(
            ['import std.assert as t', '',
             'function sumTree(n)', '  total = 0', '  for i = 1 to n + 2', '    total = total + i',
             '    if n > 0 and i == 1 then', '      total = total + sumTree(n - 1)', '    end if', '  end for',
             '  return total', 'end function', '',
             'print "=== FOR REENTRANT ==="',
             't.assertEq(sumTree(1), 9, "for recursion keeps activation-local end/step state")',
             'print "=== DONE ==="', ]) + "\n",
                           encoding="utf-8", )

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== FOR REENTRANT ===",
                "for recursion keeps activation-local end/step state [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_codegen_plus_minus_one_fastpaths(*, name: str, mlc_runner: Path) -> TestResult:
    """Codegen regression: tagged-int +/-1 should use the immediate fast path in user code."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "plus_minus_one_fastpaths.ml"
        exe = td_path / "plus_minus_one_fastpaths.exe"
        asm_path = td_path / "plus_minus_one_fastpaths.asm"

        main_ml.write_text("\n".join([
            'function main(args)',
            '  x = 41',
            '  print(x + 1)',
            '  print(x - 1)',
            'end function',
        ]) + "\n", encoding="utf-8")

        cr = compile_native(
            mlc_runner,
            main_ml,
            exe,
            timeout_s=180,
            extra_args=['--asm', '--asm-out', str(asm_path)],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout).strip().splitlines()
        if out[:2] != ['42', '40']:
            return TestResult(name=name, status="FAIL", details="unexpected runtime output for +/-1 fastpath probe",
                              stdout=rr.stdout, stderr=rr.stderr)

        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing",
                              stdout=cr.stdout, stderr=cr.stderr)

        asm_lines = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace")).splitlines()
        start = None
        end = len(asm_lines)
        for i, line in enumerate(asm_lines):
            if line.lstrip().startswith("fn_user_main:"):
                start = i
                break
        if start is None:
            return TestResult(name=name, status="FAIL", details="fn_user_main not found in generated .asm listing")
        for i in range(start + 1, len(asm_lines)):
            stripped = asm_lines[i].lstrip()
            if stripped.startswith("fn_") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*:", stripped):
                end = i
                break

        main_asm = "\n".join(asm_lines[start:end])
        required = ["; add_r64_imm(rax, 8)", "; sub_r64_imm(rax, 8)"]
        for marker in required:
            if marker not in main_asm:
                return TestResult(name=name, status="FAIL",
                                  details=f"missing optimized +/-1 codegen marker in fn_user_main: {marker}",
                                  stdout=rr.stdout, stderr=main_asm)

        forbidden = ["; add_r64_r64(rax, r11)", "; sub_rax_r11()"]
        for marker in forbidden:
            if marker in main_asm:
                return TestResult(name=name, status="FAIL",
                                  details=f"unexpected generic int arithmetic remained in fn_user_main: {marker}",
                                  stdout=rr.stdout, stderr=main_asm)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr="")




def test_nested_call_in_binary_expr_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: nested helper calls inside binary expressions keep operand values stable."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "nested_call_in_binary_expr_runtime.ml"

        main_ml.write_text("\n".join([
            'import std.assert as t',
            '',
            'function byte_to_hex(v)',
            '  digits = "0123456789abcdef"',
            '  hi = (v >> 4) & 15',
            '  lo = v & 15',
            '  return digits[hi] + digits[lo]',
            'end function',
            '',
            'print "=== NESTED CALL IN BINARY EXPR ==="',
            'k = [0, 1, 2, 3]',
            'acc = ""',
            'i = 0',
            'while i < len(k)',
            '  acc = acc + byte_to_hex(k[i])',
            '  i = i + 1',
            'end while',
            't.assertEq(acc, "00010203", "nested helper call in + expression")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== NESTED CALL IN BINARY EXPR ===",
                "nested helper call in + expression [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_codegen_small_const_for_unroll(*, name: str, mlc_runner: Path) -> TestResult:
    """Codegen regression: tiny constant-trip for-loops should be unrolled."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = mlc_runner.parent / "tests" / "for_unroll_budget.ml"
        exe = td_path / "for_unroll_small_const.exe"
        asm_path = td_path / "for_unroll_small_const.asm"

        if not main_ml.exists():
            return TestResult(name=name, status="FAIL", details=f"missing fixture: {main_ml}")

        cr = compile_native(
            mlc_runner,
            main_ml,
            exe,
            timeout_s=180,
            extra_args=['--asm', '--asm-out', str(asm_path)],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout).strip().splitlines()
        if out[:3] != ['10', '6', '2']:
            return TestResult(name=name, status="FAIL",
                              details="unexpected runtime output for small const for-unroll probe",
                              stdout=rr.stdout, stderr=rr.stderr)

        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing",
                              stdout=cr.stdout, stderr=cr.stderr)

        asm_lines = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace")).splitlines()
        start = None
        end = len(asm_lines)
        for i, line in enumerate(asm_lines):
            if line.lstrip().startswith("fn_user_main:"):
                start = i
                break
        if start is None:
            return TestResult(name=name, status="FAIL", details="fn_user_main not found in generated .asm listing")
        for i in range(start + 1, len(asm_lines)):
            stripped = asm_lines[i].lstrip()
            if stripped.startswith("fn_") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*:", stripped):
                end = i
                break

        main_asm = "\n".join(asm_lines[start:end])
        forbidden = ["for_top_", "for_cont_", "for_end_", "__for_end_", "__for_step_"]
        for marker in forbidden:
            if marker in main_asm:
                return TestResult(name=name, status="FAIL",
                                  details=f"small constant for-loop was not fully unrolled: found {marker!r} in fn_user_main",
                                  stdout=rr.stdout, stderr=main_asm)

        # The shared statement/expression budget must keep a structurally large
        # body as a real loop. This guards Python/self-host code-size parity and
        # prevents tiny-trip loops with large TLS-style conditions from being
        # duplicated several times.
        budget_start = None
        budget_end = len(asm_lines)
        for i, line in enumerate(asm_lines):
            if line.lstrip().startswith("fn_user_budgetedLoop:"):
                budget_start = i
                break
        if budget_start is None:
            return TestResult(name=name, status="FAIL", details="fn_user_budgetedLoop not found in generated .asm listing")
        for i in range(budget_start + 1, len(asm_lines)):
            stripped = asm_lines[i].lstrip()
            if stripped.startswith("fn_") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*:", stripped):
                budget_end = i
                break
        budget_asm = "\n".join(asm_lines[budget_start:budget_end])
        if "for_top_" not in budget_asm or "for_end_" not in budget_asm:
            return TestResult(name=name, status="FAIL",
                              details="complex tiny-trip for-loop exceeded the unroll budget but was still duplicated",
                              stdout=rr.stdout, stderr=budget_asm)

        for function, should_unroll in [('nestedCondition', False), ('literalBudget', True)]:
            match = re.search(rf'(?ms)^fn_user_{function}:.*?(?=^fn_[A-Za-z_].*?:|\Z)',
                              '\n'.join(line.lstrip() for line in asm_lines))
            if match is None or (('for_top_' not in match.group()) != should_unroll):
                return TestResult(name=name, status="FAIL",
                                  details=f"incorrect expression-node unroll budget in {function}",
                                  stdout=rr.stdout, stderr=match.group() if match else "missing function")

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr="")


def test_codegen_optimization_bundle(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime and listing regressions for the cross-compiler optimization bundle."""
    src = mlc_runner.parent / "tests" / "codegen_optimizations.ml"
    if not src.exists():
        return TestResult(name=name, status="FAIL", details=f"missing fixture: {src}")

    with tempfile.TemporaryDirectory(prefix="mltests_codegen_opt_") as td:
        td_path = Path(td)
        exe = td_path / "codegen_optimizations.exe"
        asm_path = td_path / "codegen_optimizations.asm"
        cr = compile_native(mlc_runner, src, exe, timeout_s=180,
                            extra_args=['--asm', '--asm-out', str(asm_path)])
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        runtime_out = normalize_out(rr.stdout)
        if rr.returncode != 0 or "[OK] codegen optimizations" not in runtime_out or "[FAIL]" in runtime_out:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)
        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing")

        listing = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace"))

        user_offsets = [int(value, 16) for value in re.findall(
            r"(?m)^fn_user_[^:\r\n]+: ; off=0x([0-9A-Fa-f]+)\b", listing)]
        if not user_offsets or any((offset & 0x0F) != 0 for offset in user_offsets):
            return TestResult(name=name, status="FAIL",
                              details="generated user functions are not 16-byte aligned")

        # A closed program without Thread must not pay the native-thread tax.
        # Keep this structural check next to the runtime optimization fixture so
        # per-statement cancellation, GC polling or allocator locking cannot
        # silently regress single-threaded generated code again.
        for marker in (
            "thread_cancel_done_",
            "gc_poll_done_",
            "dbg_worker_",
            "dbg_line_worker_",
            "gc_context_loop_",
            "fn_heap_enter:",
            "fn_heap_leave:",
            "fn_gc_native_enter:",
            "fn_gc_native_leave:",
            "fn_gc_safepoint:",
        ):
            if marker in listing:
                return TestResult(name=name, status="FAIL",
                                  details=f"thread-free program retained generated-code overhead: {marker}")
        alloc_start = listing.find("fn_alloc:")
        alloc_end = listing.find("\nfn_", alloc_start + len("fn_alloc:"))
        alloc_block = "" if alloc_start < 0 else listing[alloc_start:(None if alloc_end < 0 else alloc_end)]
        if not alloc_block or "call fn_heap_enter" in alloc_block or "call fn_heap_leave" in alloc_block:
            return TestResult(name=name, status="FAIL",
                              details="thread-free allocator retained heap synchronization")

        def function_block(fn_name: str) -> str:
            marker = f"fn_user_{fn_name}:"
            start = listing.find(marker)
            if start < 0:
                return ""
            end = listing.find("\nfn_user_", start + len(marker))
            return listing[start:] if end < 0 else listing[start:end]

        # Inlining remains active, but every inline function must retain a
        # callable fallback body. Source-level body pruning can miss imported
        # aliases, data relocations and late post-budget fallbacks.
        for fn_name in ("pruned_add", "kept_add", "budget_add", "loop_inline"):
            if not function_block(fn_name):
                return TestResult(name=name, status="FAIL",
                                  details=f"safe inline fallback body fn_user_{fn_name} is missing")

        leaf_asm = function_block("leaf_frame")
        if not leaf_asm or "gcclr_loop_" not in leaf_asm:
            return TestResult(name=name, status="FAIL",
                              details="hidden inline call arity did not expand the caller root frame")

        loop_asm = function_block("const_loop")
        if (not loop_asm or "for_top_" not in loop_asm
                or "__for_end_" in loop_asm or "__for_step_" in loop_asm):
            return TestResult(name=name, status="FAIL",
                              details="constant-bound loop retained dynamic end/step state")

        flow_asm = function_block("extended_type_flow")
        flow_markers = (
            "numeric_float_fast_",
            "bool_condition_fast_",
            "struct_member_fast_",
            "struct_setmember_fast_",
            "loop_invariant_base_array_",
            "loop_invariant_base_bytes_",
            "idx_fast_array_",
            "idx_fast_bytes_",
            "idx_fast_bounds_elided_",
            "seti_fast_bytes_",
            "seti_fast_bounds_elided_",
        )
        missing_flow = [marker for marker in flow_markers if marker not in flow_asm]
        if not flow_asm or missing_flow:
            return TestResult(name=name, status="FAIL",
                              details="extended type-flow/BCE lowering is missing: " + ", ".join(missing_flow))
        if "idx_fast_oob_" in flow_asm or "seti_fast_oob_" in flow_asm:
            return TestResult(name=name, status="FAIL",
                              details="proven fixed-length loop retained bounds checks")

        single_use_asm = function_block("single_use_dynamic_loop")
        if not single_use_asm or "for_slow_top_" in single_use_asm:
            return TestResult(name=name, status="FAIL",
                              details="single-use dynamic loop was versioned")
        multi_use_asm = function_block("multi_use_dynamic_loop")
        if not multi_use_asm or "for_slow_top_" not in multi_use_asm:
            return TestResult(name=name, status="FAIL",
                              details="multi-use dynamic loop was not versioned")

        for loop_name in ("elif_index_loop", "byte_elif_index_loop", "case_value_index_loop",
                          "case_lower_index_loop", "case_upper_index_loop", "nested_index_loop"):
            loop_asm = function_block(loop_name)
            if not loop_asm or "for_slow_top_" not in loop_asm:
                return TestResult(name=name, status="FAIL",
                                  details="conditional indexed uses were missed: " + loop_name)
        rebound_asm = function_block("rebound_index_loop")
        if not rebound_asm or "for_slow_top_" in rebound_asm:
            return TestResult(name=name, status="FAIL",
                              details="rebound container was incorrectly versioned")

        negative_index_asm = function_block("fixed_negative_index")
        if ("idx_fast_array_" not in negative_index_asm
                or "idx_fast_nonnegative_" not in negative_index_asm
                or "idx_fast_oob_" not in negative_index_asm):
            return TestResult(name=name, status="FAIL",
                              details="negative fixed index incorrectly elided normalization/bounds checks")

        method_asm = function_block("known_method_calls")
        if (not method_asm or "call fn_user_MethodPoint.scaled" not in method_asm
                or "call fn_user_MethodPoint.bumped" in method_asm
                or "mcall_ic_" in method_asm):
            return TestResult(name=name, status="FAIL",
                              details="known struct method call retained dynamic dispatch or missed inline/direct lowering")

        wide_method_asm = function_block("known_wide_method_call")
        if (not wide_method_asm or "call fn_user_WideMethodPoint.consume" not in wide_method_asm
                or "mcall_ic_" in wide_method_asm):
            return TestResult(name=name, status="FAIL",
                              details="wide known method call retained dynamic dispatch or lost its direct target")

        invalid_bytes_asm = function_block("invalid_bytes_index")
        if not invalid_bytes_asm or "idx_fast_bytes_checked_" not in invalid_bytes_asm:
            return TestResult(name=name, status="FAIL",
                              details="fallible bytes construction missed its guarded specialized index path")

        checked_bytes_asm = function_block("checked_bytes_roundtrip")
        if (not checked_bytes_asm or "idx_fast_bytes_checked_" not in checked_bytes_asm
                or "seti_fast_bytes_checked_" not in checked_bytes_asm
                or "idx_fast_bad_target_" not in checked_bytes_asm
                or "seti_fast_bad_target_" not in checked_bytes_asm):
            return TestResult(name=name, status="FAIL",
                              details="checked bytes reads/writes lost their runtime target guards")

        context_enum_asm = function_block("tests.codegen_context_values.enumValueFlow")
        if not context_enum_asm or "eq_lhs_not_bytes_" in context_enum_asm:
            return TestResult(name=name, status="FAIL",
                              details="package enum constants missed function-context integer flow")

        strength_asm = function_block("constant_strength_reduction")
        if not strength_asm or "idiv r11" in strength_asm or "imul rax" in strength_asm or ", cl" in strength_asm:
            return TestResult(name=name, status="FAIL",
                              details="constant integer multiply/modulo/shift retained expensive generic instructions")

        promoted_asm = function_block("int_flow")
        if not promoted_asm or "movq_r64_xmm(rax, xmm6)" not in promoted_asm:
            return TestResult(name=name, status="FAIL",
                              details="hot primitive loop local was not promoted to an ABI-preserved register")

        promoted_call_asm = function_block("promoted_across_user_call")
        if (not promoted_call_asm or "call fn_user_promoted_leaf" not in promoted_call_asm
                or "movdqu_membase_disp_xmm(rsp" not in promoted_call_asm
                or "movdqu_xmm_membase_disp(xmm6, rsp" not in promoted_call_asm):
            return TestResult(name=name, status="FAIL",
                              details="promoted local ABI save/restore was not retained across a user call")

        small_src = mlc_runner.parent / "tests" / "root_frame_small.ml"
        small_exe = td_path / "root_frame_small.exe"
        small_asm_path = td_path / "root_frame_small.asm"
        small_cr = compile_native(mlc_runner, small_src, small_exe, timeout_s=180,
                                  extra_args=['--asm', '--asm-out', str(small_asm_path)])
        if small_cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details="small root-frame compile failed",
                              stdout=small_cr.stdout, stderr=small_cr.stderr)
        small_rr = run_exe(small_exe, timeout_s=180)
        if small_rr.returncode != 0 or not small_asm_path.exists():
            return TestResult(name=name, status="FAIL", details="small root-frame regression program failed",
                              stdout=small_rr.stdout, stderr=small_rr.stderr)
        small_listing = normalize_out(small_asm_path.read_text(encoding="utf-8", errors="replace"))
        small_start = small_listing.find("fn_user_leaf_frame:")
        small_end = small_listing.find("\nfn_user_", small_start + 1)
        small_leaf = "" if small_start < 0 else small_listing[small_start:(None if small_end < 0 else small_end)]
        if not small_leaf or "gcclr_loop_" in small_leaf:
            return TestResult(name=name, status="FAIL",
                              details="tiny root frame did not use the straight-line prologue")

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr="")


def test_tlab_shared_heap_codegen(*, name: str, mlc_runner: Path, ml_path: Path) -> TestResult:
    """Exercise TLAB runtime semantics and verify the lock-free allocator shape."""
    with tempfile.TemporaryDirectory(prefix="mltests_tlab_") as td:
        td_path = Path(td)
        exe = td_path / "tlab_shared_heap.exe"
        asm_path = td_path / "tlab_shared_heap.asm"
        cr = compile_native(
            mlc_runner, ml_path, exe, timeout_s=180,
            extra_args=['--asm', '--asm-out', str(asm_path)],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        marker = "[OK] TLAB shared-heap allocation, refill and retirement"
        if rr.returncode != 0 or marker not in normalize_out(rr.stdout):
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)
        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing")

        listing = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace"))
        for required in ("fn_alloc:", "tlab_refill_", "tlab_retire_internal:",
                         "tlab_retire_publish_",
                         "fn_heap_enter:", "gc_context_loop_"):
            if required not in listing:
                return TestResult(name=name, status="FAIL",
                                  details=f"generated TLAB runtime is missing {required}")
        alloc_start = listing.find("fn_alloc:")
        refill_start = listing.find("tlab_refill_", alloc_start)
        fast_path = listing[alloc_start:refill_start]
        if "call fn_heap_enter" in fast_path or "call fn_heap_leave" in fast_path:
            return TestResult(name=name, status="FAIL",
                              details="TLAB cursor fast path retained central heap locking")

        safepoint_start = listing.find("fn_gc_safepoint:")
        safepoint_end = listing.find("\nfn_", safepoint_start + len("fn_gc_safepoint:"))
        safepoint = "" if safepoint_start < 0 else listing[
            safepoint_start:(None if safepoint_end < 0 else safepoint_end)
        ]
        # A resumed thread that observes an immediately following collection
        # must reacquire the coordination monitor and republish PARKED. Jumping
        # straight into the unlocked wait loop leaves it published RUNNING and
        # deadlocks the collector against the waiting worker.
        for required in (r"\bjne gcsafe_park_\d+", r"\bjne gcsafe_recheck_\d+"):
            if re.search(required, safepoint) is None:
                return TestResult(
                    name=name, status="FAIL",
                    details="GC safepoint does not republish PARKED for back-to-back collections",
                    stdout=rr.stdout, stderr=safepoint,
                )
        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr="")


def test_codegen_box_float_safepoint_spill(*, name: str, mlc_runner: Path) -> TestResult:
    """fn_box_float must preserve its volatile XMM0 input across fn_alloc."""
    src = mlc_runner.parent / "tests" / "gc_box_float_safepoint.ml"
    if not src.exists():
        return TestResult(name=name, status="FAIL", details=f"missing fixture: {src}")

    with tempfile.TemporaryDirectory(prefix="mltests_box_float_") as td:
        td_path = Path(td)
        exe = td_path / "gc_box_float_safepoint.exe"
        asm_path = td_path / "gc_box_float_safepoint.asm"
        cr = compile_native(
            mlc_runner, src, exe, timeout_s=180,
            extra_args=[
                '--asm', '--asm-out', str(asm_path),
                '--gc-limit', '1', '--heap-reserve', '64m',
                '--heap-commit', '1m', '--heap-grow', '1m',
            ],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode != 0 or "[OK] gc_box_float_safepoint: PASS" not in normalize_out(rr.stdout):
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)
        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing")

        listing = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace"))
        start = listing.find("fn_box_float:")
        end = listing.find("\nfn_", start + len("fn_box_float:"))
        block = "" if start < 0 else listing[start:(None if end < 0 else end)]
        spill = "movsd_membase_disp_xmm(rsp, 32, xmm0)"
        alloc = "call fn_alloc"
        reload = "movsd_xmm_membase_disp(xmm0, rsp, 32)"
        spill_pos = block.find(spill)
        alloc_pos = block.find(alloc)
        reload_pos = block.find(reload)
        if not (0 <= spill_pos < alloc_pos < reload_pos):
            return TestResult(name=name, status="FAIL",
                              details="fn_box_float does not spill/reload XMM0 around fn_alloc")

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr="")


def test_immediate_array_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: immediate arrays stay semantically identical and upgrade on pointer stores."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "immediate_array_runtime.ml"

        main_ml.write_text("\n".join([
            'import std.assert as t',
            '',
            'print "=== IMMEDIATE ARRAY ==="',
            'a = array(4)',
            't.assertEq(len(a), 4, "array(size) len")',
            't.assertEq(typeName(a[0]), "void", "array(size) default fill")',
            't.assertEq(typeof(a), "array", "array(size) typeof")',
            't.assertEq(typeName(a), "array", "array(size) typeName")',
            'gc_collect()',
            't.assertEq(typeName(a[3]), "void", "array(size) survives gc")',
            '',
            'b = array(3, 7)',
            't.assertEq(b[2], 7, "array(fill int)")',
            'gc_collect()',
            't.assertEq(b[0], 7, "array(fill int) after gc")',
            '',
            'c = [1, 2, 3]',
            't.assertEq(len(c), 3, "literal immediate array len")',
            'gc_collect()',
            't.assertEq(c[1], 2, "literal immediate array after gc")',
            '',
            'd = array(2, 0)',
            'd[1] = "x"',
            'gc_collect()',
            't.assertEq(d[1], "x", "immediate array upgrades on pointer store")',
            '',
            'e = [1, 2] + [3, 4]',
            't.assertEq(len(e), 4, "immediate concat len")',
            'gc_collect()',
            't.assertEq(e[3], 4, "immediate concat after gc")',
            '',
            'f = []',
            'i = 0',
            'while i < 4',
            '  f = f + [i]',
            '  i = i + 1',
            'end while',
            'gc_collect()',
            't.assertEq(len(f), 4, "dynamic concat len")',
            't.assertEq(f[0], 0, "dynamic concat first")',
            't.assertEq(f[3], 3, "dynamic concat last")',
            '',
            'sum = 0',
            'for each x in [1, 2, 3, 4]',
            '  tmp = array(2000, 123)',
            '  gc_collect()',
            '  sum = sum + x',
            'end for',
            't.assertEq(sum, 10, "foreach over immediate array survives gc")',
            'print "=== DONE ==="',
        ]) + "\n", encoding="utf-8")

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=[
                "=== IMMEDIATE ARRAY ===",
                "array(size) len [OK]",
                "array(size) default fill [OK]",
                "array(size) typeof [OK]",
                "array(size) typeName [OK]",
                "array(size) survives gc [OK]",
                "array(fill int) [OK]",
                "array(fill int) after gc [OK]",
                "literal immediate array len [OK]",
                "literal immediate array after gc [OK]",
                "immediate array upgrades on pointer store [OK]",
                "immediate concat len [OK]",
                "immediate concat after gc [OK]",
                "dynamic concat len [OK]",
                "dynamic concat first [OK]",
                "dynamic concat last [OK]",
                "foreach over immediate array survives gc [OK]",
                "=== DONE ===",
            ],
            timeout_compile_s=180,
            timeout_run_s=180,
        )


def test_codegen_literal_query_fastpaths(*, name: str, mlc_runner: Path) -> TestResult:
    """Codegen regression: pure literal len/typeof/typeName queries should fold without helper calls."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "literal_query_fastpaths.ml"
        exe = td_path / "literal_query_fastpaths.exe"
        asm_path = td_path / "literal_query_fastpaths.asm"

        main_ml.write_text("\n".join([
            'function main(args)',
            '  print(len("abcd"))',
            '  print(typeof(1.25))',
            '  print(typeName([1, 2, 3]))',
            'end function',
        ]) + "\n", encoding="utf-8")

        cr = compile_native(
            mlc_runner,
            main_ml,
            exe,
            timeout_s=180,
            extra_args=['--asm', '--asm-out', str(asm_path)],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout).strip().splitlines()
        if out[:3] != ['4', 'float', 'array']:
            return TestResult(name=name, status="FAIL",
                              details="unexpected runtime output for literal query fastpath probe",
                              stdout=rr.stdout, stderr=rr.stderr)

        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing",
                              stdout=cr.stdout, stderr=cr.stderr)

        asm_lines = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace")).splitlines()
        start = None
        end = len(asm_lines)
        for i, line in enumerate(asm_lines):
            if line.lstrip().startswith("fn_user_main:"):
                start = i
                break
        if start is None:
            return TestResult(name=name, status="FAIL", details="fn_user_main not found in generated .asm listing")
        for i in range(start + 1, len(asm_lines)):
            stripped = asm_lines[i].lstrip()
            if stripped.startswith("fn_") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*:", stripped):
                end = i
                break

        main_asm = "\n".join(asm_lines[start:end])
        forbidden = ["call fn_builtin_len", "call fn_typeof", "call fn_typeName"]
        for marker in forbidden:
            if marker in main_asm:
                return TestResult(name=name, status="FAIL",
                                  details=f"literal query fastpath still called runtime helper: {marker}",
                                  stdout=rr.stdout, stderr=main_asm)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr="")


def test_codegen_young_gc_heuristic_present(*, name: str, mlc_runner: Path) -> TestResult:
    """Codegen regression: fn_alloc should emit the young-allocation pressure counters."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "young_gc_heuristic.ml"
        exe = td_path / "young_gc_heuristic.exe"
        asm_path = td_path / "young_gc_heuristic.asm"

        main_ml.write_text("\n".join([
            'function main(args)',
            '  a = array(2, 1)',
            '  print(len(a))',
            'end function',
        ]) + "\n", encoding="utf-8")

        cr = compile_native(
            mlc_runner,
            main_ml,
            exe,
            timeout_s=180,
            extra_args=['--asm', '--asm-out', str(asm_path)],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        if not asm_path.exists():
            return TestResult(name=name, status="FAIL", details="compiler did not emit requested .asm listing",
                              stdout=cr.stdout, stderr=cr.stderr)

        asm_txt = normalize_out(asm_path.read_text(encoding="utf-8", errors="replace"))
        required = ["gc_young_bytes_since", "gc_young_bytes_limit"]
        for marker in required:
            if marker not in asm_txt:
                return TestResult(name=name, status="FAIL",
                                  details=f"young-allocation GC heuristic marker missing from asm: {marker}",
                                  stdout=cr.stdout, stderr=asm_txt)

        return TestResult(name=name, status="PASS", stdout=cr.stdout, stderr="")


def test_codegen_gc_cli_limits_reach_data(*, name: str, mlc_runner: Path) -> TestResult:
    """Codegen regression: parsed GC settings must initialize both pressure counters."""
    try:
        compiler_root = str(mlc_runner.parent)
        if compiler_root not in sys.path:
            sys.path.insert(0, compiler_root)
        from mlc.codegen import Codegen

        def limits(config: dict[str, object]) -> tuple[int, int]:
            codegen = Codegen(None, "", "gc_config_probe.ml", heap_config=config)
            codegen.ensure_gc_data()

            def qword(label: str) -> int:
                offset = codegen.data.labels[label]
                return int.from_bytes(codegen.data.data[offset:offset + 8], "little")

            return qword("gc_bytes_limit"), qword("gc_young_bytes_limit")

        default_limits = limits({})
        configured_limits = limits({"gc_bytes_limit": 96 << 20})
        disabled_limits = limits({"gc_disable_periodic": True, "gc_bytes_limit": 96 << 20})
        if default_limits != (64 << 20, 8 << 20):
            return TestResult(name=name, status="FAIL", details=f"default limits changed: {default_limits}")
        if configured_limits != (96 << 20, 96 << 20):
            return TestResult(name=name, status="FAIL", details=f"--gc-limit ignored: {configured_limits}")
        disabled = 0x7FFFFFFFFFFFFFFF
        if disabled_limits != (disabled, disabled):
            return TestResult(name=name, status="FAIL", details=f"--no-gc-periodic ignored: {disabled_limits}")
        return TestResult(name=name, status="PASS")
    except Exception as exc:
        return TestResult(name=name, status="FAIL", details=f"GC config inspection failed: {exc}")


def test_heap_growth_precedes_emergency_gc(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: a commit boundary must grow before forcing a full GC."""
    with tempfile.TemporaryDirectory(prefix="mltests_heap_grow_first_") as td:
        td_path = Path(td)
        src = td_path / "heap_grow_first.ml"
        exe = td_path / "heap_grow_first.exe"
        src.write_text("\n".join([
            "function main(args)",
            "  baseline = heap_bytes_committed()",
            "  scratch = void",
            "  for i = 0 to 6000",
            "    scratch = bytes(4096)",
            "  end for",
            "  grown = heap_bytes_committed()",
            "  if grown <= baseline then",
            '    print "[FAIL] heap did not grow before emergency GC"',
            "    return 1",
            "  end if",
            '  print "[OK] heap growth precedes emergency GC"',
            "  return 0",
            "end function",
            "",
        ]), encoding="utf-8")

        cr = compile_native(
            mlc_runner, src, exe, timeout_s=180,
            extra_args=[
                "--heap-reserve", "64m", "--heap-commit", "1m",
                "--heap-grow", "1m", "--gc-limit", "64m",
            ],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        marker = "[OK] heap growth precedes emergency GC"
        if rr.returncode != 0 or marker not in normalize_out(rr.stdout):
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)
        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_heap_shrink_runtime(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime regression: --heap-shrink must decommit unused top pages after GC."""
    src = Path(__file__).resolve().parent / "heap_shrink.ml"
    with tempfile.TemporaryDirectory(prefix="mltests_heap_shrink_") as td:
        exe = Path(td) / "heap_shrink.exe"
        cr = compile_native(
            mlc_runner, src, exe, timeout_s=180,
            extra_args=[
                "--heap-reserve", "128m", "--heap-commit", "64m",
                "--heap-shrink", "--heap-shrink-min", "16m", "--gc-limit", "64m",
            ],
        )
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        marker = "[OK] heap shrink decommits unused pages"
        if rr.returncode != 0 or marker not in normalize_out(rr.stdout):
            return TestResult(name=name, status="FAIL", details=f"runtime failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)
        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)


def test_call_profile_counts(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime test: --profile-calls instruments user functions and exposes callStats()."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "call_profile_counts.ml"

        main_ml.write_text("\n".join([
            'import std.assert as t',
            '',
            'function cp_f()',
            '  return 1',
            'end function',
            '',
            'function cp_g()',
            '  // cp_f called twice per cp_g call',
            '  return cp_f() + cp_f()',
            'end function',
            '',
            'print "=== CALL PROFILE ==="',
            'cp_g()',
            'cp_g()',
            '',
            'stats = callStats()',
            'f_calls = 0',
            'g_calls = 0',
            'for each s in stats',
            '  if s.name == "cp_f" then f_calls = s.calls end if',
            '  if s.name == "cp_g" then g_calls = s.calls end if',
            'end for',
            '',
            't.assertEq(f_calls, 4, "callprof: cp_f calls")',
            't.assertEq(g_calls, 2, "callprof: cp_g calls")',
            'print "=== DONE ==="',
        ]) + '\n', encoding='utf-8')

        return test_program_no_fail(
            name=name,
            mlc_runner=mlc_runner,
            ml_path=main_ml,
            must_contain=["=== CALL PROFILE ===", "callprof: cp_f calls [OK]", "callprof: cp_g calls [OK]", "=== DONE ==="],
            timeout_compile_s=180,
            timeout_run_s=180,
            extra_args=['--profile-calls'],
        )


def test_trace_calls_preserves_params(*, name: str, mlc_runner: Path) -> TestResult:
    """Runtime test: --trace-calls must not corrupt incoming argument registers."""
    with tempfile.TemporaryDirectory(prefix="mltests_") as td:
        td_path = Path(td)
        main_ml = td_path / "trace_calls_params.ml"

        main_ml.write_text("\n".join([
            'function add4(a, b, c, d)',
            '  return a + b + c + d',
            'end function',
            '',
            'function gate(level, threshold)',
            '  if level >= threshold then',
            '    return 1',
            '  else',
            '    return 0',
            '  end if',
            'end function',
            '',
            'print add4(1, 2, 3, 4)',
            'print gate(5, 3)',
        ]) + '\n', encoding='utf-8')

        exe = td_path / "trace_calls_params.exe"
        cr = compile_native(mlc_runner, main_ml, exe, timeout_s=180, extra_args=['--trace-calls'])
        if cr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"compile failed (exit {cr.returncode})",
                              stdout=cr.stdout, stderr=cr.stderr)

        rr = run_exe(exe, timeout_s=180)
        if rr.returncode == 999:
            return TestResult(name=name, status="SKIP", details=rr.stderr, stdout=cr.stdout, stderr=rr.stderr)
        if rr.returncode != 0:
            return TestResult(name=name, status="FAIL", details=f"run failed (exit {rr.returncode})",
                              stdout=rr.stdout, stderr=rr.stderr)

        out = normalize_out(rr.stdout)
        err = normalize_out(rr.stderr)
        for marker in ['10', '1']:
            if marker not in out:
                return TestResult(name=name, status="FAIL", details=f"missing expected stdout marker: {marker!r}",
                                  stdout=rr.stdout, stderr=rr.stderr)
        for marker in ['main', 'add4', 'gate']:
            if marker not in err:
                return TestResult(name=name, status="FAIL",
                                  details=f"missing expected trace marker in stderr: {marker!r}",
                                  stdout=rr.stdout, stderr=rr.stderr)

        return TestResult(name=name, status="PASS", stdout=rr.stdout, stderr=rr.stderr)

# -----------------------------
# Main
# -----------------------------


def main() -> int:
    """main helper."""
    ap = argparse.ArgumentParser(description="MiniLang unified test suite")
    ap.add_argument("--allow-skip", action="store_true", help="Exit 0 even if some tests are skipped")
    ap.add_argument("--verbose", action="store_true", help="Print full output for each test")
    ap.add_argument("--only", default=None, help="Only run tests whose name contains this substring")
    args = ap.parse_args()

    # Enable ANSI colors (best-effort) and decide whether we should emit them.
    _enable_windows_vt_mode()
    color_enabled = _use_color()

    tests_root = Path(__file__).resolve().parent
    project_root = tests_root.parent

    mlc_runner = locate_mlc_runner(project_root)
    if mlc_runner is None:
        print("[FATAL] Could not find mlc_win64.py (native compiler entrypoint).")
        return 2

    # Locate main test programs
    language_suite_ml = (find_file_by_name(tests_root, "language_suite.ml") or find_ml_containing(tests_root,
                                                                                                  "=== BASIC (INT/BOOL) ==="))
    language_extensions_ml = find_file_by_name(tests_root, "language_extensions.ml")
    operator_overloading_ml = find_file_by_name(tests_root, "operator_overloading.ml")
    language_performance_features_ml = find_file_by_name(tests_root, "language_performance_features.ml")
    language_type_guard_object_ml = find_file_by_name(tests_root, "language_type_guard_object.ml")
    language_async_variadic_ml = find_file_by_name(tests_root, "language_async_variadic.ml")
    language_default_lambda_ml = find_file_by_name(tests_root, "language_default_lambda.ml")
    language_imported_interface_ml = find_file_by_name(tests_root, "language_imported_interface.ml")
    language_imported_class_ml = find_file_by_name(tests_root, "language_imported_class.ml")
    language_class_ml = find_file_by_name(tests_root, "language_class.ml")
    language_class_features_ml = find_file_by_name(tests_root, "language_class_features.ml")
    language_class_qualified_static_ml = find_file_by_name(tests_root, "language_class_qualified_static.ml")
    language_class_constructors_ml = find_file_by_name(tests_root, "language_class_constructors.ml")
    language_class_dispatch_ml = find_file_by_name(tests_root, "language_class_dispatch.ml")
    language_class_access_alias_ml = find_file_by_name(tests_root, "language_class_access_alias.ml")
    language_class_static_inheritance_ml = find_file_by_name(tests_root, "language_class_static_inheritance.ml")
    language_interface_inheritance_ml = find_file_by_name(tests_root, "language_interface_inheritance.ml")
    language_class_named_super_ml = find_file_by_name(tests_root, "language_class_named_super.ml")
    aes_ml = (find_file_by_name(tests_root, "aes128_ecb_nist_kat.ml") or find_ml_containing(tests_root, "AES-128"))
    std_test_ml = find_file_by_name(tests_root, "stdlib_unit_tests.ml")
    hashmap_occupied_load_ml = find_file_by_name(tests_root, "hashmap_occupied_load.ml")
    checksum_runtime_ml = find_file_by_name(tests_root, "checksum_runtime.ml")
    isa_runtime_ml = find_file_by_name(tests_root, "isa_runtime.ml")
    native_semantics_regression_ml = find_file_by_name(tests_root, "native_semantics_regression.ml")
    memory_space_ml = find_file_by_name(tests_root, "memory_space.ml")
    memory_space_graph_ml = find_file_by_name(tests_root, "memory_space_graph.ml")
    memory_space_edges_ml = find_file_by_name(tests_root, "memory_space_edges.ml")
    memory_space_stress_ml = find_file_by_name(tests_root, "memory_space_stress.ml")
    binary_layout_ml = find_file_by_name(tests_root, "binary_layout.ml")
    binary_fields_ml = find_file_by_name(tests_root, "binary_fields.ml")
    binary_memory_space_ml = find_file_by_name(tests_root, "binary_memory_space.ml")
    binary_references_ml = find_file_by_name(tests_root, "binary_references.ml")
    simd_search_ml = find_file_by_name(tests_root, "simd_search.ml")
    crypto_cng_ml = find_file_by_name(tests_root, "crypto_cng.ml")
    random_auto_seeded_ml = find_file_by_name(tests_root, "random_auto_seeded.ml")
    compression_codecs_ml = find_file_by_name(tests_root, "compression_codecs.ml")
    ecdsa_p256_ml = find_file_by_name(tests_root, "ecdsa_p256.ml")
    crypto_modern_ml = find_file_by_name(tests_root, "crypto_modern.ml")
    bytes_64bit_ml = find_file_by_name(tests_root, "bytes_64bit.ml")
    process_spawn_ml = find_file_by_name(tests_root, "process_spawn.ml")
    net_ipv6_ml = find_file_by_name(tests_root, "net_ipv6.ml")
    json_runtime_ml = find_file_by_name(tests_root, "json_runtime.ml")
    crypto_stream_ml = find_file_by_name(tests_root, "crypto_stream.ml")
    crypto_keys_ml = find_file_by_name(tests_root, "crypto_keys.ml")
    platform_services_ml = find_file_by_name(tests_root, "platform_services.ml")
    object_entry_inline_ml = find_file_by_name(tests_root, "object_entry_inline.ml")
    inline_asm_ml = find_file_by_name(tests_root, "inline_asm.ml")
    inline_asm_types_ml = find_file_by_name(tests_root, "inline_asm_types.ml")
    gc_periodic_ml = find_file_by_name(tests_root, "gc_periodic_test.ml")
    gc_reference_write_roots_ml = find_file_by_name(tests_root, "gc_reference_write_roots.ml")
    gc_nested_graph_roots_ml = find_file_by_name(tests_root, "gc_nested_graph_roots.ml")
    gc_float_call_roots_ml = find_file_by_name(tests_root, "gc_float_call_roots.ml")
    native_bytes_ptr_ml = find_file_by_name(tests_root, "native_bytes_ptr_smoke.ml")
    native_raw_value_ml = find_file_by_name(tests_root, "native_raw_value_smoke.ml")
    gc_interior_pointer_bounds_ml = find_file_by_name(tests_root, "gc_interior_pointer_bounds.ml")
    native_callback_wndproc_ml = find_file_by_name(tests_root, "native_callback_wndproc_smoke.ml")
    thread_features_ml = find_file_by_name(tests_root, "thread_features.ml")
    thread_concurrent_start_ml = find_file_by_name(tests_root, "thread_concurrent_start.ml")
    thread_lifecycle_races_ml = find_file_by_name(tests_root, "thread_lifecycle_races.ml")
    tlab_shared_heap_ml = find_file_by_name(tests_root, "tlab_shared_heap.ml")
    gc_back_to_back_safepoint_ml = find_file_by_name(tests_root, "gc_back_to_back_safepoint.ml")
    threading_stdlib_ml = find_file_by_name(tests_root, "threading_stdlib.ml")
    thread_pool_ml = find_file_by_name(tests_root, "thread_pool.ml")
    synchronized_lock_ml = find_file_by_name(tests_root, "synchronized_lock.ml")
    synchronized_lock_invalid_exit_ml = find_file_by_name(tests_root, "synchronized_lock_invalid_exit.ml")
    task_channel_ml = find_file_by_name(tests_root, "task_channel.ml")
    type_checks_ml = find_file_by_name(tests_root, "type_checks.ml")
    member_callable_direct_ml = find_file_by_name(tests_root, "member_callable_direct.ml")
    codegen_phase_gc_ml = find_file_by_name(tests_root, "codegen_phase_gc.ml")
    compiler_gc_liveness_ml = find_file_by_name(tests_root, "compiler_gc_liveness.ml")
    input_length_regression_ml = find_file_by_name(tests_root, "input_length_regression.ml")
    linux_windows_ffi_error_ml = find_file_by_name(tests_root, "linux_windows_ffi_error.ml")
    thread_invalid_entry_ml = find_file_by_name(tests_root, "thread_invalid_entry.ml")
    thread_invalid_synchronized_local_ml = find_file_by_name(tests_root, "thread_invalid_synchronized_local.ml")
    global_function_rebind_ml = find_file_by_name(tests_root, "global_function_rebind.ml")
    ns_main = find_file_by_name(tests_root, "main.ml")
    # Prefer the ns/import main if multiple main.ml exist.
    ns_main = find_ml_containing(tests_root, "=== NS/IMPORT BASIC ===") or ns_main

    # Optional helpers for generated tests
    lib_bad = find_file_by_name(tests_root, "lib_bad.ml")
    geom_ml = find_file_by_name(tests_root, "geom.ml")
    testlib_ml = find_file_by_name(tests_root, "testlib.ml")

    tests: list[Callable[[], TestResult]] = []

    tests.append(lambda: test_compiler_version_cli(
        name="compiler CLI reports version 1.3.48", mlc_runner=mlc_runner))
    tests.append(lambda: test_object_pipeline_compat_cli(
        name="Python --object-pipeline compatibility flag preserves target bytes", mlc_runner=mlc_runner))
    tests.append(lambda: test_formatter_cli(
        name="formatter: syntax, spacing, literal preservation and Windows/Linux parity",
        mlc_runner=mlc_runner, tests_root=tests_root))
    tests.append(lambda: test_mltest_cli(
        name="std.test: tagged discovery, reports and Windows/Linux runtime",
        mlc_runner=mlc_runner, tests_root=tests_root))
    tests.append(lambda: test_linux_x64_target(
        name="linux-x64 ELF, argv, shared heap and native threads", mlc_runner=mlc_runner, tests_root=tests_root))
    tests.append(lambda: test_linux_dynamic_import_module(
        name="linux-x64 exact dynamic-library identity", tests_root=tests_root))
    tests.append(lambda: test_std_library_emit(
        name="std library consumer keeps a unique native copy ABI",
        mlc_runner=mlc_runner, tests_root=tests_root))
    tests.append(lambda: test_library_import_binary_struct(
        name="library imports keep binary struct field layouts",
        mlc_runner=mlc_runner))
    if linux_windows_ffi_error_ml is not None:
        tests.append(lambda: test_compile_expected_fail(
            name="linux-x64 rejects unguarded Windows DLL imports",
            mlc_runner=mlc_runner, entry_ml=linux_windows_ffi_error_ml,
            must_contain_err="cannot be imported by the linux-x64 target",
            extra_args=["--target", "linux-x64", "-I", str(project_root)]))
    tests.append(lambda: test_compile_expected_fail(
        name="extern aliases reject incompatible native ABI signatures",
        mlc_runner=mlc_runner, entry_ml=tests_root / "extern_abi_conflict.ml",
        must_contain_err="incompatible ABI signature",
        extra_args=["--target", "linux-x64", "-I", str(project_root)]))

    if language_suite_ml is not None:
        tests.append(lambda: test_program_no_fail(name="language_suite.ml (full language suite)", mlc_runner=mlc_runner,
                                                  ml_path=language_suite_ml,
                                                  must_contain=["=== BASIC (INT/BOOL) ===", "=== DONE ==="], ))
    else:
        tests.append(lambda: TestResult(name="language_suite.ml (full language suite)", status="SKIP",
                                        details="language_suite.ml not found"))

    tests.append(lambda: test_program_no_fail(
        name="declaration comments remain compile-time-only",
        mlc_runner=mlc_runner, ml_path=tests_root / "declaration_comments.ml",
        must_contain=["[OK] declaration comments"]))
    tests.append(lambda: test_program_no_fail(
        name="safe indexing, integer conversion, div and struct defaults",
        mlc_runner=mlc_runner, ml_path=tests_root / "safe_indexing_and_integer_conversions.ml",
        must_contain=["SAFE INDEXING AND INTEGER CONVERSIONS [OK]"]))
    tests.append(lambda: test_program_no_fail(
        name="long string concat chains compile iteratively",
        mlc_runner=mlc_runner, ml_path=tests_root / "long_string_concat.ml",
        must_contain=["LONG STRING CONCAT [OK]"]))
    tests.append(lambda: test_operator_type_scaling(
        name="operator type inference scales linearly", tests_root=tests_root))
    tests.append(lambda: test_floor_div_codegen(
        name="floor division instruction selection", tests_root=tests_root))
    tests.append(lambda: test_codegen_structure(
        name="bounded codegen optimization structure", tests_root=tests_root, mlc_runner=mlc_runner))
    tests.append(lambda: test_program_no_fail(
        name="mixed concat with operator overloads",
        mlc_runner=mlc_runner, ml_path=tests_root / "mixed_concat_overloads.ml",
        must_contain=["[OK] mixed concat with operator overloads"], timeout_compile_s=20))
    tests.append(lambda: test_program_no_fail(
        name="decode/slice fusion, strict bounds and GC roots",
        mlc_runner=mlc_runner, ml_path=tests_root / "decode_slice_fusion.ml",
        must_contain=["[OK] decode/slice fusion"]))
    tests.append(lambda: test_program_no_fail(
        name="decode/slice worker GC roots",
        mlc_runner=mlc_runner, ml_path=tests_root / "decode_slice_threads.ml",
        must_contain=["[OK] decode/slice worker GC roots"]))
    tests.append(lambda: test_program_no_fail(
        name="runtime codegen identities and floor division",
        mlc_runner=mlc_runner, ml_path=tests_root / "runtime_codegen.ml",
        must_contain=["RUNTIME CODEGEN [OK]"]))
    tests.append(lambda: test_program_no_fail(
        name="memory diagnostics, worklist growth, adaptive policy and free-list misses",
        mlc_runner=mlc_runner, ml_path=tests_root / "memory_management.ml",
        must_contain=["MEMORY MANAGEMENT [OK]"]))
    for fixture, marker, flags in (
        ("memory_heap_ceiling.ml", "MEMORY CEILING [OK]", ["--heap-reserve", "40m", "--heap-commit", "32m"]),
        ("gc_thread_lifetime.ml", "GC THREAD LIFETIME [OK]", []),
        ("gc_handoff_lifetime.ml", "GC HANDOFF LIFETIME [OK]", []),
        ("gc_bitmap_words.ml", "GC BITMAP WORDS [OK]", []),
        ("gc_async_fallback.ml", "GC ASYNC FALLBACK [OK]", []),
        ("gc_concurrent_reuse.ml", "GC CONCURRENT REUSE [OK]", ["--gc-concurrent", "--heap-reserve", "512m", "--heap-commit", "16m"]),
        ("gc_concurrent_reuse_fragments.ml", "GC CONCURRENT REUSE FRAGMENTS [OK]", ["--gc-concurrent"]),
        ("gc_concurrent_order.ml", "GC CONCURRENT ORDER [OK]", ["--gc-concurrent"]),
        ("gc_concurrent_bins.ml", "GC CONCURRENT BINS [OK]", ["--gc-concurrent"]),
        ("gc_lock_profile.ml", "GC LOCK PROFILE [OK]", ["--gc-concurrent", "--gc-lock-profile"]),
        ("ffi_cstr_return.ml", "FFI CSTR RETURN [OK]", []),
        ("memory_fragmentation_cursor.ml", "MEMORY CURSOR [OK]", []),
        ("memory_gc_metadata.ml", "GC METADATA [OK]", ["--heap-shrink", "--heap-shrink-min", "1m"]),
    ):
        tests.append(lambda fixture=fixture, marker=marker, flags=flags: test_program_no_fail(
            name=fixture, mlc_runner=mlc_runner, ml_path=tests_root / fixture,
            must_contain=[marker], extra_args=flags, timeout_run_s=120))
    tests.append(lambda: test_program_no_fail(
        name="interior dead-page purge, reuse and top recommit",
        mlc_runner=mlc_runner, ml_path=tests_root / "memory_purge.ml",
        must_contain=["MEMORY PURGE [OK]"],
        extra_args=["--heap-shrink", "--heap-shrink-min", "1m"]))
    tests.append(lambda: test_compile_expected_fail(
        name="static index type diagnostics",
        mlc_runner=mlc_runner, entry_ml=tests_root / "static_index_type_invalid.ml",
        must_contain_err="Index must be an int; statically known type is 'float'"))
    tests.append(lambda: test_compile_expected_fail(
        name="static index bounds diagnostics",
        mlc_runner=mlc_runner, entry_ml=tests_root / "static_index_bounds_invalid.ml",
        must_contain_err="Index 3 is out of bounds for statically known length 3"))
    tests.append(lambda: test_compile_expected_fail(
        name="static struct member diagnostics",
        mlc_runner=mlc_runner, entry_ml=tests_root / "static_struct_member_invalid.ml",
        must_contain_err="Struct 'Player' has no member 'missing'"))

    for fixture, marker in (
        ("typeof_literal_checks.ml", "[OK] 1012 direct typeof"),
        ("type_query_resolution.ml", "[OK] qualified and shadowed type queries"),
        ("typeof_declared_call.ml", "[OK] declared typeof calls"),
        ("language_typed_bindings.ml", "TYPED BINDINGS [OK]"),
        ("language_typed_fields.ml", "TYPED FIELDS [OK]"),
        ("language_typed_arrays.ml", "TYPED ARRAYS [OK]"),
        ("language_index_bounds_fast.ml", "FAST INDEX BOUNDS [OK]"),
        ("language_packed_array.ml", "PACKED ARRAY [OK]"),
        ("language_strict_types.ml", "STRICT TYPES RUNTIME FALLBACK [OK]"),
        ("language_typed_binding_typeof.ml", "TYPED BINDING TYPEOF [OK]"),
        ("inline_error_boundaries.ml", "[OK] inline error boundaries"),
        ("oop_monomorphic_dispatch.ml", "[OK] monomorphic dispatch"),
    ):
        tests.append(lambda fixture=fixture, marker=marker: test_program_no_fail(
            name=fixture, mlc_runner=mlc_runner, ml_path=tests_root / fixture,
            must_contain=[marker], timeout_compile_s=180, timeout_run_s=30))

    for fixture, diagnostic in (
        ("language_typed_binding_mismatch.ml", "Cannot assign string to binding of type int"),
        ("language_typed_binding_redeclare.ml", "Cannot change the type of 'counter'"),
    ):
        tests.append(lambda fixture=fixture, diagnostic=diagnostic: test_compile_expected_fail(
            name=fixture, mlc_runner=mlc_runner, entry_ml=tests_root / fixture,
            must_contain_err=diagnostic))

    tests.append(lambda: test_compile_expected_fail(
        name="strict direct call type diagnostics", mlc_runner=mlc_runner,
        entry_ml=tests_root / "language_strict_types.ml",
        must_contain_err="Argument 'value' of consume expects int, got string",
        extra_args=["--strict-types"]))
    tests.append(lambda: test_compile_expected_fail(
        name="static field write type diagnostics", mlc_runner=mlc_runner,
        entry_ml=tests_root / "language_typed_field_mismatch.ml",
        must_contain_err="Cannot assign string to binding of type int"))

    if language_extensions_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="language extensions: types, calls, lambdas, match, iterators, interfaces and async",
            mlc_runner=mlc_runner, ml_path=language_extensions_ml,
            must_contain=["[OK] language extensions"], timeout_compile_s=180, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(
            name="language extensions: types, calls, lambdas, match, iterators, interfaces and async",
            status="SKIP", details="language_extensions.ml not found"))

    if language_class_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="classes: inheritance, super, overrides and runtime interfaces",
            mlc_runner=mlc_runner, ml_path=language_class_ml,
            must_contain=["[OK] classes, inheritance, overrides and runtime interfaces"],
            timeout_compile_s=180, timeout_run_s=120))

    if operator_overloading_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="operator overloads: exact static dispatch, inline calls and compound assignment",
            mlc_runner=mlc_runner, ml_path=operator_overloading_ml,
            must_contain=["[OK] operator overloading"], timeout_compile_s=180, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(
            name="operator overloads: exact static dispatch, inline calls and compound assignment",
            status="SKIP", details="operator_overloading.ml not found"))

    tests.append(lambda: test_program_no_fail(
        name="bounded concat and typed scalar replacement",
        mlc_runner=mlc_runner, ml_path=tests_root / "codegen_bounded_fusion.ml",
        must_contain=["[OK] bounded concat and typed scalar replacement"],
        timeout_compile_s=120, timeout_run_s=120))

    if language_type_guard_object_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="typed struct fields retain runtime guards",
            mlc_runner=mlc_runner, ml_path=language_type_guard_object_ml,
            must_contain=["[OK] typed struct field guards"],
            timeout_compile_s=120, timeout_run_s=120))

    if language_performance_features_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="optimized types, inline calls, lazy iterators, variadics and pooled async",
            mlc_runner=mlc_runner, ml_path=language_performance_features_ml,
            must_contain=["[OK] optimized language features"],
            timeout_compile_s=180, timeout_run_s=120))

    tests.append(lambda: test_program_no_fail(
        name="variadic argument arrays survive escaping calls and GC",
        mlc_runner=mlc_runner, ml_path=tests_root / "variadic_escape_lifetime.ml",
        must_contain=["[OK] variadic escape lifetime"],
        timeout_compile_s=120, timeout_run_s=120))

    for test_name, test_path, marker in [
        ("async variadic arguments are packed once", language_async_variadic_ml,
         "[OK] async variadic arguments"),
        ("lambda expressions in default arguments are lowered", language_default_lambda_ml,
         "[OK] lowered lambda default arguments"),
        ("interfaces are accepted in imported declaration modules", language_imported_interface_ml,
         "[OK] imported interface declarations"),
        ("classes inherit across imported declaration modules", language_imported_class_ml,
         "[OK] imported class inheritance"),
        ("super calls normalize named and default arguments", language_class_named_super_ml,
         "[OK] named super arguments"),
        ("class initializers, visibility and abstract/final declarations", language_class_features_ml,
         "[OK] class initialization, visibility, abstract and final"),
        ("private static methods resolve from a qualified class body", language_class_qualified_static_ml,
         "[OK] qualified private static call"),
        ("overloaded Classic class constructors", tests_root / "ml2" / "constructors.ml",
         "[OK] overloaded class constructors"),
        ("overloaded Modern class constructors", tests_root / "ml2" / "constructors.ml2",
         "[OK] overloaded class constructors"),
        ("class constructors agree for direct and indirect calls", language_class_constructors_ml,
         "[OK] class constructor parity and private fields"),
        ("polymorphic class dispatch covers cache hits and misses", language_class_dispatch_ml,
         "[OK] polymorphic class dispatch"),
        ("nonpublic members resolve through typed aliases", language_class_access_alias_ml,
         "[OK] lexical class access through aliases"),
        ("protected static methods inherit", language_class_static_inheritance_ml,
         "[OK] inherited protected static method"),
        ("interfaces inherit contracts and runtime identity", language_interface_inheritance_ml,
         "[OK] interface inheritance"),
    ]:
        if test_path is not None:
            tests.append(lambda n=test_name, p=test_path, m=marker: test_program_no_fail(
                name=n, mlc_runner=mlc_runner, ml_path=p, must_contain=[m],
                timeout_compile_s=180, timeout_run_s=120))
        else:
            tests.append(lambda n=test_name: TestResult(
                name=n, status="SKIP", details="test source not found"))

    for negative_name, negative_file, marker in [
        ("language interface requires every method", "language_interface_missing.ml", "does not implement"),
        ("language interface validates typed signatures", "language_interface_signature.ml", "incompatible interface signature"),
        ("class inheritance rejects cycles", "language_class_cycle.ml", "Cyclic class inheritance"),
        ("class overrides require an explicit marker", "language_class_missing_override.ml", "add 'override'"),
        ("class overrides preserve method signatures", "language_class_bad_override.ml", "Incompatible override"),
        ("classes cannot extend structs", "language_class_extends_struct.ml", "is not a class"),
        ("super calls require an inherited method", "language_class_bad_super.ml", "No inherited method"),
        ("final classes cannot be extended", "language_class_final_base.ml", "Cannot extend final class"),
        ("final methods cannot be overridden", "language_class_final_method.ml", "Cannot override final method"),
        ("concrete classes implement abstract methods", "language_class_missing_abstract.ml", "must implement abstract method"),
        ("abstract classes cannot be instantiated", "language_class_abstract_new.ml", "Cannot instantiate abstract class"),
        ("private fields reject external access", "language_class_private_access.ml", "has no member"),
        ("class initializers require a valid signature", "language_class_bad_init.ml", "Class initializer init"),
        ("private base methods reject super calls", "language_class_private_super.ml", "private in the base class"),
        ("interface inheritance rejects cycles", "language_interface_cycle.ml", "Cyclic interface inheritance"),
        ("interface inheritance rejects conflicting signatures", "language_interface_conflict.ml", "Conflicting inherited interface method"),
        ("private fields reject subclass access", "language_class_private_subclass.ml", "is private in"),
        ("private fields are excluded from constructor parameters", "language_class_private_ctor.ml", "Unknown named argument"),
        ("language iterator rejects value returns", "language_iterator_return.ml", "use yield"),
        ("language lazy iterator rejects suspended synchronization", "language_lazy_iterator_invalid.ml", "yield inside match/switch or synchronized"),
        ("language named arguments reject duplicates", "language_named_argument_error.ml", "supplied more than once"),
        ("typeof comparisons reject named builtin arguments", "typeof_named_argument_error.ml", "Named arguments require"),
        ("language lambda rejects unresolved call-shape metadata", "language_lambda_parameter_error.ml", "Lambda parameters do not support"),
        ("operator declarations reject logical short-circuit operators", "operator_invalid_and.ml", "Expected a supported operator"),
        ("operator declarations require the owning struct as their first operand", "operator_invalid_owner.ml", "first operator operand"),
        ("comparison operator overloads require bool results", "operator_invalid_comparison_return.ml", "must return bool"),
        ("operator declarations reject void results", "operator_invalid_void_return.ml", "cannot be void"),
        ("operator declarations reject duplicate signatures", "operator_duplicate_signature.ml", "Duplicate operator"),
        ("operator calls reject missing exact overloads", "operator_no_matching_overload.ml", "No operator '+' overload matches"),
        ("operator calls diagnose canonical-type ambiguity", "operator_ambiguous_alias.ml", "Operator '+' is ambiguous"),
        ("binary layouts reject unsupported object fields", "binary_invalid_reference.ml", "unsupported"),
        ("binary classes reject inheritance", "binary_invalid_inheritance.ml", "binary classes cannot participate in inheritance"),
        ("binary structs require explicit pointers for extern out parameters", "binary_invalid_extern_out.ml", "cannot be an out parameter"),
    ]:
        negative_path = find_file_by_name(tests_root, negative_file)
        if negative_path is not None:
            tests.append(lambda n=negative_name, p=negative_path, m=marker: test_compile_expected_fail(
                name=n, mlc_runner=mlc_runner, entry_ml=p, must_contain_err=m))
        else:
            tests.append(lambda n=negative_name, f=negative_file: TestResult(
                name=n, status="SKIP", details=f + " not found"))

    if input_length_regression_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="input ABI: preserves redirected lines and reports EOF",
            mlc_runner=mlc_runner, ml_path=input_length_regression_ml,
            must_contain=["[OK] input ABI length"], stdin_text="show tables;\r\n\\q\r\n",
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(
            name="input ABI: preserves redirected lines and reports EOF",
            status="SKIP", details="input_length_regression.ml not found"))

    # Stdlib unit tests (std.core/std.assert/native error handling)
    if std_test_ml is not None:
        tests.append(lambda: test_program_no_fail(name="stdlib_unit_tests.ml (stdlib unit)", mlc_runner=mlc_runner,
                                                  ml_path=std_test_ml,
                                                  must_contain=["=== STD (UNIT) ===", "=== DONE ==="],
                                                  timeout_compile_s=120, timeout_run_s=120, ))
    else:
        tests.append(lambda: TestResult(name="stdlib_unit_tests.ml (stdlib unit)", status="SKIP",
                                        details="stdlib_unit_tests.ml not found"))

    # These fixtures print the result and assert its exact value via exit status.
    for test_name, filename in [
        ("struct namespace: imported constructor arity", "arity_collision.ml"),
        ("struct namespace: same-arity field order", "field_order.ml"),
    ]:
        tests.append(lambda n=test_name, p=filename: test_program_no_fail(
            name=n, mlc_runner=mlc_runner, ml_path=tests_root / "struct_namespace_identity" / p,
            must_contain=["22"], require_ok_marker=False))

    for test_name, test_path, marker in [
        ("struct namespace: declared type context", tests_root / "struct_namespace_identity/typed_returns.ml", "[OK] struct namespace declared type context"),
        ("struct namespace: lexical identity and constructor values", tests_root / "struct_namespace_identity/lexical_bindings.ml", "[OK] struct namespace lexical identity"),
        ("struct namespace: entry fallback compatibility", tests_root / "struct_namespace_identity/global_fallback.ml", "[OK] struct namespace entry fallback"),
        ("struct namespace: caller-side default expressions", tests_root / "struct_namespace_identity/default_context.ml", "[OK] struct namespace default declaration context"),
        ("struct namespace: builtin and method precedence", tests_root / "struct_namespace_identity/builtin_methods.ml", "[OK] struct namespace builtin and method precedence"),
        ("nested constant loops: unique labels and control flow", tests_root / "nested_constant_loops.ml", "[OK] nested constant loops"),
        ("default arguments: declaration context and outgoing stack area", tests_root / "language_default_stack_args.ml", "[OK] default stack arguments preserve caller locals"),
        ("namespace functions: builtin names retain their qualified target", tests_root / "namespace_builtins.ml", "[OK] namespace functions with builtin names"),
        ("checksum_runtime.ml (CRC vectors and dispatch)", checksum_runtime_ml, "[OK] checksum runtime"),
        ("isa_runtime.ml (copy/fill/CRC dispatch boundaries)", isa_runtime_ml, "[OK] ISA runtime"),
        ("native_semantics_regression.ml (overlap, Unicode byte lengths and scalar parity)",
         native_semantics_regression_ml, "[OK] Native semantics regressions"),
        ("memory_space.ml (named binary assets and snapshots)",
         memory_space_ml, "[OK] named binary memory space"),
        ("memory_space_graph.ml (object graphs, direct bytes and relocatable snapshots)",
         memory_space_graph_ml, "[OK] named memory space graph"),
        ("memory_space_edges.ml (empty spaces and rollback)",
         memory_space_edges_ml, "[OK] named memory space edges"),
        ("memory_space_stress.ml (larger cyclic graph and snapshot)",
         memory_space_stress_ml, "[OK] named memory space stress"),
        ("binary_layout.ml (classes, methods and indirect constructors)",
         binary_layout_ml, "[OK] binary layout"),
        ("binary_fields.ml (native offsets, scalar widths and range checks)",
         binary_fields_ml, "[OK] binary fields"),
        ("binary_memory_space.ml (binary graphs and snapshots)",
         binary_memory_space_ml, "[OK] binary memory space"),
        ("binary_references.ml (managed fields and relocations)",
         binary_references_ml, "[OK] binary references"),
        ("simd_search.ml (scalar/SSE2/AVX2 differential)", simd_search_ml, "[OK] SIMD search"),
        ("hashmap_occupied_load.ml (occupied load under churn)", hashmap_occupied_load_ml,
         "[OK] hashmap occupied load under churn"),
        ("crypto_cng.ml (platform crypto vectors and authentication)", crypto_cng_ml, "[OK] platform crypto"),
        ("random_auto_seeded.ml (secure seeding, errors and independent state)", random_auto_seeded_ml, "[OK] auto-seeded random"),
        ("compression_codecs.ml (portable codecs and hostile input)", compression_codecs_ml, "[OK] compression codecs"),
        ("ecdsa_p256.ml (cross-platform signature verification)", ecdsa_p256_ml, "[OK] ECDSA-P256"),
        ("crypto_modern.ml (SHA-512, ECDSA signing, RSA and Ed25519 vectors)",
         crypto_modern_ml, "crypto_modern: all checks passed"),
        ("bytes_64bit.ml (64-bit words, IEEE-754 floats and native memory wrappers)",
         bytes_64bit_ml, "[OK] bytes 64-bit"),
        ("process_spawn.ml (shell capture, exit codes and large output)",
         process_spawn_ml, "OK std.process"),
        ("process_direct.ml (separate output, process lifecycle and argv)",
         tests_root / "process_direct.ml", "OK std.process direct subprocess"),
        ("http_client.ml (loopback HTTP framing and streamed bodies)",
         tests_root / "http_client.ml", "OK std.net HTTP client"),
        ("app_stdlib.ml (CLI, CSV, TOML, timestamps and logging)",
         tests_root / "app_stdlib.ml", "OK application stdlib"),
        ("net_ipv6.ml (IPv6 parse/format, resolver and poll)",
         net_ipv6_ml, "OK std.net ipv6"),
        ("json_runtime.ml (strict JSON parsing, shortest round-trip output)",
         json_runtime_ml, "[OK] std.json"),
        ("crypto_stream.ml (AES-CTR NIST vectors and ChaCha20-Poly1305 RFC 8439)",
         crypto_stream_ml, "[OK] std.crypto stream"),
        ("crypto_keys.ml (Ed25519 RFC 8032 and RSA key generation/signing)",
         crypto_keys_ml, "OK crypto keys"),
        ("platform_services.ml (portable OS and durable I/O)", platform_services_ml, "=== PLATFORM SERVICES DONE ==="),
        ("object_entry_inline.ml (entry initializer inline)", object_entry_inline_ml, "[OK] object entry inline"),
        ("inline_asm.ml (typed x64 operations and bytes access)", inline_asm_ml, "[OK] inline asm core"),
        ("inline_asm_types.ml (managed types and closure roots)", inline_asm_types_ml, "[OK] inline asm types"),
    ]:
        if test_path is not None:
            tests.append(lambda n=test_name, p=test_path, m=marker: test_program_no_fail(
                name=n, mlc_runner=mlc_runner, ml_path=p, must_contain=[m],
                timeout_compile_s=180, timeout_run_s=180))
        else:
            tests.append(lambda n=test_name: TestResult(name=n, status="SKIP", details="test source not found"))

    for filename, marker in [
        ("inline_asm_invalid_readonly.ml", "read-only"),
        ("inline_asm_invalid_type.ml", "matching operand types"),
        ("inline_asm_invalid_result.ml", "before assigning"),
        ("inline_asm_invalid_unsafe.ml", "require 'asm unsafe x64'"),
        ("inline_asm_invalid_label.ml", "local label"),
        ("inline_asm_invalid_flow.ml", "on every exit"),
        ("inline_asm_invalid_scratch.ml", "scratch operands require int, bool or float"),
        ("inline_asm_invalid_jump_flags.ml", "immediately follow cmp or test"),
        ("inline_asm_invalid_load_unsafe.ml", "require 'asm unsafe x64'"),
        ("inline_asm_invalid_load_type.ml", "byte load requires"),
        ("inline_asm_invalid_dword_unsafe.ml", "dword memory access requires"),
        ("inline_asm_invalid_setcc.ml", "setcc must immediately follow"),
    ]:
        fixture = tests_root / filename
        tests.append(lambda n=filename, p=fixture, m=marker: test_compile_expected_fail(
            name=n, mlc_runner=mlc_runner, entry_ml=p, must_contain_err=m))

    if thread_features_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="thread_features.ml (native threads + synchronization)",
            mlc_runner=mlc_runner, ml_path=thread_features_ml,
            must_contain=["[OK] synchronized worker output",
                          "[OK] native threads, global GC heap and synchronization"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="thread_features.ml (native threads + synchronization)", status="SKIP",
                                        details="thread_features.ml not found"))

    if thread_concurrent_start_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="Thread.Start atomically claims a one-shot thread object",
            mlc_runner=mlc_runner, ml_path=thread_concurrent_start_ml,
            must_contain=["[OK] atomic same-object Thread.Start"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(
            name="Thread.Start atomically claims a one-shot thread object", status="SKIP",
            details="thread_concurrent_start.ml not found"))

    if thread_lifecycle_races_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="Thread lifecycle publication, id and close operations are race-safe",
            mlc_runner=mlc_runner, ml_path=thread_lifecycle_races_ml,
            must_contain=["[OK] thread lifecycle publication and cleanup races"],
            timeout_compile_s=120, timeout_run_s=180))
    else:
        tests.append(lambda: TestResult(
            name="Thread lifecycle publication, id and close operations are race-safe", status="SKIP",
            details="thread_lifecycle_races.ml not found"))

    if tlab_shared_heap_ml is not None:
        tests.append(lambda: test_tlab_shared_heap_codegen(
            name="tlab_shared_heap.ml (thread-local allocation buffers)",
            mlc_runner=mlc_runner, ml_path=tlab_shared_heap_ml))
    else:
        tests.append(lambda: TestResult(
            name="tlab_shared_heap.ml (thread-local allocation buffers)", status="SKIP",
            details="tlab_shared_heap.ml not found"))

    if gc_back_to_back_safepoint_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="gc_back_to_back_safepoint.ml (GC resume publication)",
            mlc_runner=mlc_runner, ml_path=gc_back_to_back_safepoint_ml,
            must_contain=["[OK] back-to-back GC safepoint state publication"],
            timeout_compile_s=120, timeout_run_s=30))
    else:
        tests.append(lambda: TestResult(
            name="gc_back_to_back_safepoint.ml (GC resume publication)", status="SKIP",
            details="gc_back_to_back_safepoint.ml not found"))

    if threading_stdlib_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="threading_stdlib.ml (thread-safe stdlib)",
            mlc_runner=mlc_runner, ml_path=threading_stdlib_ml,
            must_contain=["[OK] thread-safe stdlib collections and synchronization primitives"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="threading_stdlib.ml (thread-safe stdlib)", status="SKIP",
                                        details="threading_stdlib.ml not found"))

    if thread_pool_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="thread_pool.ml (arguments + logical ids + worker pool)",
            mlc_runner=mlc_runner, ml_path=thread_pool_ml,
            must_contain=["[OK] thread arguments, logical ids and managed thread pool"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="thread_pool.ml (arguments + logical ids + worker pool)", status="SKIP",
                                        details="thread_pool.ml not found"))

    if synchronized_lock_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="synchronized(lock) (fine-grained critical section + return cleanup)",
            mlc_runner=mlc_runner, ml_path=synchronized_lock_ml,
            must_contain=["[OK] fine-grained synchronized(lock)"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="synchronized(lock) (fine-grained critical section)", status="SKIP",
                                        details="synchronized_lock.ml not found"))

    if task_channel_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="task_channel.ml (future + cancellation + bounded channel)",
            mlc_runner=mlc_runner, ml_path=task_channel_ml,
            must_contain=["[OK] tasks, futures, cancellation and bounded channels"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="task_channel.ml (future + cancellation + bounded channel)", status="SKIP",
                                        details="task_channel.ml not found"))

    if synchronized_lock_invalid_exit_ml is not None:
        tests.append(lambda: test_compile_expected_fail(
            name="synchronized(lock): break/continue boundary rejected", mlc_runner=mlc_runner,
            entry_ml=synchronized_lock_invalid_exit_ml,
            must_contain_err="break/continue cannot leave synchronized(lock)"))
    else:
        tests.append(lambda: TestResult(name="synchronized(lock): invalid boundary exit", status="SKIP",
                                        details="synchronized_lock_invalid_exit.ml not found"))

    if type_checks_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="type_checks.ml (exhaustive public is-type categories)",
            mlc_runner=mlc_runner, ml_path=type_checks_ml,
            must_contain=["[OK] exhaustive public is-type categories"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="type_checks.ml (exhaustive public is-type categories)", status="SKIP",
                                        details="type_checks.ml not found"))

    tests.append(lambda: test_program_no_fail(
        name="method_globals.ml (root and module globals in methods)",
        mlc_runner=mlc_runner, ml_path=tests_root / "method_globals.ml",
        must_contain=["[OK] method globals"], timeout_compile_s=120, timeout_run_s=120))

    for flow_fixture, marker in (("type_flow_context.ml", "[OK] type-flow function context"),
                                 ("type_flow_rebinding.ml", "[OK] callable rebinding type flow")):
        tests.append(lambda fixture=flow_fixture, text=marker: test_program_no_fail(
            name=fixture, mlc_runner=mlc_runner, ml_path=tests_root / fixture,
            must_contain=[text], timeout_compile_s=120, timeout_run_s=120))
    tests.append(lambda: test_program_no_fail(
        name="gui_input.ml (empty input without console code)", mlc_runner=mlc_runner,
        ml_path=tests_root / "gui_input.ml", must_contain=[], extra_args=["--subsystem", "windows"],
        stdin_text="must not be read\n", require_ok_marker=False, timeout_compile_s=120, timeout_run_s=30))

    if member_callable_direct_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="member_callable_direct.ml (callable struct member)",
            mlc_runner=mlc_runner, ml_path=member_callable_direct_ml,
            must_contain=["[OK] callable struct member"],
            timeout_compile_s=120, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="member_callable_direct.ml (callable struct member)", status="SKIP",
                                        details="member_callable_direct.ml not found"))

    if codegen_phase_gc_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="codegen_phase_gc.ml (phased compiler GC roots)",
            mlc_runner=mlc_runner, ml_path=codegen_phase_gc_ml,
            must_contain=["[OK] phased codegen"],
            timeout_compile_s=180, timeout_run_s=120))
    else:
        tests.append(lambda: TestResult(name="codegen_phase_gc.ml (phased compiler GC roots)", status="SKIP",
                                        details="codegen_phase_gc.ml not found"))

    if compiler_gc_liveness_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="compiler_gc_liveness.ml (target/compiler GC isolation)",
            mlc_runner=mlc_runner, ml_path=compiler_gc_liveness_ml,
            must_contain=["[OK] compiler GC liveness"],
            timeout_compile_s=180, timeout_run_s=120,
            extra_args=["--gc-limit", "1m"]))
    else:
        tests.append(lambda: TestResult(name="compiler_gc_liveness.ml (target/compiler GC isolation)", status="SKIP",
                                        details="compiler_gc_liveness.ml not found"))

    if thread_invalid_entry_ml is not None:
        tests.append(lambda: test_compile_expected_fail(
            name="threads: entry function arity rejected", mlc_runner=mlc_runner,
            entry_ml=thread_invalid_entry_ml, must_contain_err="must have zero or one parameter"))
    else:
        tests.append(lambda: TestResult(name="threads: entry function arity rejected", status="SKIP",
                                        details="thread_invalid_entry.ml not found"))

    if thread_invalid_synchronized_local_ml is not None:
        tests.append(lambda: test_compile_expected_fail(
            name="synchronization: local declaration rejected", mlc_runner=mlc_runner,
            entry_ml=thread_invalid_synchronized_local_ml,
            must_contain_err="synchronized variables may only be declared at top level or in a namespace"))
    else:
        tests.append(lambda: TestResult(name="synchronization: local declaration rejected", status="SKIP",
                                        details="thread_invalid_synchronized_local.ml not found"))

    # Periodic GC smoke test (allocation-pressure trigger)
    if gc_periodic_ml is not None:
        tests.append(lambda: test_program_no_fail(name="gc_periodic_test.ml (gc periodic)", mlc_runner=mlc_runner,
                                                  ml_path=gc_periodic_ml,
                                                  must_contain=["=== GC PERIODIC ===", "=== DONE ==="],
                                                  timeout_compile_s=120, timeout_run_s=120, ))
    else:
        tests.append(lambda: TestResult(name="gc_periodic_test.ml (gc periodic)", status="SKIP",
                                        details="gc_periodic_test.ml not found"))

    if gc_reference_write_roots_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="gc_reference_write_roots.ml (constructor/member/array roots)",
            mlc_runner=mlc_runner,
            ml_path=gc_reference_write_roots_ml,
            must_contain=["[OK] gc_reference_write_roots: PASS"],
            timeout_compile_s=120,
            timeout_run_s=120,
            extra_args=["--gc-limit", "1", "--heap-reserve", "16m",
                        "--heap-commit", "64k", "--heap-grow", "64k"],
        ))
    else:
        tests.append(lambda: TestResult(
            name="gc_reference_write_roots.ml (constructor/member/array roots)",
            status="SKIP", details="gc_reference_write_roots.ml not found"))

    if gc_nested_graph_roots_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="gc_nested_graph_roots.ml (BSP-shaped deep graph roots)",
            mlc_runner=mlc_runner,
            ml_path=gc_nested_graph_roots_ml,
            must_contain=["[OK] gc_nested_graph_roots: PASS"],
            timeout_compile_s=180,
            timeout_run_s=180,
            extra_args=["--gc-limit", "4m", "--heap-reserve", "256m",
                        "--heap-commit", "4m", "--heap-grow", "4m"],
        ))
    else:
        tests.append(lambda: TestResult(
            name="gc_nested_graph_roots.ml (BSP-shaped deep graph roots)",
            status="SKIP", details="gc_nested_graph_roots.ml not found"))

    if gc_float_call_roots_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="gc_float_call_roots.ml (boxed float graph and bitmap reuse)",
            mlc_runner=mlc_runner,
            ml_path=gc_float_call_roots_ml,
            must_contain=["[OK] gc_float_call_roots: PASS"],
            timeout_compile_s=180,
            timeout_run_s=180,
            extra_args=["--gc-limit", "1", "--heap-reserve", "64m",
                        "--heap-commit", "1m", "--heap-grow", "1m"],
        ))
    else:
        tests.append(lambda: TestResult(
            name="gc_float_call_roots.ml (boxed float graph and bitmap reuse)",
            status="SKIP", details="gc_float_call_roots.ml not found"))

    # New error/try semantics (unhandled errors + reserved identifiers)
    tests.append(lambda: test_unhandled_error_top_level(name="unhandled error: top-level abort", mlc_runner=mlc_runner))
    tests.append(lambda: test_unhandled_error_main_return(name="unhandled error: main(args) return abort",
                                                          mlc_runner=mlc_runner))
    tests.append(lambda: test_unhandled_error_origin_top_level(name="unhandled error: origin (top-level)",
                                                               mlc_runner=mlc_runner))
    tests.append(lambda: test_unhandled_error_origin_main_return(name="unhandled error: origin (main return)",
                                                                 mlc_runner=mlc_runner))
    tests.append(lambda: test_unhandled_error_origin_omitted_when_cleared(name="unhandled error: origin omitted",
                                                                          mlc_runner=mlc_runner))
    tests.append(lambda: test_reserved_identifiers(name="reserved identifiers: try/error", mlc_runner=mlc_runner))

    # Diagnostics: keep-going (multi-error reporting)
    tests.append(lambda: test_keep_going_reports_multiple_errors(name="keep-going: reports multiple errors", mlc_runner=mlc_runner))
    tests.append(lambda: test_keep_going_respects_max_errors(name="keep-going: respects --max-errors", mlc_runner=mlc_runner))

    tests.append(lambda: test_member_call_arity_error_message(
        name="diagnostics: member-call arity reports expected", mlc_runner=mlc_runner))

    tests.append(lambda: test_program_no_fail(
        name="runtime: rebound global function uses replacement",
        mlc_runner=mlc_runner,
        ml_path=global_function_rebind_ml,
        must_contain=["global function rebind [OK]"],
    ) if global_function_rebind_ml is not None else TestResult(
        name="runtime: rebound global function uses replacement",
        status="SKIP",
        details="global_function_rebind.ml not found",
    ))

    tests.append(lambda: test_asm_listing_cli(name="CLI: assembly/PE/data listing", mlc_runner=mlc_runner))
    tests.append(lambda: test_project_manifest_cli(name="CLI: project manifest + incremental cache",
                                                   mlc_runner=mlc_runner))
    tests.append(lambda: test_conditional_compilation_cli(
        name="conditional compilation: options, branches, diagnostics",
        mlc_runner=mlc_runner,
        tests_root=tests_root,
    ))

    tests.append(lambda: test_program_no_fail(
        name="defer: LIFO, capture, conditional and return cleanup",
        mlc_runner=mlc_runner,
        ml_path=tests_root / "defer_features.ml",
        must_contain=["77", "20", "30", "10"],
    ))

    tests.append(lambda: test_program_no_fail(
        name="extern ABI: out annotation preserves callable arity",
        mlc_runner=mlc_runner,
        ml_path=tests_root / "extern_abi_validation_valid.ml",
        must_contain=["extern out ABI [OK]"],
    ))
    tests.append(lambda: test_compile_expected_fail(
        name="extern ABI: invalid struct field rejected",
        mlc_runner=mlc_runner,
        entry_ml=tests_root / "extern_abi_validation_bad_field.ml",
        must_contain_err="unsupported or optional field type 'float'",
    ))
    tests.append(lambda: test_compile_expected_fail(
        name="extern ABI: out parameters must be trailing",
        mlc_runner=mlc_runner,
        entry_ml=tests_root / "extern_abi_validation_bad_out_order.ml",
        must_contain_err="out-parameters must appear at the end",
    ))
    tests.append(lambda: test_compile_expected_fail(
        name="extern ABI: unsupported parameter type rejected",
        mlc_runner=mlc_runner,
        entry_ml=tests_root / "extern_abi_validation_bad_param.ml",
        must_contain_err="unsupported ABI type",
    ))
    tests.append(lambda: test_program_no_fail(
        name="extern ABI: implicit struct out value",
        mlc_runner=mlc_runner,
        ml_path=tests_root / "extern_out_runtime.ml",
        must_contain=["true", "int"],
    ))

    if aes_ml is not None:
        tests.append(lambda: test_aes_kat(name="aes128_ecb_nist_kat.ml (AES-128 ECB NIST KAT)", mlc_runner=mlc_runner,
                                          aes_ml=aes_ml))
    else:
        tests.append(lambda: TestResult(name="aes128_ecb_nist_kat.ml (AES-128 ECB NIST KAT)", status="SKIP",
                                        details="aes128_ecb_nist_kat.ml not found"))

    if ns_main is not None:
        tests.append(
            lambda: test_program_no_fail(name="ns/import framework (basic)", mlc_runner=mlc_runner, ml_path=ns_main,
                                         must_contain=["=== NS/IMPORT BASIC ===", "fubar.a() [OK]", "fubar.b() [OK]",
                                                       "=== DONE ==="], timeout_compile_s=120, timeout_run_s=120, ))
    else:
        # Fallback: generate a minimal ns/import test if we can find fubar.ml + testlib.ml
        fubar = find_file_by_name(tests_root, "fubar.ml")
        if fubar is not None and testlib_ml is not None:
            def _gen_ns_basic() -> TestResult:
                with tempfile.TemporaryDirectory(prefix="mltests_") as td:
                    td_path = Path(td)
                    main_gen = td_path / "ns_basic.ml"
                    fubar_abs = str(fubar.resolve()).replace("\\", "\\\\")
                    testlib_abs = str(testlib_ml.resolve()).replace("\\", "\\\\")
                    main_gen.write_text("\n".join(
                        [f'import "{testlib_abs}"', f'import "{fubar_abs}"', 'print "=== NS/IMPORT BASIC ==="',
                         'assertEq(fubar.a(), 1, "fubar.a()")', 'assertEq(fubar.b(), 2, "fubar.b()")',
                         'print "=== DONE ==="', ]) + "\n", encoding="utf-8", )
                    return test_program_no_fail(name="ns/import framework (generated basic)", mlc_runner=mlc_runner,
                                                ml_path=main_gen,
                                                must_contain=["=== NS/IMPORT BASIC ===", "fubar.a() [OK]",
                                                              "fubar.b() [OK]", "=== DONE ==="], timeout_compile_s=120,
                                                timeout_run_s=120, )

            tests.append(_gen_ns_basic)
        else:
            tests.append(lambda: TestResult(name="ns/import framework (basic)", status="SKIP",
                                            details="ns import main.ml not found"))

    # package directive (compile-time qualification)
    tests.append(lambda: test_package_basic(name="package directive (basic)", mlc_runner=mlc_runner))
    tests.append(lambda: test_package_dotted(name="package directive (dotted)", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_as_alias(name="import: as alias", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_alias_scopes_are_file_local(
        name="import: alias scopes are file-local", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_alias_not_visible_to_importers(
        name="import: alias does not leak to importers", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_alias_duplicate_same_file_rejected(
        name="import: duplicate alias in one file rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_module_package_mismatch(name="import: module/package mismatch rejected",
                                                             mlc_runner=mlc_runner))
    tests.append(
        lambda: test_import_package_path_mismatch(name="import: package/path mismatch rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_alias_file_skips_package_path_check(
        name="import: aliased file import skips package-path check", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_include_paths(name="import: include paths (-I)", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_ambiguous_include_paths(name="import: ambiguous include paths rejected",
                                                             mlc_runner=mlc_runner))
    tests.append(lambda: test_package_not_first(name="package: must be first", mlc_runner=mlc_runner))
    tests.append(lambda: test_package_duplicate(name="package: duplicate rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_main_in_package(name="package: main(args) forbidden", mlc_runner=mlc_runner))

    # namespace improvements
    tests.append(lambda: test_namespace_dotted(name="namespace: dotted", mlc_runner=mlc_runner))
    tests.append(lambda: test_namespace_nested(name="namespace: nested", mlc_runner=mlc_runner))

    tests.append(lambda: test_import_cycle_allowed(name="import: cycle allowed (a.ml <-> b.ml)",
                                                  mlc_runner=mlc_runner))
    tests.append(lambda: test_import_self_ignored(name="import: self-import ignored", mlc_runner=mlc_runner))
    tests.append(lambda: test_module_init_order(name="module init: import order + before main", mlc_runner=mlc_runner))
    tests.append(lambda: test_module_init_once_in_cycle(name="module init: once per module in cycle", mlc_runner=mlc_runner))
    tests.append(lambda: test_program_no_fail(
        name="package globals: explicit writer and implicit readers",
        mlc_runner=mlc_runner,
        ml_path=tests_root / "package_global_resolution" / "main.ml",
        must_contain=["package global resolution [OK]"],
    ))
    tests.append(lambda: test_program_no_fail(
        name="extern/user basename collision remains package-qualified",
        mlc_runner=mlc_runner,
        ml_path=tests_root / "extern_user_name_collision" / "main.ml",
        must_contain=["extern/user basename collision [OK]"],
    ))

    # Negative: imported module must be declaration-only
    if lib_bad is not None:
        tests.append(
            lambda: test_import_decl_only_violation(name="imported module must be declaration-only (lib_bad.ml)",
                                                    mlc_runner=mlc_runner, lib_bad=lib_bad))
    else:
        tests.append(lambda: TestResult(name="imported module must be declaration-only (lib_bad.ml)", status="SKIP",
                                        details="lib_bad.ml not found"))

    # Negative: user function call must match parameter arity
    tests.append(
        lambda: test_call_arity_mismatch(name="function call arity mismatch (foo expects 0)", mlc_runner=mlc_runner))

    # Negative: unknown enum variant should be a compile-time error
    tests.append(lambda: test_enum_unknown_variant(name="enum: unknown variant (Color.Nope)", mlc_runner=mlc_runner))

    # Negative: duplicate enum variants should be rejected
    tests.append(
        lambda: test_enum_duplicate_variant(name="enum: duplicate variant (Color.Red twice)", mlc_runner=mlc_runner))

    # Const / value-enum / constexpr import regressions
    tests.append(
        lambda: test_import_constexpr_ok(name="import: constexpr initializers accepted", mlc_runner=mlc_runner))
    tests.append(lambda: test_const_reassign_rejected(name="const: reassign rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_compile_expected_fail(
        name="constexpr: boolean arithmetic rejected", mlc_runner=mlc_runner,
        entry_ml=mlc_runner.parent / "tests" / "constexpr_bool_arithmetic_invalid.ml",
        must_contain_err="not constexpr-evaluable"))
    tests.append(lambda: test_enum_autoinc_ignores_strings(name="enum: auto-increment ignores strings",
                                                           mlc_runner=mlc_runner))
    tests.append(lambda: test_no_newlines_required(name="syntax: newlines not required", mlc_runner=mlc_runner))
    tests.append(lambda: test_typequalified_instance_method_uses_this_rejected(
        name="struct methods: type-qualified call uses this rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_import_initializer_behavior(name="import: constexpr const initializer required",
                                                    mlc_runner=mlc_runner, kind="const"))
    tests.append(
        lambda: test_import_initializer_behavior(name="import: runtime global initializer allowed",
                                                   mlc_runner=mlc_runner, kind="global"))

    # main(args) entrypoint tests
    tests.append(
        lambda: test_main_args_and_exitcode(name="main(args): argv -> array<string> + exitcode", mlc_runner=mlc_runner))
    tests.append(lambda: test_main_void_exit0(name="main(args): void return exits 0", mlc_runner=mlc_runner))

    # Negative: main signature / placement checks
    tests.append(lambda: test_main_bad_arity0(name="main(args): arity 0 rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_main_bad_arity2(name="main(args): arity 2 rejected", mlc_runner=mlc_runner))
    tests.append(lambda: test_main_in_namespace(name="main(args): must be top-level", mlc_runner=mlc_runner))

    # Heap CLI config tests (reserve/commit flags)
    tests.append(lambda: test_heap_cli_config_applied(name="heap CLI: reserve/commit applied", mlc_runner=mlc_runner))
    tests.append(lambda: test_heap_cli_invalid_size(name="heap CLI: invalid size rejected", mlc_runner=mlc_runner))

    # Optional: namespace struct constructor
    tests.append(
        lambda: test_ns_struct_optional(name="ns/import struct constructor (geom.Point)", mlc_runner=mlc_runner,
                                        geom_ml=geom_ml, testlib_ml=testlib_ml))

    tests.append(lambda: test_extern_namespaced(name="extern: namespaced + import-as alias", mlc_runner=mlc_runner))

    if native_bytes_ptr_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="native interop: nativeBytesPtr",
            mlc_runner=mlc_runner,
            ml_path=native_bytes_ptr_ml,
            must_contain=["=== NATIVE BYTES PTR ===", "nativeBytesPtr payload write [OK]", "=== DONE ==="],
        ))
    else:
        tests.append(lambda: TestResult(name="native interop: nativeBytesPtr", status="SKIP",
                                        details="native_bytes_ptr_smoke.ml not found"))

    if native_raw_value_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="native interop: raw value roundtrip",
            mlc_runner=mlc_runner,
            ml_path=native_raw_value_ml,
            must_contain=["=== NATIVE RAW VALUE ===", "nativeValueFromRaw roundtrip [OK]", "=== DONE ==="],
        ))
    else:
        tests.append(lambda: TestResult(name="native interop: raw value roundtrip", status="SKIP",
                                        details="native_raw_value_smoke.ml not found"))

    if gc_interior_pointer_bounds_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="GC: conservative interior pointer bounds",
            mlc_runner=mlc_runner,
            ml_path=gc_interior_pointer_bounds_ml,
            must_contain=["[OK] GC bounds conservative interior pointers"],
        ))
    else:
        tests.append(lambda: TestResult(name="GC: conservative interior pointer bounds", status="SKIP",
                                        details="gc_interior_pointer_bounds.ml not found"))

    if native_callback_wndproc_ml is not None:
        tests.append(lambda: test_program_no_fail(
            name="native interop: WNDPROC callback",
            mlc_runner=mlc_runner,
            ml_path=native_callback_wndproc_ml,
            must_contain=["=== NATIVE CALLBACK WNDPROC ===", "nativeCallback wndproc result [OK]", "=== DONE ==="],
        ))
    else:
        tests.append(lambda: TestResult(name="native interop: WNDPROC callback", status="SKIP",
                                        details="native_callback_wndproc_smoke.ml not found"))

    # Runtime: array(size[, fill]) initializer forms
    tests.append(lambda: test_array_initializer_builtin(
        name="array init: array(size[, fill])", mlc_runner=mlc_runner))

    # Runtime: callable values (user/builtin/struct) + GC
    tests.append(
        lambda: test_callable_values_runtime(name="callables: user+builtin+struct values + GC", mlc_runner=mlc_runner))
    tests.append(lambda: test_nested_closure_runtime(name="closures: nested values + tiny string cache + GC",
                                                     mlc_runner=mlc_runner))

    # Runtime: call profiling (--profile-calls)
    tests.append(lambda: test_call_profile_counts(name="call profile: callStats() + counters", mlc_runner=mlc_runner))

    # Runtime: trace-calls must preserve argument registers
    tests.append(lambda: test_trace_calls_preserves_params(name="trace calls: preserves params", mlc_runner=mlc_runner))

    # Runtime: extern stubs are first-class values
    tests.append(lambda: test_extern_value_runtime(name="extern: value semantics + GC", mlc_runner=mlc_runner))
    tests.append(lambda: test_extern_out_value_runtime(name="extern: out value keeps full arity", mlc_runner=mlc_runner))
    tests.append(lambda: test_for_reentrant_runtime(name="for: reentrant state isolation", mlc_runner=mlc_runner))
    tests.append(lambda: test_foreach_reentrant_runtime(name="foreach: reentrant state isolation", mlc_runner=mlc_runner))
    tests.append(lambda: test_foreach_gc_root_runtime(name="foreach: iterable survives gc", mlc_runner=mlc_runner))
    tests.append(lambda: test_codegen_plus_minus_one_fastpaths(name="codegen: +/-1 fast paths in user main",
                                                              mlc_runner=mlc_runner))
    tests.append(lambda: test_nested_call_in_binary_expr_runtime(name="runtime: nested call inside binary expression",
                                                                 mlc_runner=mlc_runner))
    tests.append(lambda: test_codegen_small_const_for_unroll(name="codegen: small const for loops unrolled",
                                                             mlc_runner=mlc_runner))
    tests.append(lambda: test_codegen_optimization_bundle(name="codegen: optimization bundle regressions",
                                                           mlc_runner=mlc_runner))
    tests.append(lambda: test_compaction_unit_modules(
        name="codegen: compaction, assembler and packing unit modules", tests_root=tests_root))
    tests.append(lambda: test_program_no_fail(
        name="stdlib: resource-owning OOP services",
        mlc_runner=mlc_runner, ml_path=tests_root / "stdlib_oop_services.ml",
        must_contain=["STD OOP SERVICES [OK]"],
        timeout_compile_s=120, timeout_run_s=120))
    tests.append(lambda: test_program_no_fail(
        name="packing: OOP and imported library workload",
        mlc_runner=mlc_runner, ml_path=tests_root / "native_packing_workload.ml",
        must_contain=["native pack 17"],
        timeout_compile_s=120, timeout_run_s=120))
    tests.append(lambda: test_linux_shared_packing(
        name="packing: Linux shared object roundtrip and load",
        mlc_runner=mlc_runner, tests_root=tests_root))
    tests.append(lambda: test_program_no_fail(
        name="codegen: proven check elision preserves contracts and errors",
        mlc_runner=mlc_runner, ml_path=tests_root / "proven_check_elision.ml",
        must_contain=["PROVEN CHECK ELISION [OK]"],
        timeout_compile_s=120, timeout_run_s=120))
    tests.append(lambda: test_program_no_fail(
        name="codegen: proven check elision preserves custom typeof effects",
        mlc_runner=mlc_runner, ml_path=tests_root / "proven_check_elision_typeof.ml",
        must_contain=["PROVEN CHECK TYPEOF [OK]"],
        timeout_compile_s=120, timeout_run_s=120))
    for fixture, marker, title in (
            ("typed_numeric_temporary_inline", "TYPED NUMERIC TEMPORARY INLINE [OK]",
             "typed numeric temporary inlining preserves public call contracts"),
            ("typed_local_custom_typeof", "TYPED LOCAL CUSTOM TYPEOF [OK]",
             "typed local guard preserves custom typeof effects"),
            ("typed_float_temporary_inline", "TYPED FLOAT TEMPORARY INLINE [OK]",
             "typed float temporary fusion preserves normalization and contracts"),
            ("typed_float_temporary_typeof", "TYPED FLOAT TEMPORARY TYPEOF [OK]",
             "typed float fusion preserves custom typeof effects"),
            ("numeric_typeflow_boxing", "NUMERIC TYPEFLOW BOXING [OK]",
             "numeric type flow and bounded float boxing"),
            ("numeric_typeflow_typeof", "NUMERIC TYPEFLOW TYPEOF [OK]",
             "numeric type flow preserves custom typeof"),
            ("numeric_typeflow_tofloat", "NUMERIC TYPEFLOW TOFLOAT [OK]",
             "numeric type flow preserves custom toFloat"),
            ("numeric_nullable_boxing", "NUMERIC NULLABLE BOXING [OK]",
             "nullable numeric candidates and guarded float RHS"),
            ("numeric_nullable_typeof", "NUMERIC NULLABLE TYPEOF [OK]",
             "nullable candidates preserve custom typeof"),
            ("numeric_nullable_tofloat", "NUMERIC NULLABLE TOFLOAT [OK]",
             "nullable candidates preserve custom toFloat"),
            ("numeric_float_tree", "NUMERIC FLOAT TREE [OK]",
             "bounded float trees preserve intermediate normalization"),
            ("numeric_float_tree_typeof", "NUMERIC FLOAT TREE TYPEOF [OK]",
             "bounded float trees preserve custom typeof"),
            ("numeric_float_tree_tofloat", "NUMERIC FLOAT TREE TOFLOAT [OK]",
             "bounded float trees preserve custom toFloat"),
            ("numeric_float_loop", "NUMERIC FLOAT LOOP [OK]",
             "counted float loops preserve transactional state and roots"),
            ("numeric_float_loop_typeof", "NUMERIC FLOAT LOOP TYPEOF [OK]",
             "counted float loops preserve custom typeof"),
            ("numeric_float_loop_threads", "NUMERIC FLOAT LOOP THREADS [OK]",
             "counted float loops retain threaded polls"),
            ("numeric_float_nested", "NUMERIC FLOAT NESTED [OK]",
             "nested float loops preserve compound conditions and reentry"),
            ("numeric_float_nested_typeof", "NUMERIC FLOAT NESTED TYPEOF [OK]",
             "nested float loops preserve custom typeof"),
            ("numeric_float_nested_threads", "NUMERIC FLOAT NESTED THREADS [OK]",
             "nested float loops retain threaded polls"),
            ("numeric_float_cache", "NUMERIC FLOAT CACHE [OK]",
             "float loop caches preserve scratch, rollback and promoted values"),
            ("gc_allocation_totals", "GC TOTALS checks=15 failures=0",
             "all allocation paths and full-stop collector timing"),
            ("gc_allocation_totals_threads", "GC TOTALS THREADS [OK]",
             "atomic totals across concurrent TLAB allocations"),
            ("thread_default_reference", "THREAD DEFAULT REFERENCE [OK]",
             "default-only thread factory retains TLS and allocator synchronization"),
            ("gc_stats_default_reference", "GC DEFAULT REFERENCE [OK]",
             "default-only first-class references retain GC statistics"),
            ("numeric_nan_normalization", "NUMERIC NAN NORMALIZATION [OK]",
             "NaN remains unordered through all numeric normalizers"),
            ("numeric_float_consumer", "NUMERIC FLOAT CONSUMER [OK]",
             "float loop consumers preserve canonicalization and strict roots")):
        tests.append(lambda fixture=fixture, marker=marker, title=title: test_program_no_fail(
            name="codegen: " + title,
            mlc_runner=mlc_runner, ml_path=tests_root / (fixture + ".ml"),
            must_contain=[marker], timeout_compile_s=120, timeout_run_s=120,
            require_ok_marker="[OK]" in marker))
    tests.append(lambda: test_program_no_fail(
        name="codegen: dynamic ordered comparisons and error joins",
        mlc_runner=mlc_runner, ml_path=tests_root / "ordered_comparison.ml",
        must_contain=["[OK] dynamic ordered comparisons"],
        timeout_compile_s=120, timeout_run_s=120))
    tests.append(lambda: test_program_no_fail(
        name="codegen: scalar roots, escape safety and register lifetimes",
        mlc_runner=mlc_runner, ml_path=tests_root / "optimizer_safety.ml",
        must_contain=["982104", "OPTIMIZER SAFETY [OK]"],
        timeout_compile_s=120, timeout_run_s=120))
    tests.append(lambda: test_codegen_box_float_safepoint_spill(
        name="codegen: box-float XMM0 safepoint spill", mlc_runner=mlc_runner))
    tests.append(lambda: test_immediate_array_runtime(name="arrays: immediate layout + upgrade semantics", mlc_runner=mlc_runner))
    tests.append(lambda: test_codegen_literal_query_fastpaths(name="codegen: literal len/typeof/typeName fast paths",
                                                              mlc_runner=mlc_runner))
    tests.append(lambda: test_codegen_young_gc_heuristic_present(name="codegen: young-allocation gc heuristic emitted",
                                                                  mlc_runner=mlc_runner))
    tests.append(lambda: test_codegen_gc_cli_limits_reach_data(name="codegen: GC CLI limits initialize runtime",
                                                                mlc_runner=mlc_runner))
    tests.append(lambda: test_heap_growth_precedes_emergency_gc(name="runtime: heap growth precedes emergency GC",
                                                                 mlc_runner=mlc_runner))
    tests.append(lambda: test_heap_shrink_runtime(name="runtime: heap shrink decommits unused pages",
                                                   mlc_runner=mlc_runner))

    # Run
    only = (args.only or "").lower() if args.only else None
    results: list[TestResult] = []
    for t in tests:
        if only:
            # Most thunks contain their user-facing name as a literal. Thunks
            # registered in a loop capture it as a default argument instead.
            # Inspect both forms before invocation; filtering the TestResult
            # afterwards would still execute the entire suite.
            candidates = list(t.__code__.co_consts)
            candidates.extend(t.__defaults__ or ())
            candidates.extend((t.__kwdefaults__ or {}).values())
            names = (value.lower() for value in candidates if isinstance(value, str))
            if not any(only in value for value in names):
                continue
        r = t()
        results.append(r)

    # Report
    passed = [r for r in results if r.status == "PASS"]
    failed = [r for r in results if r.status == "FAIL"]
    skipped = [r for r in results if r.status == "SKIP"]

    def print_one(r: TestResult) -> None:
        if r.status == "PASS":
            st = _c(r.status, ANSI_GREEN, color_enabled)
        elif r.status == "FAIL":
            st = _c(r.status, ANSI_RED, color_enabled)
        elif r.status == "SKIP":
            st = _c(r.status, ANSI_YELLOW, color_enabled)
        else:
            st = r.status

        print(f"[{st}] {r.name}")
        if r.details:
            print("  " + r.details.replace("\n", "\n  "))
        if args.verbose and (r.stdout or r.stderr):
            if r.stdout:
                print("  --- stdout ---")
                print("\n".join("  " + ln for ln in normalize_out(r.stdout).splitlines()))
            if r.stderr:
                print("  --- stderr ---")
                print("\n".join("  " + ln for ln in normalize_out(r.stderr).splitlines()))
        elif r.status == "FAIL":
            # Show tail to keep it readable
            blob = normalize_out((r.stdout or "") + "\n" + (r.stderr or ""))
            blob = blob.strip("\n")
            if blob:
                print("  --- output (tail) ---")
                print("\n".join("  " + ln for ln in tail(blob).splitlines()))

    for r in results:
        print_one(r)

    print("\n=== SUMMARY ===")
    print(f"{_c('PASS', ANSI_GREEN, color_enabled)}: {len(passed)}")
    print(f"{_c('FAIL', ANSI_RED, color_enabled)}: {len(failed)}")
    print(f"{_c('SKIP', ANSI_YELLOW, color_enabled)}: {len(skipped)}")

    if failed:
        print("\n" + _c("NOT OK", ANSI_RED, color_enabled))
        return 1
    if skipped and not args.allow_skip:
        print("\n" + _c("NOT OK", ANSI_RED, color_enabled) + " (some tests were skipped; use --allow-skip to ignore)")
        return 1

    print("\n" + _c("OK", ANSI_GREEN, color_enabled))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
