"""Exercise the native FFI on Windows and WSL Ubuntu with real C callees.

Pass one or more compiler paths. WSL needs cc and x86_64-w64-mingw32-gcc.
"""
from pathlib import Path
import argparse
import os
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent
WSL = ["wsl.exe", "-d", "Ubuntu", "--"]


def run(cmd):
    result = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=90)
    if result.returncode:
        raise RuntimeError(f"{cmd!r}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def linux_path(path):
    return run([*WSL, "wslpath", "-a", "-u", path.resolve().as_posix()]).strip()


def check(compiler, work, platform):
    windows = platform == "windows-x64"
    native = work / ("fixture.dll" if windows else "fixture.so")
    run([*WSL, "x86_64-w64-mingw32-gcc" if windows else "cc", "-shared", "-fPIC",
         linux_path(FIXTURES / "fixture.c"), "-o", linux_path(native)])
    compile_with = [sys.executable, "-B", compiler] if compiler.suffix == ".py" else [compiler]
    exe = work / ("app.exe" if windows else "app")
    smoke_args = [exe, native, str(Path(os.environ["SystemRoot"]) / "System32/kernel32.dll")]
    if not windows:
        smoke_args = [*WSL, linux_path(exe), linux_path(native)]
    for pipeline in ["--no-object-pipeline", "--object-pipeline"]:
        extra = ["--gc-concurrent"] if windows else []
        run([*compile_with, FIXTURES / "native.ml", exe, "-I", ROOT, "--target", platform,
             pipeline, *extra])
        assert "[OK] typed native calls and callbacks" in run(smoke_args)
    if windows:
        for pipeline in ["--no-object-pipeline", "--object-pipeline"]:
            run([*compile_with, FIXTURES / "wide.ml", exe, "-I", ROOT, "--target",
                 platform, pipeline, "--gc-concurrent"])
            assert "[OK] Windows wide arguments" in run([exe])
            run([*compile_with, FIXTURES / "callback_runtime_bridge.ml", work / "bridge.dll",
                 "-I", ROOT, "--target", "win-lib", "--gc-limit", "256m"])
            run([*compile_with, FIXTURES / "callback_runtime_app.ml", exe,
                 "-I", ROOT, "--target", platform, pipeline, "--gc-limit", "256m"])
            assert "[OK] callback runtime ownership" in run([exe])
    run([*compile_with, FIXTURES / "modern.ml2", exe, "-I", ROOT, "--target", platform])
    assert "[OK] Modern native syntax" in run(smoke_args)
    libdir = work / "modules"
    libdir.mkdir()
    module = libdir / ("callback_module.dll" if windows else "libcallback_module.so")
    run([*compile_with, FIXTURES / "callback_module.ml", module,
         "-I", ROOT, "--target", "win-lib" if windows else "linux-lib"])
    driver = work / "module_app.ml"
    driver.write_bytes((FIXTURES / "module_app.ml").read_bytes())
    run([*compile_with, driver, exe, "-I", ROOT, "-I", libdir, "--target", platform])
    assert "[OK] callback retained by native code from a loaded MiniLang module" in run(smoke_args)

    errors = {
        "print nativeCall(0, \"i32(ptr)\")": "argument count",
        "sig = \"i32()\"\nprint nativeCall(0, sig)": "literal C signature",
        "function cb(a) return a end function\nprint nativeCallback(cb, \"i32(ptr,ptr)\")": "fixed-arity",
    }
    for source, expected in errors.items():
        bad = work / "bad.ml"
        bad.write_text(source + "\n", encoding="ascii")
        result = subprocess.run([*compile_with, bad, exe, "-I", ROOT, "--target", platform],
                                capture_output=True, text=True, timeout=90)
        assert result.returncode and expected in result.stdout + result.stderr, result
    print(f"[OK] {compiler.name} {platform}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiler", type=Path, nargs="+")
    args = parser.parse_args()
    for compiler in args.compiler:
        for platform in ["windows-x64", "linux-x64"]:
            with tempfile.TemporaryDirectory(prefix="minilang-ffi-") as work:
                check(compiler.resolve(), Path(work), platform)


if __name__ == "__main__":
    main()
