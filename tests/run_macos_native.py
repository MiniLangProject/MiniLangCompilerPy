#!/usr/bin/env python3
"""Compile, codesign-verify and execute acceptance fixtures on a real arm64 Mac.

Only the Python stdlib and macOS's codesign command are used. This is a test
runner, not an application dependency. It neither downloads dependencies nor
publishes artifacts. Files and executables live in one temporary directory.
"""
from __future__ import annotations

import argparse
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = (
    'examples/macos_managed.ml',
    'examples/macos_std_smoke.ml',
    'tests/language_class_features.ml',
    'tests/language_typed_arrays.ml',
    'tests/language_packed_array.ml',
    'tests/language_typed_bindings.ml',
    'tests/language_iterator.ml',
    'tests/language_async.ml',
    'tests/gc_async_fallback.ml',
    'tests/binary_memory_space.ml',
    'tests/threading_stdlib.ml',
)
EXTENDED = (
    'tests/gc_box_float_safepoint.ml',
    'tests/gc_float_call_roots.ml',
    'tests/thread_features.ml',
    'tests/thread_lifecycle_races.ml',
    'tests/crypto_cng.ml',
)


def run(command, *, cwd, timeout):
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=timeout)
    if result.stdout:
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.buffer.flush()
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
        sys.stderr.buffer.flush()
    if result.returncode:
        raise RuntimeError(f'exit {result.returncode}: {command[0]}')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, help='native compiler executable or mlc_win64.py')
    parser.add_argument('--extended', action='store_true', help='also run larger crypto and concurrent-GC fixtures')
    parser.add_argument('--timeout', type=int, default=180, help='seconds per compile/run (extended crypto may need more)')
    args = parser.parse_args()
    if sys.platform != 'darwin' or platform.machine().lower() not in ('arm64', 'aarch64'):
        parser.error('native acceptance requires macOS on Apple Silicon; no emulated pass is recorded')
    compiler = Path(args.compiler).expanduser().resolve()
    if not compiler.is_file():
        parser.error(f'compiler not found: {compiler}')
    codesign = shutil.which('codesign')
    if not codesign:
        parser.error('the macOS codesign verification tool is required')
    command = [sys.executable, str(compiler)] if compiler.suffix == '.py' else [str(compiler)]
    fixtures = BASE + (EXTENDED if args.extended else ())
    print(f'Native gate: macOS {platform.mac_ver()[0]}, {platform.machine()}, compiler {compiler}', flush=True)
    with tempfile.TemporaryDirectory(prefix='minilang-native-macos-') as name:
        scratch = Path(name)
        for index, fixture in enumerate(fixtures):
            source = ROOT / fixture
            if not source.is_file():
                raise RuntimeError(f'missing native acceptance fixture: {source}')
            output = scratch / f'case-{index}'
            print(f'[{index + 1}/{len(fixtures)}] {fixture}', flush=True)
            run(command + [str(source), str(output), '--target', 'macos-arm64', '-I', str(ROOT)],
                cwd=scratch, timeout=args.timeout)
            with output.open('rb') as binary:
                if binary.read(8) != bytes.fromhex('cffaedfe0c000001'):
                    raise RuntimeError(f'not an ARM64 Mach-O executable: {output}')
            run([codesign, '--verify', '--strict', str(output)], cwd=scratch, timeout=30)
            run([str(output)], cwd=scratch, timeout=args.timeout)
    print(f'PASS: {len(fixtures)} native fixtures. TLS, media and self-rebuild require their separate gates.', flush=True)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        raise SystemExit(1)
