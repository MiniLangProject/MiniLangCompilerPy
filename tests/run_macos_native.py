#!/usr/bin/env python3
"""Compile, codesign-verify and execute acceptance fixtures on a real arm64 Mac.

Only the Python stdlib and macOS's codesign command are used. This is a test
runner, not an application dependency. It neither downloads dependencies nor
publishes artifacts. Files and executables live in one temporary directory.
"""
from __future__ import annotations

import argparse
import ctypes
import plistlib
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
CONCURRENT = (
    ('tests/gc_macos_concurrent.ml', ('--gc-concurrent',), ()),
    ('tests/gc_macos_concurrent.ml', ('--gc-concurrent', '--gc-satb-limit', '64'), ('overflow',)),
    ('tests/gc_macos_frame.ml', ('--gc-concurrent', '--gc-lock-profile'), ()),
)

TOOLING_PROGRAM = '''function twice(value)
  return value * 2
end function
function main(args)
  print twice(21)
  return 0
end function
'''
LIBRARY_PROGRAM = '''function sum(left as i64, right as i64) returns i64
  return left + right
end function
'''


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


def verify_image(path, codesign, cwd):
    with path.open('rb') as binary:
        if binary.read(8) != bytes.fromhex('cffaedfe0c000001'):
            raise RuntimeError(f'not an ARM64 Mach-O image: {path}')
    run([codesign, '--verify', '--strict', str(path)], cwd=cwd, timeout=30)


def tooling_gate(command, scratch, codesign, timeout):
    source = scratch / 'tooling.ml'
    source.write_text(TOOLING_PROGRAM, encoding='utf-8')
    bundle = scratch / 'NativeGate.app'
    listing = scratch / 'native.asm'
    labels = scratch / 'native.labels'
    run(command + [str(source), str(bundle), '--target', 'macos-arm64',
                   '--subsystem', 'gui', '--debug-info', '--asm', '--asm-out', str(listing),
                   '--dump-labels', str(labels)], cwd=scratch, timeout=timeout)
    with (bundle / 'Contents' / 'Info.plist').open('rb') as handle:
        metadata = plistlib.load(handle)
    executable = bundle / 'Contents' / 'MacOS' / metadata['CFBundleExecutable']
    verify_image(executable, codesign, scratch)
    if run([str(executable)], cwd=scratch, timeout=timeout).stdout != b'42\n':
        raise RuntimeError('app executable returned the wrong result')
    if '.inst' not in listing.read_text() or '_start' not in labels.read_text():
        raise RuntimeError('native assembly listing or label dump is missing')

    # Compare complete signed images, not merely a cache-hit log message.
    output = scratch / 'cache-program'
    cache = scratch / 'function-cache'
    compile_command = command + [str(source), str(output), '--target', 'macos-arm64',
                                 '--incremental-cache', str(cache)]
    run(compile_command, cwd=scratch, timeout=timeout)
    first = output.read_bytes()
    run(compile_command, cwd=scratch, timeout=timeout)
    if first != output.read_bytes():
        raise RuntimeError('warm function cache changed the output image')
    verify_image(output, codesign, scratch)
    if run([str(output)], cwd=scratch, timeout=timeout).stdout != b'42\n':
        raise RuntimeError('cached program returned the wrong result')

    library_source = scratch / 'library.ml'
    library_source.write_text(LIBRARY_PROGRAM, encoding='utf-8')
    library_path = scratch / 'native-gate.dylib'
    run(command + [str(library_source), str(library_path), '--target', 'macos-arm64',
                   '--emit', 'library'], cwd=scratch, timeout=timeout)
    verify_image(library_path, codesign, scratch)
    library = ctypes.CDLL(str(library_path))
    library.sum.argtypes = [ctypes.c_int64, ctypes.c_int64]
    library.sum.restype = ctypes.c_int64
    if library.sum(-10, 52) != 42:
        raise RuntimeError('dyld-loaded native library returned the wrong result')
    print('PASS: native .app executable, debug/listing output, cache replay and dyld-loaded dylib.', flush=True)


def self_rebuild_gate(command, source, scratch, codesign, timeout):
    source = source.expanduser().resolve()
    if not source.is_file() or source.name != 'mlc_win64.ml':
        raise RuntimeError('--self-rebuild-source must identify MiniLangCompilerML/mlc_win64.ml')
    include = source.parent
    options = ['--target', 'macos-arm64', '-I', str(include), '--heap-reserve', '8g',
               '--heap-commit', '512m', '--heap-shrink', '--heap-shrink-min', '16m',
               '--gc-limit', '1536m']
    compilers = []
    for generation in range(1, 4):
        output = scratch / f'mlc-stage-{generation}'
        run(command + [str(source), str(output), *options], cwd=include, timeout=timeout)
        verify_image(output, codesign, scratch)
        version = run([str(output), '--version'], cwd=scratch, timeout=60)
        if b'MiniLang Compiler ' not in version.stdout:
            raise RuntimeError('self-built compiler did not report its version')
        compilers.append(output)
        command = [str(output)]
    # Stage 1 may have been produced by the Python reference compiler. The next
    # two generations must be a fixed point of the MiniLang implementation.
    import hashlib
    def digest(path):
        value = hashlib.sha256()
        with path.open('rb') as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b''):
                value.update(block)
        return value.digest()
    second = digest(compilers[1])
    third = digest(compilers[2])
    if second != third:
        raise RuntimeError('native compiler stage 2 and stage 3 are not byte-identical')
    sample = scratch / 'self-built-program'
    run(command + [str(ROOT / 'examples/macos_managed.ml'), str(sample),
                   '--target', 'macos-arm64', '-I', str(ROOT)], cwd=scratch, timeout=timeout)
    verify_image(sample, codesign, scratch)
    run([str(sample)], cwd=scratch, timeout=180)
    print('PASS: three native compiler generations, stage 2/3 fixed point and managed fixture.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, help='native compiler executable or mlc_win64.py')
    parser.add_argument('--extended', action='store_true', help='also run larger crypto and concurrent-GC fixtures')
    parser.add_argument('--concurrent-gc', action='store_true', help='also run background SATB, overflow and frame-budget fixtures')
    parser.add_argument('--appkit', action='store_true', help='also open/close a real AppKit window (requires a graphical login session)')
    parser.add_argument('--ffi', action='store_true', help='also exercise real libSystem/CoreGraphics aggregate and callback ABIs')
    parser.add_argument('--object-pipeline', action='store_true', help='emit real MLO fragments, relink independently and compare every fixture image')
    parser.add_argument('--tooling', action='store_true', help='also load a native dylib and exercise .app/debug/cache output')
    parser.add_argument('--self-rebuild-source', type=Path, help='path to MiniLangCompilerML/mlc_win64.ml; run a three-generation native bootstrap')
    parser.add_argument('--bootstrap-timeout', type=int, default=3600, help='seconds per compiler self-build (large memory and disk requirements)')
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
    fixtures = [(path, (), ()) for path in BASE + (EXTENDED if args.extended else ())]
    if args.extended or args.concurrent_gc:
        fixtures.extend(CONCURRENT)
    if args.appkit:
        fixtures.append(('tests/macos_application_smoke.ml', (), ()))
    if args.extended or args.ffi:
        fixtures.append(('tests/macos_ffi_smoke.ml', (), ()))
    print(f'Native gate: macOS {platform.mac_ver()[0]}, {platform.machine()}, compiler {compiler}', flush=True)
    with tempfile.TemporaryDirectory(prefix='minilang-native-macos-') as name:
        scratch = Path(name)
        for index, (fixture, flags, arguments) in enumerate(fixtures):
            if args.object_pipeline:
                flags = (*flags, '--object-pipeline')
            source = ROOT / fixture
            if not source.is_file():
                raise RuntimeError(f'missing native acceptance fixture: {source}')
            output = scratch / f'case-{index}'
            print(f'[{index + 1}/{len(fixtures)}] {fixture} {" ".join(flags)}', flush=True)
            run(command + [str(source), str(output), '--target', 'macos-arm64', '-I', str(ROOT), *flags],
                cwd=scratch, timeout=args.timeout)
            verify_image(output, codesign, scratch)
            if args.object_pipeline:
                relinked = scratch / f'case-{index}-relinked'
                run(command + ['unused-source.ml', str(relinked), '--target', 'macos-arm64',
                               '--link-obj-dir', str(scratch / 'tmp' / f'case-{index}')],
                    cwd=scratch, timeout=args.timeout)
                if relinked.read_bytes() != output.read_bytes():
                    raise RuntimeError('standalone MLO relink changed the executable')
            run([str(output), *arguments], cwd=scratch, timeout=args.timeout)
        if args.tooling:
            tooling_gate(command, scratch, codesign, args.timeout)
        if args.self_rebuild_source:
            self_rebuild_gate(command, args.self_rebuild_source, scratch, codesign, args.bootstrap_timeout)
    print(f'PASS: {len(fixtures)} native fixtures and selected optional gates. TLS and media use separate gates.', flush=True)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        raise SystemExit(1)
