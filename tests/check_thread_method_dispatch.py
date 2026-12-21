"""Check Thread-name collisions in source and source-free managed-library calls.

The producer's source is hidden before each library consumer is compiled. Host
types are absent from the library build. Optional --native runs both compiler
directions; --cross-windows also checks PE/DLL generation without executing it.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
LIBRARY = (ROOT / 'tests/thread_method_dispatch_library.ml').read_text(encoding='utf-8')
CALLER = (ROOT / 'tests/thread_method_dispatch.ml').read_text(encoding='utf-8')


def run(command, *, cwd=None, timeout=180):
    result = subprocess.run([str(value) for value in command], cwd=cwd,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'command failed ({result.returncode}): {command!r}\n'
                           f'{result.stdout}{result.stderr}')
    return result.stdout


def check_output(image, folder):
    if os.name != 'nt':
        image.chmod(0o755)
    output = run([image], cwd=folder)
    if 'THREAD METHOD DISPATCH PASS: ' not in output:
        raise AssertionError(output)


def exercise(compilers, folder, target, execute):
    suffix = '.exe' if target == 'windows-x64' else ''
    extension = '.dll' if target == 'windows-x64' else '.so'
    for producer, compiler in compilers.items():
        work = folder / (target + '-' + producer)
        work.mkdir()
        source = work / 'dispatch_fixture.ml'
        caller = work / 'caller.ml'
        source.write_text(LIBRARY, encoding='utf-8')
        caller.write_text(CALLER, encoding='utf-8')
        direct = work / ('direct' + suffix)
        run([*compiler, caller, direct, '--target', target, '-I', ROOT])
        if execute:
            check_output(direct, work)
        print(f'PASS: {producer} source dispatch ({target}, executed={execute})', flush=True)

        library = work / ('dispatch_fixture' + extension)
        run([*compiler, source, library, '--target', target, '--emit', 'library', '-I', ROOT])
        source.rename(work / 'dispatch_fixture.source-disabled')
        for consumer, consumer_compiler in compilers.items():
            image = work / ('imported-' + consumer + suffix)
            run([*consumer_compiler, caller, image, '--target', target, '-I', ROOT])
            if execute:
                check_output(image, work)
            print(f'PASS: {producer} source-free library -> {consumer} host '
                  f'({target}, executed={execute})', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, help='rebuilt self-hosted compiler')
    parser.add_argument('--cross-windows', action='store_true', help='also cross-compile Windows cases on non-Windows hosts')
    parser.add_argument('--work', type=Path, help='keep generated fixtures and binaries in this new directory')
    args = parser.parse_args()
    compilers = {'python': [sys.executable, REFERENCE_ROOT / 'mlc_win64.py']}
    if args.native:
        compilers['native'] = [args.native.resolve()]
    target = 'windows-x64' if os.name == 'nt' else 'linux-x64'

    def run_all(folder):
        exercise(compilers, folder, target, True)
        if args.cross_windows and target != 'windows-x64':
            exercise(compilers, folder, 'windows-x64', False)

    if args.work:
        work = args.work.resolve()
        work.mkdir(parents=True, exist_ok=False)
        run_all(work)
    else:
        with tempfile.TemporaryDirectory(prefix='mlc-thread-dispatch-') as directory:
            run_all(Path(directory))


if __name__ == '__main__':
    main()
