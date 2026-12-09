#!/usr/bin/env python3
"""Preserve fixed scalar/typed-array global contracts across native imports."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
LIBRARY = '''package typed_globals;
int count = 7;
array<int> values = array<int>([1, 2]);
checked<int> loose = 3;
int readCount() { return count; }
dynamic readLoose() { return loose; }
'''
CALLER = '''import typed_globals as lib;
void writeCount(dynamic value) { lib.count = value; }
void writeValues(dynamic value) { lib.values = value; }
int main(dynamic args) {
    if (lib.readCount() != 7) { return 1; }
    lib.count = 42;
    if (lib.readCount() != 42) { return 2; }
    dynamic first = try(writeCount("bad"));
    if (typeof(first) != "error" || lib.readCount() != 42) { return 3; }
    dynamic second = try(writeValues(["bad"]));
    if (typeof(second) != "error" || lib.values[0] != 1) { return 4; }
    lib.values = array<int>([9, 8]);
    if (lib.values[0] != 9) { return 5; }
    lib.loose = "allowed";
    if (lib.readLoose() != "allowed") { return 6; }
    print("native-global-contracts=ok");
    return 0;
}
'''
INVALID = '''import typed_globals as lib;
int main(dynamic args) { lib.count = "bad"; return 0; }
'''


def exercise(compilers, folder, target, execute):
    suffix = '.dll' if target == 'windows-x64' else '.so'
    program_suffix = '.exe' if target == 'windows-x64' else ''
    elsewhere = folder / 'elsewhere'
    elsewhere.mkdir(parents=True, exist_ok=True)
    serial = 0

    def run(arguments, success=True):
        nonlocal serial
        environment = os.environ.copy()
        environment.pop('LD_LIBRARY_PATH', None)
        result = subprocess.run([str(value) for value in arguments], cwd=elsewhere,
                                env=environment, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=300)
        serial += 1
        (folder / f'{serial:02d}.log').write_text(result.stdout, encoding='utf-8')
        if (result.returncode == 0) != success:
            raise RuntimeError(f'{arguments!r} exited {result.returncode}\n{result.stdout}')
        return result.stdout

    for producer, command in compilers.items():
        libraries = folder / producer / 'lib'
        libraries.mkdir(parents=True, exist_ok=True)
        source = libraries / 'typed_globals.ml2'
        source.write_text(LIBRARY, encoding='utf-8')
        run([*command, source, libraries / ('typed_globals' + suffix), '--target', target,
             '--emit', 'library', '--no-incremental', '--no-object-pipeline'])
        source.unlink()
        for consumer, compiler in compilers.items():
            app = folder / producer / consumer
            app.mkdir(parents=True, exist_ok=True)
            main = app / 'main.ml2'
            main.write_text(CALLER, encoding='utf-8')
            binary = app / ('main' + program_suffix)
            options = ['--target', target, '-I', libraries, '--no-incremental', '--no-object-pipeline']
            run([*compiler, main, binary, *options])
            if execute:
                assert 'native-global-contracts=ok' in run([binary])
            invalid = app / 'invalid.ml2'
            invalid.write_text(INVALID, encoding='utf-8')
            diagnostic = run([*compiler, invalid, app / ('invalid' + program_suffix), *options], success=False)
            assert 'Cannot assign string to binding of type int' in diagnostic, diagnostic
            label = 'runtime and diagnostics' if execute else 'compile and diagnostics (runtime not run)'
            print(f'PASS {producer} library -> {consumer} host: global binding {label}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--target', choices=('linux-x64', 'windows-x64'), default='linux-x64')
    parser.add_argument('--compile-only', action='store_true')
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    compilers = {'python': [sys.executable, REFERENCE_ROOT / 'mlc_win64.py']}
    if args.native:
        compilers['native'] = [args.native.resolve()]
    expected_os = 'Windows' if args.target == 'windows-x64' else 'Linux'
    execute = (not args.compile_only and platform.system() == expected_os
               and platform.machine().lower() in ('x86_64', 'amd64'))
    if args.work:
        args.work.mkdir(parents=True, exist_ok=True)
        exercise(compilers, args.work.resolve(), args.target, execute)
    else:
        with tempfile.TemporaryDirectory(prefix='mlc-native-bindings-') as directory:
            exercise(compilers, Path(directory), args.target, execute)


if __name__ == '__main__':
    main()
