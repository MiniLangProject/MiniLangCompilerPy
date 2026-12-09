"""Check native-library copy declarations with source-free consumers.

Windows libraries use the correct void RtlMoveMemory declaration. Linux
libraries retain memmove's destination-pointer result and execute guarded copy
checks. --native adds both native/Python library producer/consumer directions.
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
LIBRARY = (ROOT / 'tests/library_copy_abi.ml').read_text(encoding='utf-8')
CALLER = '''import copy_abi_fixture as fixture
function main(args)
  if not fixture.copyCheck() then return 1 end if
  print "LIBRARY COPY ABI PASS"
  return 0
end function
'''


def run(command, *, cwd):
    result = subprocess.run([str(value) for value in command], cwd=cwd,
                            capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f'command failed ({result.returncode}): {command!r}\n'
                           f'{result.stdout}{result.stderr}')
    return result.stdout


def exercise(compilers, folder):
    for target in ('windows-x64', 'linux-x64'):
        windows = target == 'windows-x64'
        execute = windows == (os.name == 'nt')
        for producer, compiler in compilers.items():
            work = folder / (target + '-' + producer)
            work.mkdir()
            source = work / 'copy_abi_fixture.ml'
            source.write_text(LIBRARY, encoding='utf-8')
            caller = work / 'caller.ml'
            caller.write_text(CALLER, encoding='utf-8')
            library = work / ('copy_abi_fixture.dll' if windows else 'libcopy_abi_fixture.so')
            run([*compiler, source, library, '--target', target, '--emit', 'library', '-I', ROOT], cwd=work)
            source.rename(work / 'copy_abi_fixture.source-disabled')
            for consumer, consumer_compiler in compilers.items():
                image = work / ('caller-' + consumer + ('.exe' if windows else ''))
                run([*consumer_compiler, caller, image, '--target', target, '-I', ROOT], cwd=work)
                if execute:
                    if os.name != 'nt':
                        image.chmod(0o755)
                    if run([image], cwd=work).strip() != 'LIBRARY COPY ABI PASS':
                        raise AssertionError('missing copy ABI confirmation')
                print(f'PASS: {producer} library -> {consumer} host '
                      f'({target}, executed={execute})', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, help='rebuilt self-hosted compiler')
    parser.add_argument('--work', type=Path, help='keep outputs in this new directory')
    args = parser.parse_args()
    compilers = {'python': [sys.executable, REFERENCE_ROOT / 'mlc_win64.py']}
    if args.native:
        compilers['native'] = [args.native.resolve()]
    if args.work:
        work = args.work.resolve()
        work.mkdir(parents=True, exist_ok=False)
        exercise(compilers, work)
    else:
        with tempfile.TemporaryDirectory(prefix='mlc-library-copy-abi-') as directory:
            exercise(compilers, Path(directory))


if __name__ == '__main__':
    main()
