"""Keep tag-shaped field/parameter arrays as data across binary module imports."""
from pathlib import Path
import argparse, os, subprocess, sys, tempfile

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
LIBRARY = (ROOT / 'tests/native_import/metadata_names.ml2').read_text(encoding='utf-8')
CALLER = (ROOT / 'tests/native_import/metadata_names_caller.ml2').read_text(encoding='utf-8')

def run(command, cwd):
    p = subprocess.run([str(x) for x in command], cwd=cwd, text=True, capture_output=True, timeout=180)
    if p.returncode:
        raise RuntimeError(f'{command!r}\n{p.stdout}{p.stderr}')
    return p.stdout

def matrix(compilers, folder, target, execute):
    suffix = '.exe' if target == 'windows-x64' else ''
    extension = '.dll' if target == 'windows-x64' else '.so'
    for producer, compiler in compilers.items():
        work = folder / (target + '-' + producer)
        work.mkdir()
        source = work / 'metadata_names.ml2'
        caller = work / 'caller.ml2'
        source.write_text(LIBRARY, encoding='utf-8')
        caller.write_text(CALLER, encoding='utf-8')
        direct = work / ('direct' + suffix)
        run([*compiler, caller, direct, '--target', target, '-I', ROOT], work)
        if execute:
            assert 'NATIVE METADATA NAMES PASS: 9 checks' in run([direct], work)
        library = work / ('metadata_names' + extension)
        run([*compiler, source, library, '--target', target, '--emit', 'library', '-I', ROOT], work)
        source.rename(work / 'metadata_names.source-disabled')
        for consumer, driver in compilers.items():
            image = work / ('imported-' + consumer + suffix)
            run([*driver, caller, image, '--target', target, '-I', ROOT], work)
            if execute:
                assert 'NATIVE METADATA NAMES PASS: 9 checks' in run([image], work)
            print(f'PASS: {producer} library -> {consumer} host ({target}, executed={execute})', flush=True)
        print(f'PASS: {producer} source ({target}, executed={execute})', flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--cross-windows', action='store_true')
    args = parser.parse_args()
    compilers = {'python': [sys.executable, REFERENCE / 'mlc_win64.py']}
    if args.native:
        compilers['native'] = [args.native.resolve()]
    target = 'windows-x64' if os.name == 'nt' else 'linux-x64'
    with tempfile.TemporaryDirectory(prefix='mlc-metadata-names-') as name:
        root = Path(name)
        matrix(compilers, root, target, True)
        if args.cross_windows and target != 'windows-x64':
            matrix(compilers, root, 'windows-x64', False)
if __name__ == '__main__':
    main()
