#!/usr/bin/env python3
"""Exercise native async/iterator imports and cached runtime deployment.

The host imports a quoted DLL/SO outside its source and include roots. That
library depends on a second native image. Cache hits must restore deleted or
modified deployed copies; changes to the external transitive dependency must
invalidate the artifact cache. All library sources are removed before builds
of the host. Linux/Windows runtime execution requires a matching x64 host.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
AMOUNTS = '''package amounts
function initial() returns int
  return 21
end function
'''
JOBS = '''package jobs
import amounts
async function answer() returns int
  gc_collect()
  return amounts.initial() * 2
end function
iterator function values(limit as int) returns int
  for i = 1 to limit
    yield i
  end for
end function
'''
CALLER = '''import "../../external/jobs{suffix}" as jobs
function main(args)
  task = jobs.answer()
  result = await task
  total = 0
  for each value in jobs.values(8)
    total = total + value
  end for
  if total != 36 then return 2 end if
  gc_collect()
  print "native-import-async=ok"
  print result
  return 0
end function
'''


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exercise(compiler, target, root, execute, timeout):
    command = [sys.executable, str(compiler)] if compiler.suffix == '.py' else [str(compiler)]
    project = root / 'project'
    source_dir = project / 'src'
    external = root / 'external'
    deployment = root / 'deployment'
    elsewhere = root / 'elsewhere'
    for folder in (source_dir, external, deployment, elsewhere):
        folder.mkdir(parents=True, exist_ok=True)
    suffix = '.dll' if target == 'windows-x64' else '.so'
    binary = deployment / ('host.exe' if target == 'windows-x64' else 'host')
    serial = 0

    def run(arguments, *, cwd=elsewhere):
        nonlocal serial
        environment = os.environ.copy()
        environment.pop('LD_LIBRARY_PATH', None)
        result = subprocess.run([str(value) for value in arguments], cwd=cwd,
                                env=environment, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
        serial += 1
        (root / f'{serial:02d}.log').write_text(result.stdout, encoding='utf-8')
        if result.returncode:
            raise RuntimeError(f'{arguments!r} exited {result.returncode}\n{result.stdout}')
        return result.stdout

    def library(module, content):
        source = external / (module + '.ml')
        source.write_text(content, encoding='utf-8')
        run([*command, source, external / (module + suffix), '--target', target,
             '--emit', 'library', '--no-incremental', '--no-object-pipeline',
             '-I', external, '-I', ROOT])
        source.unlink()

    library('amounts', AMOUNTS)
    library('jobs', JOBS)
    (source_dir / 'main.ml').write_text(CALLER.format(suffix=suffix), encoding='utf-8')
    manifest = project / 'project.toml'
    manifest.write_text('[project]\nentry = "src/main.ml"\n'
                        f'output = "../deployment/{binary.name}"\n'
                        f'target = "{target}"\n'
                        'object_pipeline = false\nincremental = true\n'
                        'cache_dir = "cache"\n', encoding='utf-8')
    build = [*command, '--project', manifest]

    def verify(expected):
        for module in ('amounts', 'jobs'):
            assert sha(deployment / (module + suffix)) == sha(external / (module + suffix)), module
        if execute:
            output = run([binary])
            assert 'native-import-async=ok' in output and str(expected) in output.splitlines(), output

    cold = run(build)
    assert 'cache hit' not in cold.lower(), cold
    verify(42)
    original_host = sha(binary)
    binary.unlink()
    (deployment / ('jobs' + suffix)).unlink()
    (deployment / ('amounts' + suffix)).write_bytes(b'old deployed image')
    warm = run(build)
    assert 'cache hit' in warm.lower(), warm
    assert sha(binary) == original_host, 'cache restoration must preserve the executable bytes'
    verify(42)
    print('PASS: cached host restores missing/modified DLL/SO files outside source roots', flush=True)

    # This file is reached only through jobs' native dependency manifest; it is
    # outside every project include and source directory.
    library('amounts', AMOUNTS.replace('return 21', 'return 22'))
    changed = run(build)
    assert 'cache hit' not in changed.lower(), 'external transitive native update must invalidate cache'
    verify(44)
    print('PASS: transitive native update invalidates project cache', flush=True)
    if execute:
        print('PASS: dynamic async workers, iterator calls and GC', flush=True)
    return {'target': target, 'cache_deployment': 'pass', 'transitive_invalidation': 'pass',
            'async_iterator_runtime': 'pass' if execute else 'not run (compile-only)'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=REFERENCE_ROOT / 'mlc_win64.py')
    parser.add_argument('--target', choices=('linux-x64', 'windows-x64'), default='linux-x64')
    parser.add_argument('--compile-only', action='store_true')
    parser.add_argument('--timeout', type=int, default=300)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    expected_os = 'Windows' if args.target == 'windows-x64' else 'Linux'
    execute = (not args.compile_only and platform.system() == expected_os
               and platform.machine().lower() in ('x86_64', 'amd64'))
    compiler = args.compiler.resolve()

    def check(folder):
        result = exercise(compiler, args.target, folder, execute, args.timeout)
        (folder / 'native-async-cache-results.json').write_text(json.dumps(result, indent=2) + '\n')

    if args.work:
        args.work.mkdir(parents=True, exist_ok=True)
        check(args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='mlc-native-async-cache-') as folder:
            check(Path(folder))


if __name__ == '__main__':
    main()
