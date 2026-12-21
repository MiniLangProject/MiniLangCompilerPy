#!/usr/bin/env python3
"""Check real CLI extern errors and unrelated-package acceptance in both compilers.

Every invalid program must exit 2, emit a qualified CompileError diagnostic and
leave no program image. Tests use both pipeline flags and nested namespaces.
Whole-image parity is checked separately by check_native_extern_parity.py.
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
import time


EXTERN = '''#if TARGET_OS == "windows"
extern function probe() from "kernel32.dll" symbol "GetCurrentProcessId" returns u32
#else
extern function probe() from "libc.so.6" symbol "getpid" returns i32
#endif
'''
USER = '''function probe() returns int
  return 7
end function
'''
STRUCT = '''extern struct Point
  x as i32
end struct
'''
NEGATIVE = {
    'duplicate-extern': (EXTERN + EXTERN,
        'Duplicate extern function declaration: fixture.conflict.outer.inner.probe'),
    'extern-then-function': (EXTERN + USER,
        'Name conflict: fixture.conflict.outer.inner.probe is declared as both a function and an extern function'),
    'function-then-extern': (USER + EXTERN,
        'Name conflict: fixture.conflict.outer.inner.probe is declared as both a function and an extern function'),
    'duplicate-struct': (STRUCT + STRUCT,
        'Duplicate extern struct declaration: fixture.conflict.outer.inner.Point'),
}
POSITIVE = '''import external_provider as external
import user_provider as user
function main(args)
  if user.probe() != 7 then return 1 end if
  print "unrelated-packages=ok"
  return 0
end function
'''


def command(path: Path) -> list[str]:
    """Use the current interpreter for Python entries and execute native entries."""
    return [sys.executable, '-B', str(path)] if path.suffix == '.py' else [str(path)]


def main() -> int:
    """Run independent compiler processes and preserve a diagnostic result report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', type=Path, required=True)
    parser.add_argument('--native', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--target', action='append', choices=('linux-x64', 'windows-x64'))
    parser.add_argument('--compile-only', action='store_true')
    parser.add_argument('--timeout', type=int, default=90)
    args = parser.parse_args()
    compilers = {'python': args.python.resolve(), 'native': args.native.resolve()}
    for path in compilers.values():
        if not path.is_file():
            parser.error(f'compiler missing: {path}')
    args.work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='cli-extern-', dir=args.work.resolve()))
    sources = work / 'sources'
    sources.mkdir()
    for name, (body, _) in NEGATIVE.items():
        (sources / (name + '.ml')).write_text(
            'package fixture.conflict\nnamespace outer\nnamespace inner\n'
            + body + 'end namespace\nend namespace\n', encoding='utf-8')
    (sources / 'external_provider.ml').write_text('package external_provider\n' + EXTERN, encoding='utf-8')
    (sources / 'user_provider.ml').write_text('package user_provider\n' + USER, encoding='utf-8')
    (sources / 'unrelated-packages.ml').write_text(POSITIVE, encoding='utf-8')
    environment = os.environ.copy()
    environment['PYTHONDONTWRITEBYTECODE'] = '1'
    environment.pop('LD_LIBRARY_PATH', None)
    host = 'windows-x64' if os.name == 'nt' else 'linux-x64' if sys.platform == 'linux' else ''
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        host = ''
    report = {'work': str(work), 'scope': 'CLI error propagation and positive source-package acceptance',
              'compilers': {}, 'checks': [], 'failures': []}

    def save():
        value = json.dumps(report, indent=2) + '\n'
        (work / 'result.json').write_text(value, encoding='utf-8')
        (args.work.resolve() / 'latest-result.json').write_text(value, encoding='utf-8')

    for name, path in compilers.items():
        result = subprocess.run(command(path) + ['--version'], env=environment,
                                capture_output=True, text=True, timeout=args.timeout)
        if result.returncode or not result.stdout.startswith('MiniLang Compiler '):
            raise RuntimeError(f'{name} version check failed: {result.stdout}{result.stderr}')
        report['compilers'][name] = {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                     'version': result.stdout.strip()}
    if report['compilers']['python']['version'] != report['compilers']['native']['version']:
        raise RuntimeError('Python and native compiler versions differ')
    save()

    for target in args.target or ('linux-x64', 'windows-x64'):
        for producer, compiler in compilers.items():
            for pipeline, flag in [('legacy', '--no-object-pipeline'), ('object', '--object-pipeline')]:
                for case in [*NEGATIVE, 'unrelated-packages']:
                    stem = f'{target}-{producer}-{pipeline}-{case}'
                    directory = work / 'outputs' / stem
                    directory.mkdir(parents=True)
                    output = directory / ('program.exe' if target == 'windows-x64' else 'program')
                    argv = command(compiler) + [str(sources / (case + '.ml')), str(output), '--target', target,
                                                '-I', str(sources), '--no-incremental', flag]
                    started = time.monotonic()
                    row = {'target': target, 'compiler': producer, 'pipeline': pipeline, 'case': case,
                           'command': argv, 'expectedExitCode': 2 if case in NEGATIVE else 0}
                    try:
                        result = subprocess.run(argv, cwd=work, env=environment, capture_output=True,
                                                text=True, timeout=args.timeout)
                        text = result.stdout + result.stderr
                        (work / (stem + '.log')).write_text(text, encoding='utf-8')
                        row.update(exitCode=result.returncode, outputExists=output.exists(),
                                   seconds=round(time.monotonic() - started, 3))
                        if case in NEGATIVE:
                            expected = NEGATIVE[case][1]
                            row.update(expectedDiagnostic=expected, expectedDiagnosticFound=expected in text,
                                       compileErrorFound='CompileError:' in text,
                                       uncaughtRuntimeErrorFound='Error occured:' in text)
                            row['passed'] = (result.returncode == 2 and row['expectedDiagnosticFound']
                                             and row['compileErrorFound'] and not row['uncaughtRuntimeErrorFound']
                                             and not output.exists())
                        else:
                            row['passed'] = result.returncode == 0 and output.exists()
                            if output.exists():
                                data = output.read_bytes()
                                row.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                            if row['passed'] and target == host and not args.compile_only:
                                if os.name != 'nt':
                                    output.chmod(output.stat().st_mode | 0o111)
                                execution = subprocess.run([str(output)], cwd=work, env=environment,
                                                           capture_output=True, text=True, timeout=args.timeout)
                                row['execution'] = {'exitCode': execution.returncode, 'stdout': execution.stdout,
                                                    'stderr': execution.stderr}
                                row['passed'] = (execution.returncode == 0
                                                 and execution.stdout == 'unrelated-packages=ok\n'
                                                 and not execution.stderr)
                            else:
                                row['executionStatus'] = 'not-run: compile-only, compile failed, or target differs from host'
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        row.update(passed=False, error=str(exc), outputExists=output.exists())
                    report['checks'].append(row)
                    if not row['passed']:
                        report['failures'].append(stem)
                    save()
                    print(('PASS ' if row['passed'] else 'FAIL ') + stem, flush=True)
    report['summary'] = {'checks': len(report['checks']),
                         'negativeChecks': sum(row['case'] in NEGATIVE for row in report['checks']),
                         'positiveImages': sum(row['case'] == 'unrelated-packages' and row.get('outputExists') for row in report['checks']),
                         'executions': sum('execution' in row for row in report['checks'])}
    report['passed'] = bool(report['checks']) and not report['failures']
    save()
    print(json.dumps({'passed': report['passed'], 'summary': report['summary'], 'report': str(work / 'result.json')}), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
