#!/usr/bin/env python3
"""Check complete image parity and GC tracing for binary struct layouts.

Both compilers and both pipelines must emit identical images for each target.
Fixtures cover absent layouts, nonbinary extern layouts, scalar-only binary
layouts, and all supported binary reference field kinds across explicit GC.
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


MARKER = 'gc-binary-parity=ok'
CASES = {
    'no-layout': 'gc_collect()\nprint "' + MARKER + '"\n',
    'extern-only': '''extern struct Point
  x as i64
end struct
gc_collect()
print "gc-binary-parity=ok"
''',
    'binary-scalar': '''binary struct Scalar
  value as i64
  single as f32
  double as f64
end struct
function setInteger(record, value)
  record.value = value
end function
function setSingle(record, value)
  record.single = value
end function
function setDouble(record, value)
  record.double = value
end function
function main(args)
  scalar = Scalar(42, 1.5, 2.25)
  gc_collect()
  if scalar.value != 42 or scalar.single != 1.5 or scalar.double != 2.25 then return 1 end if
  caught = try(setInteger(scalar, "bad"))
  if typeof(caught) != "error" then return 2 end if
  if caught.code != 1001 or caught.message != "Value does not fit binary i64 field" then return 3 end if
  caught = try(setSingle(scalar, true))
  if typeof(caught) != "error" then return 4 end if
  if caught.code != 1001 or caught.message != "Binary field requires a number" then return 5 end if
  caught = try(setDouble(scalar, true))
  if typeof(caught) != "error" then return 6 end if
  if caught.code != 1001 or caught.message != "Binary field requires a number" then return 7 end if
  gc_collect()
  if scalar.value != 42 or scalar.single != 1.5 or scalar.double != 2.25 then return 8 end if
  print "gc-binary-parity=ok"
  return 0
end function
''',
    'binary-references': '''binary struct References
  marker as u32
  name as string
  payload as bytes
  items as array
  numbers as array<int>
end struct
function makeReferences()
  return References(7, "kept", bytes(16, 3), ["linked"], array<int>([4, 5]))
end function
function setName(record, value)
  record.name = value
end function
function setPayload(record, value)
  record.payload = value
end function
function setItems(record, value)
  record.items = value
end function
function setNumbers(record, value)
  record.numbers = value
end function
function main(args)
  record = makeReferences()
  gc_collect()
  if record.marker != 7 or record.name != "kept" then return 1 end if
  if len(record.payload) != 16 or record.payload[0] != 3 then return 2 end if
  if record.items[0] != "linked" or record.numbers[1] != 5 then return 3 end if
  record.name = "replaced"
  record.payload = bytes(32, 9)
  record.items = [record.name]
  record.numbers = array<int>([8, 9])
  gc_collect()
  if record.name != "replaced" or record.items[0] != "replaced" then return 4 end if
  if len(record.payload) != 32 or record.payload[31] != 9 then return 5 end if
  if record.numbers[0] != 8 or record.numbers[1] != 9 then return 6 end if
  caught = try(setName(record, 123))
  if typeof(caught) != "error" then return 7 end if
  if caught.code != 1001 or caught.message != "Binary field requires string" then return 8 end if
  caught = try(setPayload(record, 123))
  if typeof(caught) != "error" then return 9 end if
  if caught.code != 1001 or caught.message != "Binary field requires bytes" then return 10 end if
  caught = try(setItems(record, 123))
  if typeof(caught) != "error" then return 11 end if
  if caught.code != 1001 or caught.message != "Binary field requires array" then return 12 end if
  caught = try(setNumbers(record, [1, 2]))
  if typeof(caught) != "error" then return 13 end if
  if caught.code != 1001 or caught.message != "Binary field requires array<int>" then return 14 end if
  gc_collect()
  if record.name != "replaced" or record.items[0] != "replaced" then return 15 end if
  if len(record.payload) != 32 or record.payload[31] != 9 or record.numbers[1] != 9 then return 16 end if
  print "gc-binary-parity=ok"
  return 0
end function
''',
}


def command(path: Path) -> list[str]:
    return [sys.executable, '-B', str(path)] if path.suffix == '.py' else [str(path)]


def main() -> int:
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
    work = Path(tempfile.mkdtemp(prefix='gc-binary-', dir=args.work.resolve()))
    sources = work / 'sources'
    sources.mkdir()
    for name, source in CASES.items():
        (sources / (name + '.ml')).write_text(source, encoding='utf-8')
    environment = os.environ.copy()
    environment['PYTHONDONTWRITEBYTECODE'] = '1'
    host = 'windows-x64' if os.name == 'nt' else 'linux-x64' if sys.platform == 'linux' else ''
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        host = ''
    report = {'work': str(work), 'compilers': {
        name: {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        for name, path in compilers.items()
    }, 'images': [], 'comparisons': [], 'failures': []}

    def save():
        value = json.dumps(report, indent=2) + '\n'
        (work / 'result.json').write_text(value, encoding='utf-8')
        (args.work.resolve() / 'latest-result.json').write_text(value, encoding='utf-8')

    for target in args.target or ('linux-x64', 'windows-x64'):
        for case in CASES:
            failures_before = len(report['failures'])
            images = []
            for name, compiler in compilers.items():
                for pipeline, flag in [('legacy', '--no-object-pipeline'), ('object', '--object-pipeline')]:
                    stem = f'{target}-{case}-{name}-{pipeline}'
                    directory = work / 'outputs' / stem
                    directory.mkdir(parents=True)
                    output = directory / ('program.exe' if target == 'windows-x64' else 'program')
                    argv = command(compiler) + [str(sources / (case + '.ml')), str(output),
                                                '--target', target, '--no-incremental', flag,
                                                '--dump-labels', str(directory / 'labels.txt')]
                    row = {'target': target, 'case': case, 'compiler': name, 'pipeline': pipeline,
                           'path': str(output), 'command': argv}
                    try:
                        result = subprocess.run(argv, cwd=work, env=environment,
                                                capture_output=True, text=True, timeout=args.timeout)
                        (work / (stem + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
                        row['exitCode'] = result.returncode
                        if result.returncode or not output.is_file():
                            raise RuntimeError(f'{stem}: compilation failed, exit={result.returncode}')
                        data = output.read_bytes()
                        row.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                        images.append((stem, data))
                        if target == host and not args.compile_only:
                            if os.name != 'nt':
                                output.chmod(output.stat().st_mode | 0o111)
                            execution = subprocess.run([str(output)], cwd=work, env=environment,
                                                       capture_output=True, text=True, timeout=args.timeout)
                            row['execution'] = {'exitCode': execution.returncode, 'stdout': execution.stdout,
                                                'stderr': execution.stderr}
                            if execution.returncode or execution.stdout.strip() != MARKER:
                                raise RuntimeError(f'{stem}: GC runtime check failed')
                        else:
                            row['execution'] = {'skipped': True, 'reason': 'compile-only or different host target'}
                        row['passed'] = True
                    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                        row.update(passed=False, error=str(error))
                        report['failures'].append(str(error))
                    report['images'].append(row)
                    save()
            if images:
                reference, expected = images[0]
                for name, actual in images[1:]:
                    equal = expected == actual
                    row = {'target': target, 'case': case, 'reference': reference,
                           'image': name, 'wholeImageEqual': equal}
                    if not equal:
                        row['firstDifference'] = next((i for i, pair in enumerate(zip(expected, actual))
                                                       if pair[0] != pair[1]), min(len(expected), len(actual)))
                        report['failures'].append(f'{name}: complete image differs from {reference}')
                    report['comparisons'].append(row)
            save()
            passed = len(report['failures']) == failures_before
            print(f'[{"OK" if passed else "FAIL"}] {target} {case}', flush=True)
    report['passed'] = not report['failures']
    save()
    print(f'GC BINARY LAYOUT PARITY [{"OK" if report["passed"] else "FAIL"}]: '
          f'{len(report["images"])} images, {len(report["comparisons"])} comparisons; {work}', flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
