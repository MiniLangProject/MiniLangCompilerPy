#!/usr/bin/env python3
"""Compare complete native-module images and cross-compiler consumers.

No image bytes, metadata fields, content fingerprints, or headers are ignored.
Fixtures cover equal FFI names/layouts in distinct native packages and real
std.fs/std.io.file/std.time imports. Runtime results are separate from parity.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib


FOOTER = struct.Struct('<8sIIII')
EXTERN = '''package {package}
extern struct Point
    x as i64
    y as i64
end struct
#if TARGET_OS == "windows"
extern function _open(path as wstr, access as u32, share as u32, security as ptr, creation as u32, flags as u32, template as ptr) from "kernel32.dll" symbol "CreateFileW" returns ptr
extern function inspect(out point as Point) from "unused-ffi-fixture.dll" returns i32
#else
extern function _open(path as cstr, flags as int, mode as u32) from "libc.so.6" symbol "open" returns i32
extern function inspect(out point as Point) from "unused-ffi-fixture.so" returns i32
#endif
namespace inner
#if TARGET_OS == "windows"
extern function probe() from "kernel32.dll" symbol "GetTickCount64" returns u64
#else
extern function probe() from "libc.so.6" symbol "getpid" returns i32
#endif
end namespace
function value() returns int
    return {value}
end function
'''
EXTERN_CALLER = '''import left as a
import right as b
function main(args)
    if a.value() + b.value() != 42 then return 1 end if
    print "native-extern-parity=ok"
    return 0
end function
'''
STANDARD = '''package {package}
import std.fs as fs
import std.io.file as files
import std.time as clock
function value() returns int
    return clock.date.daysInMonth(2024, 2)
end function
'''
STANDARD_CALLER = '''{source_import}import time_one as a
import time_two as b
function main(args)
    if a.value() != 29 or b.value() != 29 then return 1 end if
    {source_check}
    print "native-standard-parity=ok"
    return 0
end function
'''
ASM_CLASSIC = '''package scratch_classic
function value(input as int) returns int
    return asm x64(in input as int, scratch temporary as int) returns int
        mov temporary, input
        mov result, temporary
    end asm
end function
'''
ASM_MODERN = '''package scratch_modern;
int value(int input) {
    return asm x64<int>(in int input, scratch int temporary) {
        mov temporary, input;
        mov result, temporary;
    };
}
'''
ASM_CALLER = '''import scratch_classic as a
import scratch_modern as b
function main(args)
    if a.value(20) + b.value(22) != 42 then return 1 end if
    print "native-scratch-parity=ok"
    return 0
end function
'''


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def crc32c(data):
    value = 0xFFFFFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
    return value ^ 0xFFFFFFFF


def decode_data(data):
    """Independent bounded reader for diagnostic metadata comparisons."""
    offset, remaining = 0, 2_000_000

    def take(count):
        nonlocal offset
        if not 0 <= count <= len(data) - offset:
            raise ValueError('truncated metadata')
        result = data[offset:offset + count]
        offset += count
        return result

    def item(depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 128:
            raise ValueError('metadata traversal limit')
        tag = struct.unpack('<H', take(2))[0]
        if tag == 0:
            return None
        if tag in (1, 2):
            return tag == 2
        if tag == 3:
            return struct.unpack('<q', take(8))[0]
        if tag in (4, 5):
            raw = take(struct.unpack('<I', take(4))[0])
            return raw.decode('utf-8') if tag == 4 else raw
        if tag != 6:
            raise ValueError('unknown metadata tag')
        count = struct.unpack('<I', take(4))[0]
        if count > remaining:
            raise ValueError('metadata array limit')
        return [item(depth + 1) for _ in range(count)]

    result = item()
    if offset != len(data):
        raise ValueError('trailing metadata bytes')
    return result


def metadata(image):
    if len(image) < FOOTER.size:
        return None
    magic, version, length, crc, castagnoli = FOOTER.unpack_from(image, len(image) - FOOTER.size)
    if magic != b'MLNMIR01':
        return None
    if version != 1 or not 0 < length <= min(64 * 1024 * 1024, len(image) - FOOTER.size):
        raise ValueError('invalid native module footer')
    payload = image[-FOOTER.size - length:-FOOTER.size]
    if zlib.crc32(payload) != crc or crc32c(payload) != castagnoli:
        raise ValueError('invalid native module checksum')
    value = decode_data(payload)
    if not isinstance(value, list) or len(value) != 7:
        raise ValueError('invalid module envelope')
    return {
        'offset': len(image) - FOOTER.size - length,
        'sha256': sha256(payload),
        'entry': value[3],
        'records': {record[0]: {
            'package': record[1], 'interface': record[2], 'content_identity': record[3],
        } for record in value[4]},
        'manifest': value[6],
    }


def first_difference(left, right, path=''):
    if type(left) is not type(right):
        return {'path': path, 'left_type': type(left).__name__, 'right_type': type(right).__name__}
    if isinstance(left, list):
        if len(left) != len(right):
            return {'path': path, 'left_length': len(left), 'right_length': len(right)}
        for index, (a, b) in enumerate(zip(left, right)):
            if a != b:
                return first_difference(a, b, path + '/' + str(index))
        return None
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return {'path': path, 'left_keys': list(left), 'right_keys': list(right)}
        for key in left:
            if left[key] != right[key]:
                return first_difference(left[key], right[key], path + '/' + str(key))
        return None
    if left != right:
        return {'path': path, 'left': repr(left)[:400], 'right': repr(right)[:400]}
    return None


def compare_images(left, right, label):
    a, b = left.read_bytes(), right.read_bytes()
    result = {'label': label, 'left': str(left), 'right': str(right),
              'left_size': len(a), 'right_size': len(b),
              'left_sha256': sha256(a), 'right_sha256': sha256(b),
              'byte_identical': a == b}
    if a != b:
        first = next((index for index, pair in enumerate(zip(a, b)) if pair[0] != pair[1]), min(len(a), len(b)))
        result['first_differing_byte'] = first
        result['first_byte_context'] = {
            'left': a[max(0, first - 8):first + 24].hex(),
            'right': b[max(0, first - 8):first + 24].hex(),
        }
        ma, mb = metadata(a), metadata(b)
        if ma is not None and mb is not None:
            result['metadata_difference'] = first_difference(ma['records'], mb['records'])
            result['manifest_difference'] = first_difference(ma['manifest'], mb['manifest'])
            result['metadata_sha256'] = [ma['sha256'], mb['sha256']]
            result['metadata_offsets'] = [ma['offset'], mb['offset']]
            result['content_identity_differences'] = {
                name: [record['content_identity'], mb['records'].get(name, {}).get('content_identity')]
                for name, record in ma['records'].items()
                if record['content_identity'] != mb['records'].get(name, {}).get('content_identity')
            }
    return result


def compiler_command(path):
    return [sys.executable, str(path)] if path.suffix == '.py' else [str(path)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', type=Path, required=True, help='Python compiler entry')
    parser.add_argument('--native', type=Path, required=True, help='rebuilt native compiler')
    parser.add_argument('--stdlib', type=Path, required=True, help='one shared include root containing std/')
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--target', action='append', choices=('linux-x64', 'windows-x64'))
    parser.add_argument('--case', action='append', choices=('extern', 'standard', 'scratch'))
    parser.add_argument('--compile-only', action='store_true')
    parser.add_argument('--timeout', type=int, default=300)
    args = parser.parse_args()
    compilers = {'python': args.python.resolve(), 'native': args.native.resolve()}
    stdlib = args.stdlib.resolve()
    for path in compilers.values():
        if not path.is_file():
            parser.error(f'compiler missing: {path}')
    if not (stdlib / 'std').is_dir():
        parser.error('shared include root must contain std/')
    args.work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='native-extern-', dir=args.work.resolve()))
    report = {'work': str(work), 'compilers': {key: {'path': str(path), 'sha256': sha256(path.read_bytes())}
                                              for key, path in compilers.items()},
              'stdlib': str(stdlib), 'stdlib_files': {}, 'commands': [], 'comparisons': [],
              'runtime': [], 'failures': []}
    for path in sorted((stdlib / 'std').rglob('*.ml*')):
        if path.is_file():
            report['stdlib_files'][str(path.relative_to(stdlib))] = sha256(path.read_bytes())
    serial = 0

    def save():
        result = json.dumps(report, indent=2) + '\n'
        (work / 'result.json').write_text(result, encoding='utf-8')
        (args.work.resolve() / 'latest-result.json').write_text(result, encoding='utf-8')

    def invoke(command, cwd, kind):
        nonlocal serial
        serial += 1
        log = work / f'{serial:03d}-{kind}.log'
        environment = os.environ.copy()
        environment.pop('LD_LIBRARY_PATH', None)
        started = time.monotonic()
        try:
            result = subprocess.run([str(x) for x in command], cwd=cwd, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=args.timeout)
        except subprocess.TimeoutExpired as exc:
            log.write_bytes(exc.stdout or b'')
            report['commands'].append({'command': [str(x) for x in command], 'cwd': str(cwd),
                                       'log': str(log), 'timeout': args.timeout})
            save()
            raise RuntimeError(f'timeout: {command!r}') from exc
        log.write_bytes(result.stdout)
        record = {'command': [str(x) for x in command], 'cwd': str(cwd), 'log': str(log),
                  'exit_code': result.returncode, 'seconds': round(time.monotonic() - started, 3)}
        report['commands'].append(record)
        save()
        if result.returncode:
            raise RuntimeError(f'{kind} failed ({result.returncode}): {log}\n' + result.stdout.decode('utf-8', 'replace')[-6000:])
        return result.stdout.decode('utf-8', 'replace')

    def compare(left, right, label):
        result = compare_images(left, right, label)
        report['comparisons'].append(result)
        print(('PASS' if result['byte_identical'] else 'FAIL') + ' bytes: ' + label, flush=True)
        save()

    host = ('windows-x64' if os.name == 'nt' else 'linux-x64' if sys.platform == 'linux' else '')
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        host = ''
    targets = args.target or ['linux-x64', 'windows-x64']
    cases = args.case or ['extern', 'scratch', 'standard']
    for target in targets:
        library_suffix = '.dll' if target == 'windows-x64' else '.so'
        executable_suffix = '.exe' if target == 'windows-x64' else ''
        for case in cases:
            folder = work / target / case
            source_dir, host_dir, elsewhere = folder / 'sources', folder / 'hosts', folder / 'elsewhere'
            for path in (source_dir, host_dir, elsewhere):
                path.mkdir(parents=True, exist_ok=True)
            if case == 'extern':
                modules = [('left', '.ml', EXTERN.format(package='left', value=20)),
                           ('right', '.ml', EXTERN.format(package='right', value=22))]
            elif case == 'scratch':
                modules = [('scratch_classic', '.ml', ASM_CLASSIC),
                           ('scratch_modern', '.ml2', ASM_MODERN)]
            else:
                modules = [('time_one', '.ml', STANDARD.format(package='time_one')),
                           ('time_two', '.ml', STANDARD.format(package='time_two'))]
            try:
                libraries = {}
                for name, suffix, source in modules:
                    (source_dir / (name + suffix)).write_text(source, encoding='utf-8')
                for producer, compiler in compilers.items():
                    library_dir = folder / producer / 'lib'
                    library_dir.mkdir(parents=True, exist_ok=True)
                    libraries[producer] = library_dir
                    for name, suffix, _ in modules:
                        output = library_dir / (name + library_suffix)
                        invoke([*compiler_command(compiler), source_dir / (name + suffix), output,
                                '--target', target, '--emit', 'library', '-I', stdlib,
                                '--no-incremental', '--no-object-pipeline'], elsewhere, 'library')
                        if metadata(output.read_bytes()) is None:
                            raise AssertionError(f'not a native module: {output}')
                for name, suffix, _ in modules:
                    compare(libraries['python'] / (name + library_suffix), libraries['native'] / (name + library_suffix),
                            f'{target}/{case}/{name}: Python vs native library')
                    (source_dir / (name + suffix)).unlink()
                if list(source_dir.glob('*.ml*')):
                    raise AssertionError('provider source remains available')
                # All four producer/consumer combinations, plus mixed producers.
                mixed = folder / 'mixed' / 'lib'
                mixed.mkdir(parents=True, exist_ok=True)
                for index, (name, _, _) in enumerate(modules):
                    origin = libraries['python' if index == 0 else 'native'] / (name + library_suffix)
                    shutil.copy2(origin, mixed / origin.name)
                libraries['mixed'] = mixed
                if case == 'extern':
                    variants = {'binary': EXTERN_CALLER}
                elif case == 'scratch':
                    variants = {'binary': ASM_CALLER}
                else:
                    variants = {
                        'binary': STANDARD_CALLER.format(source_import='', source_check=''),
                        'source-and-binary': STANDARD_CALLER.format(source_import='import std.time as clock\n',
                            source_check='if clock.date.daysInMonth(2024, 2) != 29 then return 2 end if'),
                    }
                outputs = {}
                for variant, source in variants.items():
                    entry = host_dir / (variant + '.ml')
                    entry.write_text(source, encoding='utf-8')
                    for producer, library_dir in libraries.items():
                        for consumer, compiler in compilers.items():
                            app = folder / producer / consumer / variant
                            app.mkdir(parents=True, exist_ok=True)
                            output = app / ('host' + executable_suffix)
                            invoke([*compiler_command(compiler), entry, output, '--target', target,
                                    '-I', library_dir, '-I', stdlib, '--no-incremental', '--no-object-pipeline'],
                                   elsewhere, 'host')
                            outputs[(variant, producer, consumer)] = output
                            execution = {'target': target, 'case': case, 'variant': variant,
                                         'producer': producer, 'consumer': consumer,
                                         'image': str(output), 'status': 'not-run',
                                         'reason': 'compile-only or target differs from host'}
                            if target == host and not args.compile_only:
                                output.chmod(output.stat().st_mode | 0o111)
                                value = invoke([output], elsewhere, 'runtime')
                                marker = {'extern': 'native-extern-parity=ok',
                                          'scratch': 'native-scratch-parity=ok',
                                          'standard': 'native-standard-parity=ok'}[case]
                                if marker not in value:
                                    raise AssertionError(f'missing runtime marker: {output}')
                                execution.update(status='passed', reason='executed on matching x64 host')
                            report['runtime'].append(execution)
                            save()
                    for producer in libraries:
                        compare(outputs[(variant, producer, 'python')], outputs[(variant, producer, 'native')],
                                f'{target}/{case}/{variant}/{producer} provider: Python vs native host')
                    for consumer in compilers:
                        compare(outputs[(variant, 'python', consumer)], outputs[(variant, 'native', consumer)],
                                f'{target}/{case}/{variant}/{consumer} host: Python vs native providers')
            except Exception as exc:
                failure = {'target': target, 'case': case, 'error': str(exc)}
                report['failures'].append(failure)
                print('FAIL ' + json.dumps(failure), flush=True)
                save()
    report['passed'] = (not report['failures'] and bool(report['comparisons'])
                        and all(x['byte_identical'] for x in report['comparisons']))
    save()
    print(str(work / 'result.json'), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
