#!/usr/bin/env python3
"""Compile source-free native imports and replace a DLL/SO without relinking.

Both targets are built by default. Runtime checks run only on a matching x64
host, unless --compile-only is supplied. Every build and expected diagnostic is
saved under --work; the result JSON distinguishes executed and structural tests.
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
import zlib

from check_general_libraries import elf_exports, pe_exports


ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
FIXTURES = ROOT / 'tests' / 'native_import'
MODULES = ('import_contracts', 'import_values', 'import_callbacks')
FOOTER = struct.Struct('<8sIIII')
REVISION_ONE = 'int revision() { return 1; }'
REVISION_TWO = 'int revision() { return 2; }'
BROKEN_SIGNATURE = 'int revision(int required) { return required; }'


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def crc32c(data):
    result = 0xFFFFFFFF
    for byte in data:
        result ^= byte
        for _ in range(8):
            result = (result >> 1) ^ (0x82F63B78 if result & 1 else 0)
    return result ^ 0xFFFFFFFF


def decode_data(data):
    """Read the primitive metadata wire format without importing either compiler."""
    position = 0

    def take(count):
        nonlocal position
        check(0 <= count <= len(data) - position, 'complete module data item')
        result = data[position:position + count]
        position += count
        return result

    def item(depth=0):
        check(depth <= 128, 'bounded module data nesting')
        kind = struct.unpack('<H', take(2))[0]
        if kind == 0:
            return None
        if kind in (1, 2):
            return kind == 2
        if kind == 3:
            return struct.unpack('<q', take(8))[0]
        if kind in (4, 5):
            raw = take(struct.unpack('<I', take(4))[0])
            return raw.decode('utf-8') if kind == 4 else raw
        check(kind == 6, 'known primitive module data tag')
        count = struct.unpack('<I', take(4))[0]
        check(count <= (len(data) - position) // 2, 'bounded module array count')
        return [item(depth + 1) for _ in range(count)]

    result = item()
    check(position == len(data), 'no trailing module data')
    return result


def module_payload(path, target):
    """Check the portable envelope offline; do not load a library in Python."""
    image = path.read_bytes()
    check(len(image) >= FOOTER.size, f'{path.name}: module footer exists')
    magic, version, length, crc, castagnoli = FOOTER.unpack_from(image, len(image) - FOOTER.size)
    check(magic == b'MLNMIR01' and version == 1, f'{path.name}: versioned MiniLang metadata')
    start = len(image) - FOOTER.size - length
    check(0 < start and 0 < length <= 64 * 1024 * 1024, f'{path.name}: bounded module payload')
    payload = image[start:-FOOTER.size]
    check(zlib.crc32(payload) == crc and crc32c(payload) == castagnoli,
          f'{path.name}: both module checksums')
    exports = pe_exports(path) if target == 'windows-x64' else elf_exports(path)
    getters = {name for name in exports if name.startswith('__ml_native_') and name.endswith('_v1')}
    check(len(getters) == 1, f'{path.name}: exactly one exported native module descriptor')
    envelope = decode_data(payload)
    check(isinstance(envelope, list) and len(envelope) == 7, f'{path.name}: native interface envelope')
    manifest = envelope[6]
    check(isinstance(manifest, list) and len(manifest) == 6, f'{path.name}: native ABI manifest')
    check(manifest[0] in getters, f'{path.name}: interface names its exported descriptor')
    # Full AST content identities also occur in the envelope and deliberately
    # change after a function-body edit. Compatibility uses the public API CRCs
    # and GC configuration, not that implementation identity.
    return manifest[1:4], start, next(iter(getters))


def run(command, *, timeout, cwd, log=None, success=True):
    command = [str(value) for value in command]
    environment = os.environ.copy()
    # A successful run must use the deployed image beside the executable.
    environment.pop('LD_LIBRARY_PATH', None)
    result = subprocess.run(command, cwd=cwd, env=environment, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout)
    if log is not None:
        log.write_text(result.stdout, encoding='utf-8')
    if success and result.returncode:
        raise RuntimeError(f'command failed ({result.returncode}): {command!r}\n{result.stdout[-18000:]}')
    if not success and result.returncode == 0:
        raise AssertionError(f'command unexpectedly succeeded: {command!r}\n{result.stdout[-4000:]}')
    return result


def compiler_command(path):
    return [sys.executable, str(path)] if path.suffix == '.py' else [str(path)]


def library_name(module, target):
    return module + '.dll' if target == 'windows-x64' else 'lib' + module + '.so'


def inspect_host(path, target, libraries, getters):
    image = path.read_bytes()
    if target == 'windows-x64':
        check(image[:2] == b'MZ', 'Windows host has a DOS header')
        pe = struct.unpack_from('<I', image, 0x3C)[0]
        check(image[pe:pe + 4] == b'PE\0\0', 'Windows host has a PE signature')
        check(struct.unpack_from('<H', image, pe + 4)[0] == 0x8664, 'Windows host is x64')
        check(not struct.unpack_from('<H', image, pe + 22)[0] & 0x2000, 'Windows host is an executable')
    else:
        check(image[:6] == b'\x7fELF\x02\x01', 'Linux host is little-endian ELF64')
        check(struct.unpack_from('<H', image, 18)[0] == 62, 'Linux host is x64')
        check(b'$ORIGIN\0' in image, 'Linux host uses executable-relative runtime lookup')
    for library, getter in zip(libraries, getters):
        check(library.name.encode() + b'\0' in image, f'host imports {library.name}')
        check(getter.encode() + b'\0' in image, f'host imports {getter}')


def exercise(compiler, target, folder, args, execute):
    command = compiler_command(compiler)
    library_dir = folder / 'libraries'
    app = folder / 'app'
    rebuild = folder / 'rebuild'
    elsewhere = folder / 'elsewhere'
    for directory in (library_dir, app, rebuild, elsewhere):
        directory.mkdir(parents=True, exist_ok=True)
    options = ['--target', target, '--no-incremental', '--no-object-pipeline', '-I', library_dir, '-I', ROOT]

    def compile_source(source, output, *, library=False, syntax=None, extra_options=None, success=True):
        build_options = list(options if extra_options is None else extra_options)
        if library:
            build_options += ['--emit', 'library']
        if syntax:
            build_options += ['--syntax', syntax]
        return run([*command, source, output, *build_options], timeout=args.timeout,
                   cwd=elsewhere, log=Path(str(output) + '.build.log'), success=success)

    original_values = (FIXTURES / 'import_values.ml2').read_text(encoding='utf-8')
    check(original_values.count(REVISION_ONE) == 1, 'fixture has one revision marker')
    for module in MODULES:
        shutil.copy2(FIXTURES / (module + '.ml2'), library_dir / (module + '.ml2'))
    libraries = []
    getters = []
    payloads = []
    for module in MODULES:
        source = library_dir / (module + '.ml2')
        output = library_dir / library_name(module, target)
        compile_source(source, output, library=True, syntax='modern')
        payload, _, getter = module_payload(output, target)
        libraries.append(output)
        payloads.append(payload)
        getters.append(getter)
        source.unlink()
    check(not list(library_dir.glob('*.ml*')), 'all dependency sources are absent before compiling hosts')
    print(f'PASS {compiler.name} {target}: three native libraries, source-free dependency chain', flush=True)

    modern_source = app / 'caller.ml2'
    classic_source = app / 'caller.ml'
    shutil.copy2(FIXTURES / 'caller.ml2', modern_source)
    shutil.copy2(FIXTURES / 'caller.ml', classic_source)
    suffix = '.exe' if target == 'windows-x64' else ''
    modern = app / ('modern' + suffix)
    classic = app / ('classic' + suffix)
    for source, output in ((modern_source, modern), (classic_source, classic)):
        compile_source(source, output)
        inspect_host(output, target, libraries, getters)
        for library in libraries:
            check(digest(app / library.name) == digest(library), f'{library.name}: compiler deployed exact library')
    hashes = {str(host.name): digest(host) for host in (modern, classic)}

    def unchanged_hosts():
        for host in (modern, classic):
            check(digest(host) == hashes[host.name], f'{host.name}: executable was not rebuilt or changed')

    def run_hosts(revision, stage):
        if not execute:
            return
        result = run([modern], timeout=args.timeout, cwd=elsewhere, log=app / (stage + '-modern.log'))
        check('native-import=ok;' in result.stdout, 'all 37 Modern semantic assertions passed')
        check(f'native-import-revision={revision}' in result.stdout, f'host executes library revision {revision}')
        result = run([classic], timeout=args.timeout, cwd=elsewhere, log=app / (stage + '-classic.log'))
        check('native-import-classic=ok' in result.stdout, 'Classic native imports passed')

    run_hosts(1, 'initial')

    # Only the deployed values library is rebuilt. Both program images and the
    # other deployed DLLs/SOs must remain byte-for-byte unchanged.
    source = rebuild / 'import_values.ml2'
    deployed_values = app / libraries[1].name
    other_hashes = {library.name: digest(app / library.name) for library in (libraries[0], libraries[2])}
    source.write_text(original_values.replace(REVISION_ONE, REVISION_TWO), encoding='utf-8')
    compile_source(source, deployed_values, library=True, syntax='modern')
    source.unlink()
    replacement_payload, _, replacement_getter = module_payload(deployed_values, target)
    check(replacement_payload == payloads[1] and replacement_getter == getters[1],
          'body-only replacement preserves the compiled interface and descriptor name')
    check(digest(deployed_values) != digest(libraries[1]), 'replacement contains different native code')
    unchanged_hosts()
    for name, old_hash in other_hashes.items():
        check(digest(app / name) == old_hash, f'{name}: unrelated dependency unchanged')
    run_hosts(2, 'replacement')
    print(f'PASS {compiler.name} {target}: compatible replacement, unchanged Modern/Classic host hashes', flush=True)

    # The app now contains revision 2, while -I points at revision 1. Rebuilding
    # in the same app directory must prefer the explicit binary include root;
    # deployed copies must neither create ambiguity nor override that root.
    repeated = app / ('repeated' + suffix)
    compile_source(modern_source, repeated)
    inspect_host(repeated, target, libraries, getters)
    check(digest(deployed_values) == digest(libraries[1]), 'explicit -I library wins over deployed local copy')
    unchanged_hosts()
    run_hosts(1, 'include-priority')
    if execute:
        output = run([repeated], timeout=args.timeout, cwd=elsewhere,
                     log=app / 'repeated-modern.log').stdout
        check('native-import=ok;' in output and 'native-import-revision=1' in output,
              'repeat compilation executes the explicitly selected library')

    # An ABI change keeps the getter name but changes its checked fingerprint.
    # The unchanged host must report incompatibility before calling user code.
    source.write_text(original_values.replace(REVISION_ONE, BROKEN_SIGNATURE), encoding='utf-8')
    compile_source(source, deployed_values, library=True, syntax='modern')
    source.unlink()
    broken_payload, _, broken_getter = module_payload(deployed_values, target)
    check(broken_payload != payloads[1] and broken_getter == getters[1],
          'signature change alters the interface while retaining the module identity')
    unchanged_hosts()
    if execute:
        result = run([modern], timeout=args.timeout, cwd=elsewhere,
                     log=app / 'incompatible-runtime.log', success=False)
        check('incompatible' in result.stdout.lower() and 'native-import=ok' not in result.stdout,
              'changed signature is rejected with a runtime compatibility diagnostic')
    shutil.copy2(libraries[1], deployed_values)

    # Corrupt and metadata-free images are inspected as data. These negative
    # compilation checks need no native loader and also run for Windows output.
    image = libraries[0].read_bytes()
    _, payload_start, _ = module_payload(libraries[0], target)
    corrupt = bytearray(image)
    corrupt[payload_start] ^= 1
    cases = (
        ('corrupt-metadata', bytes(corrupt), ('checksum',)),
        ('foreign-library', image[:payload_start], ('module information', 'module metadata', 'extern')),
    )
    for name, bad_image, diagnostics in cases:
        negative = folder / name
        negative.mkdir()
        (negative / libraries[0].name).write_bytes(bad_image)
        entry = negative / 'main.ml2'
        entry.write_text('import import_contracts;\nint main() { return 0; }\n', encoding='utf-8')
        output = negative / ('main' + suffix)
        result = compile_source(entry, output, extra_options=[
            '--target', target, '--no-incremental', '--no-object-pipeline', '-I', negative, '-I', ROOT,
        ], success=False)
        check(any(text in result.stdout.lower() for text in diagnostics),
              f'{name}: compiler explains the rejected module')
        check(not output.exists(), f'{name}: no executable emitted')
    unchanged_hosts()
    print(f'PASS {compiler.name} {target}: include priority, deployment and invalid-module diagnostics', flush=True)
    if execute:
        print(f'PASS {compiler.name} {target}: 37 semantic assertions, Classic, revision 1 -> 2, ABI rejection', flush=True)
    else:
        print(f'NOT RUN {compiler.name} {target}: runtime assertions and replacement/ABI behavior require a matching x64 host', flush=True)
    return {'compiler': str(compiler), 'target': target, 'structure': 'passed',
            'compiler_diagnostics': 'passed', 'runtime': 'passed' if execute else 'not-run',
            'runtime_abi_rejection': 'passed' if execute else 'not-run',
            'unchanged_host_sha256': hashes, 'work': str(folder)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, action='append', default=[],
                        help='compiler executable or Python entry script; repeat to compare compilers')
    parser.add_argument('--native', type=Path, help='also test this rebuilt self-hosted compiler')
    parser.add_argument('--target', choices=('windows-x64', 'linux-x64'), action='append')
    parser.add_argument('--compile-only', action='store_true', help='inspect output and diagnostics without executing target programs')
    parser.add_argument('--work', type=Path, help='retain binaries, build logs and results in this directory')
    parser.add_argument('--timeout', type=int, default=300, help='timeout per compilation or program, in seconds')
    args = parser.parse_args()
    compilers = args.compiler or [REFERENCE_ROOT / 'mlc_win64.py']
    if args.native:
        compilers.append(args.native)
    targets = args.target or ['linux-x64', 'windows-x64']
    temporary = tempfile.TemporaryDirectory(prefix='mlc-native-import-') if args.work is None else None
    work = args.work.resolve() if args.work else Path(temporary.name)
    work.mkdir(parents=True, exist_ok=True)
    host = 'windows-x64' if os.name == 'nt' else 'linux-x64' if sys.platform == 'linux' else ''
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        host = ''
    summary = []
    for index, compiler in enumerate(compilers):
        compiler = compiler.resolve()
        check(compiler.is_file(), f'compiler missing: {compiler}')
        compiler_work = work / f'compiler-{index}'
        compiler_work.mkdir(exist_ok=True)
        for target in targets:
            folder = Path(tempfile.mkdtemp(prefix=target + '-', dir=compiler_work))
            summary.append(exercise(compiler, target, folder, args,
                                    execute=target == host and not args.compile_only))
    (work / 'native-import-results.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(f'PASS {len(summary)} compiler/target combinations', flush=True)


if __name__ == '__main__':
    main()
