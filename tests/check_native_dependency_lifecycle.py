#!/usr/bin/env python3
"""A C-loaded library must retain the shared heap used by native dependencies."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from check_general_libraries import elf_exports, pe_exports


ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
CHILD = '''package dependency_a;
int answer() { return 42; }
array makeValue() { return [41, bytes(131072, 17)]; }
int readValue(array value) { return value[0] + value[1][131071] - 17; }
'''
OWNER = '''package dependency_b;
import dependency_a as child;
int answer() { return child.answer(); }
void collect() { gc_collect(); }
'''
C_HOST = r'''
#include <stdint.h>
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
typedef HMODULE image_handle;
static image_handle open_image(const char *path) { return LoadLibraryA(path); }
static void *get_symbol(image_handle image, const char *name) { return (void *)GetProcAddress(image, name); }
#else
#include <dlfcn.h>
typedef void *image_handle;
static image_handle open_image(const char *path) { return dlopen(path, RTLD_NOW | RTLD_LOCAL); }
static void *get_symbol(image_handle image, const char *name) { return dlsym(image, name); }
#endif
typedef int64_t (*int_call)(void);
typedef uint64_t (*value_call)(void);
typedef int64_t (*value_operation)(uint64_t);
typedef void (*void_call)(void);
#define CHECK(condition, code) do { if (!(condition)) { fprintf(stderr, "native dependency lifecycle check %d failed\n", code); return code; } } while (0)
int main(int argc, char **argv)
{
    CHECK(argc == 3, 1);
    image_handle owner = open_image(argv[1]);
    image_handle child = open_image(argv[2]);
    CHECK(owner && child, 2);
    int_call answer = (int_call)get_symbol(owner, "dependency_b__answer");
    void_call collect = (void_call)get_symbol(owner, "dependency_b__collect");
    int_call owner_status = (int_call)get_symbol(owner, "ml_library_status");
    int_call owner_shutdown = (int_call)get_symbol(owner, "ml_library_shutdown");
    int_call child_status = (int_call)get_symbol(child, "ml_library_status");
    int_call child_shutdown = (int_call)get_symbol(child, "ml_library_shutdown");
    value_call make_value = (value_call)get_symbol(child, "dependency_a__makeValue");
    value_operation read_value = (value_operation)get_symbol(child, "dependency_a__readValue");
    value_operation release_value = (value_operation)get_symbol(child, "ml_value_release");
    CHECK(answer && collect && owner_status && owner_shutdown && child_status && child_shutdown && make_value && read_value && release_value, 3);
    CHECK(owner_status() == 0 && child_status() == 0, 4);
    CHECK(answer() == 42, 5); /* Attaches A to the heap owned by B. */
    CHECK(owner_status() == 2 && child_status() == 2, 6);
    uint64_t value = make_value(); /* Owned by A's private C handle table. */
    CHECK(value != 0 && read_value(value) == 41, 7);
    collect();
    CHECK(read_value(value) == 41, 8);
    CHECK(child_shutdown() == 1, 9);
    CHECK(owner_shutdown() == 1, 10); /* B must not invalidate A's heap. */
    CHECK(owner_status() == 2 && child_status() == 2, 11);
    collect();
    CHECK(read_value(value) == 41 && answer() == 42, 12);
    CHECK(release_value(value) == 0, 13);
    CHECK(owner_shutdown() == 1 && child_shutdown() == 1, 14);
    CHECK(answer() == 42, 15);
    puts("PASS C owner/dependency: shared roots, shutdown busy, continued execution");
    /* A shared dependency graph remains loaded for the process lifetime. */
    return 0;
}
'''


def run(command, *, timeout, cwd, log):
    environment = os.environ.copy()
    environment.pop('LD_LIBRARY_PATH', None)
    result = subprocess.run([str(value) for value in command], cwd=cwd,
                            env=environment, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout)
    log.write_text(result.stdout, encoding='utf-8')
    if result.returncode:
        raise RuntimeError(f'{command!r} exited {result.returncode}\n{result.stdout[-18000:]}')
    return result.stdout


def exercise(compiler, target, folder, timeout, execute):
    command = [sys.executable, str(compiler)] if compiler.suffix == '.py' else [str(compiler)]
    elsewhere = folder / 'elsewhere'
    elsewhere.mkdir(parents=True, exist_ok=True)
    suffix = '.dll' if target == 'windows-x64' else '.so'
    images = []
    for module, content in (('dependency_a', CHILD), ('dependency_b', OWNER)):
        source = folder / (module + '.ml2')
        source.write_text(content, encoding='utf-8')
        output = folder / (module + suffix)
        run([*command, source, output, '--target', target, '--emit', 'library',
             '--syntax', 'modern', '--no-incremental', '--no-object-pipeline', '-I', folder, '-I', ROOT],
            timeout=timeout, cwd=elsewhere, log=folder / (module + '.build.log'))
        source.unlink()
        exports = pe_exports(output) if target == 'windows-x64' else elf_exports(output)
        assert {'ml_library_shutdown', 'ml_library_status', module + '__answer'} <= exports
        images.append(output)
    if execute:
        c_compiler = shutil.which('cc') or shutil.which('gcc')
        if c_compiler is None:
            raise RuntimeError('A C compiler is required for the native dependency lifecycle test')
        source = folder / 'host.c'
        source.write_text(C_HOST, encoding='utf-8')
        executable = folder / ('host.exe' if target == 'windows-x64' else 'host')
        linker_options = ['-ldl'] if target == 'linux-x64' else []
        run([c_compiler, '-std=c11', source, '-o', executable, *linker_options],
            timeout=timeout, cwd=elsewhere, log=folder / 'host.build.log')
        print(run([executable, images[1], images[0]], timeout=timeout, cwd=elsewhere,
                  log=folder / 'host.run.log'), end='', flush=True)
    else:
        print(f'PASS {target}: native dependency images and C exports; runtime NOT RUN', flush=True)
    return {'target': target, 'structure': 'passed',
            'c_dependency_lifecycle': 'passed' if execute else 'not-run', 'work': str(folder)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=REFERENCE_ROOT / 'mlc_win64.py')
    parser.add_argument('--target', choices=('linux-x64', 'windows-x64'), action='append')
    parser.add_argument('--compile-only', action='store_true')
    parser.add_argument('--timeout', type=int, default=300)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    temporary = tempfile.TemporaryDirectory(prefix='mlc-native-dependency-') if args.work is None else None
    work = args.work.resolve() if args.work else Path(temporary.name)
    work.mkdir(parents=True, exist_ok=True)
    host = 'windows-x64' if os.name == 'nt' else 'linux-x64' if sys.platform == 'linux' else ''
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        host = ''
    results = []
    for target in args.target or ['linux-x64', 'windows-x64']:
        folder = Path(tempfile.mkdtemp(prefix=target + '-', dir=work))
        results.append(exercise(compiler, target, folder, args.timeout,
                                execute=target == host and not args.compile_only))
    (work / 'native-dependency-lifecycle-results.json').write_text(json.dumps(results, indent=2) + '\n')


if __name__ == '__main__':
    main()
