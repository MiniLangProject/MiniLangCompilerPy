"""Compile and load full-runtime MiniLang libraries through their public C ABI.

Each ctypes workload runs in a child process: an ABI crash or deadlock fails
the corresponding compiler/target case without losing the build diagnostics.
Windows libraries cross-built on Linux receive structural checks only.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import threading


ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'
I64 = C.c_int64
HANDLE = C.c_uint64
F64 = C.c_double
F32 = C.c_float

HELPERS = """\
package general_library_helper

function twice(value as int) returns int
  return value * 2
end function

async function asyncDouble(value as int) returns int
  return value * 2
end function

iterator function values(limit as int) returns int
  for i = 0 to limit
    yield i
  end for
end function

function asyncResult(value as int) returns int
  task = asyncDouble(value)
  return await task
end function

function iteratorTotal(limit as int) returns int
  total = 0
  for each value in values(limit)
    total = total + value
  end for
  return total
end function
"""

SOURCE = """\
import std.string as strings;
import "library_helpers.ml" as helpers;

int initializationCount = 0;
int currentState = initializeState();

i64 initializeState()
{
    global initializationCount;
    initializationCount += 1;
    return 100;
}

i64 initRuns() { return initializationCount; }
i64 stateValue() { return currentState; }
i64 addState(i64 amount) { global currentState; currentState += amount; return currentState; }
void resetState() { global currentState; currentState = 100; }
i64 identity(i64 value) { return value; }
int? maybeNumber(int? value) { return value; }
dynamic errorValue() { return error(1801, "expected managed failure"); }
int rejectedScalar() { return error(1802, "expected scalar failure"); }

i64 accumulate(i64 limit)
{
    int total = 0;
    for (int i = 0; i <= limit; i++)
    {
        if (i % 2 == 0) { total += helpers.twice(i); }
        else { total += i; }
    }
    return total;
}

i64 factorial(i64 value)
{
    if (value <= 1) { return 1; }
    return value * factorial(value - 1);
}

i64 sumEight(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i64 h)
{
    return a + b + c + d + e + f + g + h;
}

f64 mixed(i64 a, f64 b, i64 c, f64 d, i64 e, f64 f, i64 g, f64 h,
          i64 i, f64 j, i64 k, f64 l, i64 m, f64 n, i64 o, f64 p)
{
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8 +
           i * 9 + j * 10 + k * 11 + l * 12 + m * 13 + n * 14 + o * 15 + p * 16;
}

f64 manyFloats(f64 a, f64 b, f64 c, f64 d, f64 e, f64 f, f64 g, f64 h, f64 i, f64 j)
{
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8 + i * 9 + j * 10;
}

f32 scale32(f32 value) { return value * 1.5; }
bool positive(i64 value) { return value > 0; }
string decorate(string value) { return strings.toUpperAscii(value) + ":ok"; }
bytes echoBytes(bytes value) { return value; }
array makeNumbers(i64 first) { return [first, first + 1, first + 2]; }

i64 sumElements(array values)
{
    int total = 0;
    foreach (value in values) { total += value; }
    return total;
}

class Counter
{
    int value = 0;
    dynamic init(int initial) { this.value = initial; }
    int read() { return this.value; }
    int add(int amount) { this.value = this.value + amount; return this.value; }
}

Counter makeCounter(i64 initial) { return new Counter(initial); }
i64 counterValue(Counter value) { return value.read(); }
i64 counterAdd(Counter value, i64 amount) { return value.add(amount); }
dynamic makeAdder(i64 bias) { return i64 (i64 value) => value + bias; }
i64 withDefault(i64 value, i64 increment = 7) { return value + increment; }

i64 sumVariadic(i64 base, dynamic ...rest)
{
    int total = base;
    foreach (value in rest) { total += value; }
    return total;
}

i64 asyncRoundTrip(i64 value) { return helpers.asyncResult(value); }
i64 iteratorRoundTrip(i64 limit) { return helpers.iteratorTotal(limit); }

i64 collectGarbage(i64 rounds)
{
    for (int i = 0; i < rounds; i++)
    {
        dynamic garbage = ["temporary-" + i, array(128, i), new Counter(i)];
        gc_collect();
    }
    return rounds;
}
"""

SECOND_SOURCE = """\
package independent;
int independent = 900;
i64 stateValue() { return independent; }
i64 addState(i64 amount) { global independent; independent += amount; return independent; }
namespace nested
{
    i64 plus(i64 value) { return value + 1; }
}
"""


def run(command, *, timeout=180, cwd=None):
    command = [str(value) for value in command]
    result = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command!r}\n{result.stdout[-18000:]}")
    return result.stdout


def compiler_command(path: Path):
    return [sys.executable, str(path)] if path.suffix == '.py' else [str(path)]


def bind(library, name, arguments, result):
    fn = getattr(library, name)
    fn.argtypes = arguments
    fn.restype = result
    return fn


def bind_api(library):
    signatures = {
        'ml_value_i64': ([I64], HANDLE), 'ml_value_get_i64': ([HANDLE], I64),
        'ml_value_f64': ([F64], HANDLE), 'ml_value_get_f64': ([HANDLE], F64),
        'ml_value_bool': ([C.c_uint8], HANDLE), 'ml_value_get_bool': ([HANDLE], C.c_uint8),
        'ml_value_string': ([C.c_void_p, I64], HANDLE),
        'ml_value_bytes': ([C.c_void_p, I64], HANDLE),
        'ml_value_size': ([HANDLE], I64),
        'ml_value_copy_utf8': ([HANDLE, C.c_void_p, I64], I64),
        'ml_value_copy_bytes': ([HANDLE, C.c_void_p, I64], I64),
        'ml_value_array': ([I64], HANDLE),
        'ml_value_array_get': ([HANDLE, I64], HANDLE),
        'ml_value_array_set': ([HANDLE, I64, HANDLE], I64),
        'ml_value_retain': ([HANDLE], HANDLE), 'ml_value_release': ([HANDLE], I64),
        'ml_invoke': ([C.c_char_p, I64, C.POINTER(HANDLE)], HANDLE),
        'ml_call': ([HANDLE, I64, C.POINTER(HANDLE)], HANDLE),
        'ml_last_error': ([], HANDLE), 'ml_clear_error': ([], None),
        'ml_value_is_error': ([HANDLE], C.c_uint8),
        'ml_value_error_code': ([HANDLE], I64),
        'ml_value_error_message': ([HANDLE], HANDLE),
        'ml_library_status': ([], I64), 'ml_library_shutdown': ([], I64),
    }
    for name, (arguments, result) in signatures.items():
        bind(library, name, arguments, result)
    return library


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def assert_error(library, message):
    error = library.ml_last_error()
    check(error != 0, message)
    check(library.ml_value_release(error) == 0, 'release error handle')
    library.ml_clear_error()


def copy_value(library, handle, *, raw=False):
    size = library.ml_value_size(handle)
    check(size >= 0, 'valid managed value size')
    buffer = C.create_string_buffer(size + 4)
    C.memset(buffer, 0xA5, size + 4)
    copier = library.ml_value_copy_bytes if raw else library.ml_value_copy_utf8
    check(copier(handle, buffer, size) == size, 'managed value copy length')
    check(buffer.raw[size:] == b'\xA5' * 4, 'copy must not add NUL or overwrite capacity')
    return buffer.raw[:size]


def worker(library_path: Path, second_path: Path):
    library = bind_api(C.CDLL(str(library_path.resolve())))
    for name in ('initRuns', 'stateValue'):
        bind(library, name, [], I64)
    bind(library, 'resetState', [], None)
    bind(library, 'maybeNumber', [HANDLE], HANDLE)
    bind(library, 'errorValue', [], HANDLE)
    bind(library, 'rejectedScalar', [], I64)
    for name in ('addState', 'identity', 'accumulate', 'factorial', 'collectGarbage',
                 'asyncRoundTrip', 'iteratorRoundTrip'):
        bind(library, name, [I64], I64)
    bind(library, 'sumEight', [I64] * 8, I64)
    bind(library, 'mixed', [kind for _ in range(8) for kind in (I64, F64)], F64)
    bind(library, 'manyFloats', [F64] * 10, F64)
    bind(library, 'scale32', [F32], F32)
    bind(library, 'positive', [I64], C.c_uint8)
    for name in ('decorate', 'echoBytes'):
        bind(library, name, [HANDLE], HANDLE)
    for name in ('makeCounter', 'makeNumbers', 'makeAdder'):
        bind(library, name, [I64], HANDLE)
    for name in ('counterValue', 'sumElements'):
        bind(library, name, [HANDLE], I64)
    bind(library, 'counterAdd', [HANDLE, I64], I64)

    # Race the first managed entry, so module initialization really must be once.
    barrier = threading.Barrier(4)
    def initialize(_):
        barrier.wait()
        return library.initRuns(), library.factorial(6)
    with ThreadPoolExecutor(max_workers=4) as pool:
        check(list(pool.map(initialize, range(4))) == [(1, 720)] * 4, 'thread-safe one-time initialization')
    print('PASS initialization and first calls from foreign threads', flush=True)

    check(library.accumulate(10) == 85, 'loops, branch and imported helper call')
    check(library.factorial(10) == 3628800, 'recursive function calls')
    check(library.sumEight(*range(1, 9)) == 36, 'eight native integer arguments')
    mixed = [value for i in range(1, 9) for value in (i, i + 0.0625)]
    expected = sum((index + 1) * value for index, value in enumerate(mixed))
    check(library.mixed(*mixed) == expected, 'mixed integer/floating register and stack arguments')
    exact_mixed = [value for i in range(1, 9) for value in (i, i + 0.25)]
    check(library.mixed(*exact_mixed) == 798.0, 'native float result accepts exact numeric arithmetic')
    floats = [i + 0.125 for i in range(10)]
    check(library.manyFloats(*floats) == sum((i + 1) * value for i, value in enumerate(floats)),
          'floating-point arguments beyond all argument registers')
    check(library.scale32(1.25) == 1.875, 'C float parameter and result')
    check(library.scale32(2.0) == 3.0, 'C float result after exact integer normalization')
    check(library.positive(1) == 1 and library.positive(-1) == 0, 'boolean native result')
    for value in (-(1 << 60), (1 << 60) - 1, 5000000000):
        check(library.identity(value) == value, 'signed61 value roundtrip')
    for value in (1 << 60, -(1 << 60) - 1):
        library.ml_clear_error()
        check(library.identity(value) == 0, 'out-of-range input is rejected')
        assert_error(library, 'out-of-range input must set last_error')
    check(library.asyncRoundTrip(21) == 42, 'async body and await')
    check(library.iteratorRoundTrip(8) == 36, 'iterator body and iteration')
    print('PASS native scalar ABI, normal bodies, imports, recursion, async and iterators', flush=True)

    owned = []
    def own(value):
        check(value != 0, 'expected a managed value handle')
        owned.append(value)
        return value
    def release(value):
        check(library.ml_value_release(value) == 0, 'release owned handle')
        owned.remove(value)

    encoded = 'héllo🌌'.encode('utf-8')
    text = own(library.ml_value_string(C.c_char_p(encoded), len(encoded)))
    decorated = own(library.decorate(text))
    check(copy_value(library, decorated) == 'HéLLO🌌:ok'.encode('utf-8'), 'UTF-8 string and std.string')
    too_small = C.create_string_buffer(b'\xA5' * 4, 4)
    check(library.ml_value_copy_utf8(decorated, too_small, 4) == -1, 'reject short output buffer')
    check(too_small.raw == b'\xA5' * 4, 'short output buffer remains intact')
    assert_error(library, 'short buffer error')

    payload = b'\0\x01\xffMiniLang\0tail'
    original_bytes = own(library.ml_value_bytes(C.c_char_p(payload), len(payload)))
    echoed = own(library.echoBytes(original_bytes))
    release(original_bytes)
    check(copy_value(library, echoed, raw=True) == payload, 'bytes with embedded NUL')

    array = own(library.ml_value_array(3))
    for index, number in enumerate((20, 22, 0)):
        value = own(library.ml_value_i64(number))
        check(library.ml_value_array_set(array, index, value) == 0, 'set managed array element')
        release(value)
    check(library.sumElements(array) == 42, 'host-created array passed to normal body')
    element = own(library.ml_value_array_get(array, 1))
    check(library.ml_value_get_i64(element) == 22, 'read array element')
    returned_array = own(library.makeNumbers(10))
    check(library.sumElements(returned_array) == 33, 'returned array handle')

    counter = own(library.makeCounter(37))
    retained = own(library.ml_value_retain(counter))
    check(retained != counter, 'retain creates independently releasable handle')
    stale = counter
    release(counter)
    check(library.counterAdd(retained, 5) == 42, 'mutable class object')
    check(library.collectGarbage(4) == 4, 'explicit collection')
    check(library.counterValue(retained) == 42, 'retained object survives collection')
    check(copy_value(library, decorated) == 'HéLLO🌌:ok'.encode('utf-8'), 'string survives collection')
    check(library.sumElements(array) == 42, 'array survives collection')
    check(library.ml_value_release(stale) == -1, 'stale handle release is rejected')
    assert_error(library, 'stale handle generation error')

    precision = 1.23456789012345
    floating = own(library.ml_value_f64(precision))
    check(library.ml_value_get_f64(floating) == precision, 'boxed double precision')
    truth = own(library.ml_value_bool(1))
    check(library.ml_value_get_bool(truth) == 1, 'managed boolean')
    value = own(library.ml_value_i64(35))
    check(library.maybeNumber(0) == 0, 'optional value accepts and returns void')
    optional = own(library.maybeNumber(value))
    check(library.ml_value_get_i64(optional) == 35, 'optional scalar uses managed handle')
    arguments = (HANDLE * 1)(value)
    default_result = own(library.ml_invoke(b'withDefault', 1, arguments))
    check(library.ml_value_get_i64(default_result) == 42, 'default parameter through generic call')
    variadic_values = [own(library.ml_value_i64(i)) for i in range(1, 5)]
    variadic_result = own(library.ml_invoke(b'sumVariadic', 4, (HANDLE * 4)(*variadic_values)))
    check(library.ml_value_get_i64(variadic_result) == 10, 'variadic arguments through generic call')
    closure = own(library.makeAdder(7))
    closure_result = own(library.ml_call(closure, 1, arguments))
    check(library.ml_value_get_i64(closure_result) == 42, 'captured closure through ml_call')
    library.collectGarbage(2)
    check(library.ml_value_get_i64(closure_result) == 42, 'generic result survives collection')
    managed_error = own(library.errorValue())
    check(library.ml_value_is_error(managed_error) == 1 and library.ml_value_error_code(managed_error) == 1801,
          'returned managed error remains inspectable')
    message = own(library.ml_value_error_message(managed_error))
    check(copy_value(library, message) == b'expected managed failure', 'managed error message')
    library.ml_clear_error()
    check(library.rejectedScalar() == 0, 'scalar error returns native sentinel')
    last_error = own(library.ml_last_error())
    # An explicit int return contract may replace the error value with the
    # normal MiniLang type-contract diagnostic. Preserve that language rule.
    check(library.ml_value_error_code(last_error) != 0, 'scalar error stays out of host control flow')
    library.ml_clear_error()
    unknown = own(library.ml_invoke(b'does_not_exist', 0, None))
    check(library.ml_value_is_error(unknown) == 1, 'unknown export returns an inspectable error')
    library.ml_clear_error()
    for handle in list(owned):
        release(handle)
    print('PASS managed types, ownership, GC, nullable values, errors, defaults, variadics and closures', flush=True)

    def threaded_values(seed):
        for iteration in range(16):
            expected = seed * 100 + iteration
            handle = library.makeCounter(expected)
            check(handle != 0, 'thread-created object handle')
            if iteration % 4 == 0:
                library.collectGarbage(1)
            check(library.counterValue(handle) == expected, 'foreign-thread object survives concurrent calls')
            check(library.ml_value_release(handle) == 0, 'thread release')
            check(library.factorial(7) == 5040, 'foreign-thread numeric call')
        return True
    with ThreadPoolExecutor(max_workers=4) as pool:
        check(all(pool.map(threaded_values, range(4))), 'foreign-thread managed calls')

    error_barrier = threading.Barrier(2)
    def thread_error(should_fail):
        library.ml_clear_error()
        if should_fail:
            check(library.ml_value_release(0x7FFFFFFF00000001) == -1, 'invalid handle')
        error_barrier.wait()
        error = library.ml_last_error()
        check(bool(error) == should_fail, 'last_error must be local to the calling thread')
        if error:
            library.ml_value_release(error)
        library.ml_clear_error()
        return True
    with ThreadPoolExecutor(max_workers=2) as pool:
        check(all(pool.map(thread_error, (True, False))), 'thread-local error state')
    print('PASS concurrent foreign-thread managed calls and isolated error state', flush=True)

    check(library.stateValue() == 100, 'initial global state')
    check(library.addState(5) == 105, 'persistent globals across exports')
    reopened = C.CDLL(str(library_path.resolve()))
    bind(reopened, 'stateValue', [], I64)
    bind(reopened, 'initRuns', [], I64)
    check(reopened.stateValue() == 105 and reopened.initRuns() == 1, 'repeated load shares initialized module')
    second = bind_api(C.CDLL(str(second_path.resolve())))
    check(second.ml_library_status() == 0, 'secondary library has not initialized before first managed call')
    bind(second, 'independent__stateValue', [], I64)
    bind(second, 'independent__addState', [I64], I64)
    bind(second, 'independent__nested__plus', [I64], I64)
    check(second.independent__stateValue() == 900 and second.independent__addState(3) == 903,
          'second independent library and package exports')
    check(second.independent__nested__plus(41) == 42, 'nested namespace export')
    second_argument = second.ml_value_i64(41)
    second_result = second.ml_invoke(b'independent.nested.plus', 1, (HANDLE * 1)(second_argument))
    check(second.ml_value_get_i64(second_result) == 42, 'qualified generic export name')
    check(second.ml_value_release(second_result) == 0 and second.ml_value_release(second_argument) == 0,
          'independent library handle lifetime')
    check(second.ml_library_status() == 2, 'secondary library is ready')
    check(library.stateValue() == 105, 'library globals remain independent')
    library.resetState()
    check(library.stateValue() == 100, 'void-returning export')
    print('PASS repeated loads, independent full runtimes, packages and namespaces', flush=True)

    pending = second.ml_value_i64(42)
    check(pending != 0 and second.ml_library_shutdown() == 1, 'live handles prevent library shutdown')
    check(second.ml_library_status() == 2 and second.ml_value_get_i64(pending) == 42,
          'busy shutdown leaves the runtime usable')
    check(second.ml_value_release(pending) == 0, 'release final external handle')
    check(second.ml_library_shutdown() == 0 and second.ml_library_status() == 4,
          'idle secondary runtime shuts down')
    check(second.ml_library_shutdown() == 0, 'shutdown is idempotent')
    check(second.independent__stateValue() == 0 and second.ml_library_status() == 4,
          'closed image rejects further managed entry without reinitializing')
    print('PASS live-handle shutdown refusal, successful shutdown and closed-state entry', flush=True)


def pe_exports(path: Path):
    image = path.read_bytes()
    check(image[:2] == b'MZ', 'PE DOS signature')
    pe = struct.unpack_from('<I', image, 0x3C)[0]
    check(image[pe:pe + 4] == b'PE\0\0', 'PE signature')
    machine, count, _, _, _, optional_size, flags = struct.unpack_from('<HHIIIHH', image, pe + 4)
    check(machine == 0x8664 and flags & 0x2000, 'AMD64 DLL flag')
    optional = pe + 24
    check(struct.unpack_from('<H', image, optional)[0] == 0x20B, 'PE32+ image')
    sections = []
    for i in range(count):
        offset = optional + optional_size + i * 40
        name, vsize, rva, rawsize, raw, _, _, _, _, section_flags = struct.unpack_from('<8sIIIIIIHHI', image, offset)
        check(section_flags & 0xA0000000 != 0xA0000000, 'no writable executable PE section')
        sections.append((name.rstrip(b'\0'), vsize, rva, rawsize, raw))
    def offset(rva):
        for _name, _vsize, start, size, raw in sections:
            if start <= rva < start + size:
                return raw + rva - start
        raise AssertionError(f'PE RVA {rva:#x} is not backed by a file section')
    directories = [struct.unpack_from('<II', image, optional + 112 + i * 8) for i in range(16)]
    check(directories[0][0] and directories[1][0] and directories[5][0], 'export/import/base-relocation directories')
    export = offset(directories[0][0])
    count = struct.unpack_from('<I', image, export + 24)[0]
    names_rva = struct.unpack_from('<I', image, export + 32)[0]
    names = []
    for i in range(count):
        name_rva = struct.unpack_from('<I', image, offset(names_rva) + i * 4)[0]
        pos = offset(name_rva)
        names.append(image[pos:image.index(b'\0', pos)].decode('ascii'))
    check(names == sorted(names) and len(names) == len(set(names)), 'sorted unique PE exports')
    reloc_offset = offset(directories[5][0])
    end = reloc_offset + directories[5][1]
    while reloc_offset < end:
        _page, size = struct.unpack_from('<II', image, reloc_offset)
        check(size >= 8 and size % 4 == 0 and reloc_offset + size <= end, 'valid PE relocation block')
        for index in range(reloc_offset + 8, reloc_offset + size, 2):
            check(struct.unpack_from('<H', image, index)[0] >> 12 in (0, 10), 'PE absolute/DIR64 relocation type')
        reloc_offset += size
    return set(names)


def elf_exports(path: Path):
    image = path.read_bytes()
    check(image[:6] == b'\x7fELF\x02\x01', 'ELF64 little-endian image')
    check(struct.unpack_from('<HH', image, 16) == (3, 62), 'AMD64 shared-object header')
    phoff, shoff = struct.unpack_from('<QQ', image, 32)
    phsize, phcount, shsize, shcount, _ = struct.unpack_from('<HHHHH', image, 54)
    for i in range(phcount):
        kind, flags = struct.unpack_from('<II', image, phoff + i * phsize)
        if kind == 1:
            check(flags & 3 != 3, 'no writable executable ELF segment')
    sections = [struct.unpack_from('<IIQQQQIIQQ', image, shoff + i * shsize) for i in range(shcount)]
    names = set()
    for section in sections:
        if section[1] != 11:
            continue
        strings = sections[section[6]]
        for position in range(section[4], section[4] + section[5], section[9]):
            name, _info, _other, index, _value, _size = struct.unpack_from('<IBBHQQ', image, position)
            if not index or not name:
                continue
            start = strings[4] + name
            names.add(image[start:image.index(b'\0', start)].decode('ascii'))
    return names


def c_host(directory: Path, library: Path, *, timeout):
    compiler = shutil.which('cc') or shutil.which('gcc')
    if not compiler or sys.platform != 'linux':
        return 'SKIP C host: no Linux C compiler available'
    source = directory / 'host.c'
    source.write_text(r'''
#include <stdint.h>
#include <stdio.h>
#include <pthread.h>
#include "libgeneral.so.h"

static void *worker(void *argument)
{
    intptr_t seed = (intptr_t)argument;
    for (int i = 0; i < 12; ++i) {
        int64_t expected = seed * 100 + i;
        uint64_t object = makeCounter(expected);
        if (object == 0) return (void *)(intptr_t)1;
        if ((i % 4) == 0) collectGarbage(1);
        if (counterValue(object) != expected) return (void *)(intptr_t)2;
        if (ml_value_release(object) != 0) return (void *)(intptr_t)3;
        if (factorial(7) != 5040) return (void *)(intptr_t)4;
    }
    return NULL;
}

int main(void)
{
    if (initRuns() != 1 || sumEight(1, 2, 3, 4, 5, 6, 7, 8) != 36) return 1;
    pthread_t threads[4];
    for (intptr_t i = 0; i < 4; ++i)
        if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0) return 2;
    for (int i = 0; i < 4; ++i) {
        void *result;
        if (pthread_join(threads[i], &result) != 0 || result != NULL) return 3;
    }
    puts("PASS generated C header, native link and pthread callers");
    return 0;
}
''', encoding='utf-8')
    executable = directory / 'c-host'
    run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-pthread', source,
         '-I', directory, '-L', directory, '-Wl,-rpath,$ORIGIN', '-lgeneral', '-o', executable], timeout=timeout)
    return run([executable], timeout=timeout).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, action='append', default=[])
    parser.add_argument('--native', type=Path)
    parser.add_argument('--target', choices=('windows-x64', 'linux-x64'), action='append')
    parser.add_argument('--work', type=Path)
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--worker', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--second', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker, args.second)
        return
    compilers = args.compiler or [REFERENCE_ROOT / 'mlc_win64.py']
    if args.native:
        compilers.append(args.native)
    targets = args.target or ['linux-x64', 'windows-x64']
    temporary = tempfile.TemporaryDirectory(prefix='mlc-general-library-') if args.work is None else None
    work = args.work.resolve() if args.work else Path(temporary.name)
    work.mkdir(parents=True, exist_ok=True)
    source = work / 'general.ml2'
    helper = work / 'library_helpers.ml'
    second_source = work / 'second.ml2'
    source.write_text(SOURCE, encoding='utf-8')
    helper.write_text(HELPERS, encoding='utf-8')
    second_source.write_text(SECOND_SOURCE, encoding='utf-8')
    summary = []
    host = 'windows-x64' if os.name == 'nt' else 'linux-x64' if sys.platform == 'linux' else ''
    if platform.machine().lower() not in ('x86_64', 'amd64'):
        host = ''
    required = {'accumulate', 'factorial', 'sumEight', 'mixed', 'makeCounter',
                'ml_value_string', 'ml_value_retain', 'ml_invoke', 'ml_call', 'ml_last_error',
                'ml_library_status', 'ml_library_shutdown'}
    for index, compiler in enumerate(compilers):
        compiler = compiler.resolve()
        check(compiler.is_file(), f'compiler missing: {compiler}')
        command = compiler_command(compiler)
        for target in targets:
            folder = work / f'compiler-{index}' / target
            folder.mkdir(parents=True, exist_ok=True)
            library = folder / ('general.dll' if target == 'windows-x64' else 'libgeneral.so')
            second = folder / ('second.dll' if target == 'windows-x64' else 'libsecond.so')
            options = ['--target', target, '--emit', 'library', '--no-incremental',
                       '--no-object-pipeline', '-I', ROOT, '-I', work]
            for entry, output in ((source, library), (second_source, second)):
                output_text = run([*command, entry, output, *options], timeout=args.timeout)
                Path(str(output) + '.build.log').write_text(output_text, encoding='utf-8')
            exports = pe_exports(library) if target == 'windows-x64' else elf_exports(library)
            check(required <= exports, f'missing exports: {sorted(required - exports)}')
            header = Path(str(library) + '.h')
            check(header.is_file(), 'generated C header')
            header_text = header.read_text(encoding='utf-8')
            check('ml_invoke' in header_text and 'sumEight' in header_text, 'header public declarations')
            print(f'PASS {compiler.name} {target}: shared-image structure, exports and header', flush=True)
            executed = target == host
            if executed:
                output = run([sys.executable, Path(__file__).resolve(), '--worker', library,
                              '--second', second], timeout=args.timeout)
                print(output, end='', flush=True)
                print(c_host(folder, library, timeout=args.timeout), flush=True)
            else:
                print(f'NOT RUN {target}: target execution requires a matching x64 host', flush=True)
            summary.append({'compiler': str(compiler), 'target': target, 'structure': 'passed',
                            'runtime': 'passed' if executed else 'not-run', 'output': str(library)})
    (work / 'general-library-results.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(f'PASS {len(summary)} compiler/target combinations', flush=True)


if __name__ == '__main__':
    main()
