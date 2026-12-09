"""Verify Linux library closure, BUSY handling and actual mapping release.

Run with the Python compiler or a rebuilt native compiler. The native test
runs in a subprocess so an incorrect lifetime transition fails this check
without terminating the build driver. Windows ABI/image checks are covered by
check_general_libraries.py; this test deliberately uses Linux mincore(2).
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
SOURCE = """\
extern function writeMarker(fd as i32, text as cstr, count as i64) from "libc.so.6" symbol "write" returns i64
worker = void
synchronized workerMayFinish = false
function add(a as int, b as int) returns int
  return a + b
end function
function numbers() returns array
  return [1, 2, 3]
end function
function longCall(fd as int) returns int
  writeMarker(fd, "x", 1)
  threadSleep(500)
  return 42
end function
function backgroundWorker()
  global workerMayFinish
  while not workerMayFinish
    threadSleep(1)
  end while
  return 42
end function
function launchWorker() returns int
  global worker
  worker = Thread(backgroundWorker)
  if not worker.Start() then return 1 end if
  return 0
end function
function finishWorker() returns int
  global worker, workerMayFinish
  workerMayFinish = true
  if not worker.Join(5000) then return 1 end if
  return 0
end function
"""


def run(command, *, timeout=180):
    result = subprocess.run([str(value) for value in command], capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command!r}\n"
                           f"{result.stdout}{result.stderr}")
    return result.stdout


def check_image(image, labels_path):
    lib = ctypes.CDLL(str(image.resolve()))
    integer = ctypes.c_int64
    for name, arguments in (
            ('ml_library_status', []), ('ml_library_shutdown', []),
            ('add', [integer, integer]), ('numbers', []),
            ('ml_value_release', [integer]), ('longCall', [integer]),
            ('launchWorker', []), ('finishWorker', [])):
        function = getattr(lib, name)
        function.argtypes = arguments
        function.restype = integer
    assert lib.ml_library_status() == 0
    assert lib.add(2, 3) == 5
    assert lib.ml_library_status() == 2

    labels = {}
    for line in labels_path.read_text(encoding='utf-8').splitlines():
        if line.startswith('[label] '):
            _, name, value = line.split()
            labels[name] = int(value)
    load_base = ctypes.cast(lib.ml_library_status, ctypes.c_void_p).value - labels['ml_library_status']
    allocations = {name: ctypes.c_uint64.from_address(load_base + labels[name]).value
                   for name in ('heap_base', 'gc_mark_bits_base', 'gc_mark_stack_base')}
    assert all(allocations.values()), allocations

    handle = lib.numbers()
    assert handle > 0
    assert lib.ml_library_shutdown() == 1, 'a retained value must prevent closure'
    assert lib.ml_library_status() == 2
    assert lib.ml_value_release(handle) == 0

    # A pipe notification guarantees the foreign thread has entered the
    # generated handler before testing the nonblocking shutdown path.
    read_fd, write_fd = os.pipe()
    results = []
    thread = threading.Thread(target=lambda: results.append(lib.longCall(write_fd)))
    try:
        thread.start()
        assert os.read(read_fd, 1) == b'x'
        started = time.monotonic()
        assert lib.ml_library_shutdown() == 1, 'an active host call must return BUSY'
        elapsed = time.monotonic() - started
        assert elapsed < 0.25, f'shutdown waited for the handler: {elapsed:.3f}s'
        thread.join(5)
        assert not thread.is_alive() and results == [42], results
    finally:
        os.close(read_fd)
        os.close(write_fd)

    # No externally retained value remains here. The runtime's own worker
    # count must prevent closure until the native thread has terminated.
    assert lib.launchWorker() == 0
    assert lib.ml_library_shutdown() == 1, 'a managed worker must prevent closure'
    assert lib.finishWorker() == 0
    assert lib.ml_library_shutdown() == 0
    assert lib.ml_library_status() == 4
    assert lib.ml_library_shutdown() == 0, 'successful closure must be idempotent'
    assert lib.add(20, 22) == 0, 'a closed runtime must not execute a new call'

    # PROT_NONE/decommitted memory still has a mapping; ENOMEM distinguishes
    # genuine unmapping from merely changing the page protection or counters.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    libc.mincore.restype = ctypes.c_int
    page_size = os.sysconf('SC_PAGE_SIZE')
    for name, address in allocations.items():
        vector = ctypes.c_ubyte()
        ctypes.set_errno(0)
        result = libc.mincore(ctypes.c_void_p(address), page_size, ctypes.byref(vector))
        assert result == -1 and ctypes.get_errno() == errno.ENOMEM, (name, result, ctypes.get_errno())
    print('PASS: initialized once; BUSY for live values/active callers/workers; closed idempotently; heap/GC mappings released')


def exercise(compiler, work):
    work.mkdir(parents=True, exist_ok=True)
    source, image, labels = work / 'lifecycle.ml', work / 'lifecycle.so', work / 'lifecycle.labels'
    source.write_text(SOURCE, encoding='utf-8')
    command = [sys.executable, compiler] if compiler.suffix == '.py' else [compiler]
    run([*command, source, image, '--target', 'linux-x64', '--emit', 'library',
         '--dump-labels', labels, '-I', ROOT, '--no-incremental'])
    print(run([sys.executable, __file__, '--child', image, labels], timeout=30), end='')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'mlc_win64.py')
    parser.add_argument('--work', type=Path)
    parser.add_argument('--child', nargs=2, type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != 'linux':
        raise SystemExit('This mapping-lifetime regression requires a Linux host.')
    if args.child:
        check_image(*args.child)
    elif args.work:
        exercise(args.compiler.resolve(), args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='mlc-library-lifecycle-') as temporary:
            exercise(args.compiler.resolve(), Path(temporary))


if __name__ == '__main__':
    main()
