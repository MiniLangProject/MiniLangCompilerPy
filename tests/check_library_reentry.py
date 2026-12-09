"""Exercise managed worker A -> foreign MiniLang library B -> A reentry.

The host remains inside A while joining its managed worker. B temporarily
installs its own runtime context on that worker's OS thread. A must recover
the worker's original context independently of the currently installed GS.
The child timeout turns an entrance-lock deadlock into a test failure.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def sources(first, second):
    first_source = f"""\
extern function foreignB(value as i64) from {json.dumps(str(second))} symbol "bounce" returns i64
function leaf(value as int) returns int
  if threadLogicalId() != "worker-A" then return -101 end if
  keep = [value, "A-root"]
  gc_collect()
  if keep[1] != "A-root" then return -102 end if
  return keep[0] + 1
end function
function managedWorker()
  keep = [40, "caller-root"]
  value = foreignB(keep[0])
  if threadLogicalId() != "worker-A" then return -103 end if
  gc_collect()
  if keep[1] != "caller-root" then return -104 end if
  return value
end function
function roundTrip() returns int
  worker = Thread(managedWorker, "worker-A")
  if not worker.Start() then return -105 end if
  if not worker.Join() then return -106 end if
  value = worker.Result()
  if not worker.Close() then return -107 end if
  return value
end function
"""
    second_source = f"""\
extern function backA(value as i64) from {json.dumps(str(first))} symbol "leaf" returns i64
function bounce(value as int) returns int
  previous = threadLogicalId()
  keep = [value, "B-root"]
  result = backA(keep[0])
  if threadLogicalId() != previous then return -201 end if
  gc_collect()
  if keep[1] != "B-root" then return -202 end if
  return result + 1
end function
"""
    return first_source, second_source


def run(command, *, timeout=180):
    result = subprocess.run([str(value) for value in command], capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command!r}\n"
                           f"{result.stdout}{result.stderr}")
    return result.stdout


def check_images(first, second):
    libraries = [ctypes.CDLL(str(image)) for image in (first, second)]
    for lib in libraries:
        lib.ml_library_shutdown.argtypes = []
        lib.ml_library_shutdown.restype = ctypes.c_int64
        lib.ml_library_status.argtypes = []
        lib.ml_library_status.restype = ctypes.c_int64
    call = libraries[0].roundTrip
    call.argtypes = []
    call.restype = ctypes.c_int64
    assert call() == 42
    # Repeated workers may reuse native thread identities. Inactive registry
    # entries must never be selected when a later worker enters the library.
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: call(), range(8)))
    assert results == [42] * 8, results
    for lib in libraries:
        assert lib.ml_library_shutdown() == 0
        assert lib.ml_library_status() == 4
    print('PASS: managed worker A -> B -> A reentry; GC roots and contexts restored; repeated workers and host threads')


def exercise(compiler, work):
    work.mkdir(parents=True, exist_ok=True)
    images = [work / 'libworker_a.so', work / 'libworker_b.so']
    command = [sys.executable, compiler] if compiler.suffix == '.py' else [compiler]
    for image, text in zip(images, sources(*images)):
        source = image.with_suffix('.ml')
        source.write_text(text, encoding='utf-8')
        run([*command, source, image, '--target', 'linux-x64', '--emit', 'library',
             '-I', ROOT, '--no-incremental'])
    try:
        result = run([sys.executable, __file__, '--child', *images], timeout=15)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('managed worker A -> B -> A reentry deadlocked') from exc
    print(result, end='')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'mlc_win64.py')
    parser.add_argument('--work', type=Path)
    parser.add_argument('--child', nargs=2, type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != 'linux':
        raise SystemExit('This foreign-library reentry regression requires a Linux host.')
    if args.child:
        check_images(*args.child)
    elif args.work:
        exercise(args.compiler.resolve(), args.work.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='mlc-library-reentry-') as temporary:
            exercise(args.compiler.resolve(), Path(temporary))


if __name__ == '__main__':
    main()
