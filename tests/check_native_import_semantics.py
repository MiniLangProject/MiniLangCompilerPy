"""Exercise managed native imports with types unknown when the DLL was built.

A preceding module intentionally changes struct/enum IDs. The second library
then receives host-only ordinary and binary structs, an eight-argument method,
and returns a class whose private field/method names have been lowered. Source
modules are removed before either compiler builds the consuming executable.
The implementation is replaced afterwards without rebuilding any executable.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REFERENCE_ROOT = ROOT if (ROOT / 'mlc_win64.py').is_file() else ROOT.parent / 'MiniLangCompilerPy'

LIBRARY = """\
package semantics_lib
class Secret
  private amount as int = 2
  private function add(value as int) returns int
    this.amount = this.amount + value
    return this.amount
  end function
  function step(value as int) returns int
    return this.add(value)
  end function
  function step(value as string) returns int
    return len(value)
  end function
  function publish(value)
    global methodOnly
    methodOnly = value
  end function
end class
enum State
  Ready,
  Done,
end enum
function run() returns int
  value = Secret()
  return value.step(40)
end function
function makeSecret()
  return Secret()
end function
function use(value, amount)
  return value.step(amount)
end function
function readAny(value)
  return value.value
end function
function setAny(value, replacement)
  value.value = replacement
end function
function createAny(constructor, first, second)
  return constructor(first, second)
end function
function callEight(value)
  return value.sum(1, 2, 3, 4, 5, 6, 7, 8)
end function
function isSecret(value)
  return value is Secret
end function
function state()
  return State.Ready
end function
function isState(value)
  return value is State
end function
function binarySize(value)
  return nativeBinarySize(value)
end function
function binaryOffset(value)
  return nativeBinaryOffset(value, "extra")
end function
function binaryReference(value, index)
  return nativeBinaryRefOffset(value, index)
end function
function isBinary(value)
  return nativeIsBinaryStruct(value)
end function
function binaryPointer(value)
  return nativeBinaryPtr(value)
end function
function initializeOnly(value)
  global onlyInside
  onlyInside = value
end function
function readOnly()
  global onlyInside
  return onlyInside
end function
sharedExisting = 5
namespace nested
  function initializeOnly(value)
    global nestedOnly
    nestedOnly = value
  end function
  function writeExisting(value)
    global sharedExisting
    sharedExisting = value
  end function
end namespace
function revision() returns int
  return 1
end function
"""

PREFIX = """\
package prefix
struct Padding
  unused,
end struct
enum Color
  Red,
end enum
function noop() returns int
  return 0
end function
"""

CALLER = """\
import prefix
import semantics_lib as lib
struct HostRecord
  value,
  extra,
end struct
binary struct HostBinary
  value as i32,
  extra as i64,
end struct
binary struct HostReferences
  payload as bytes,
end struct
class HostSum
  function sum(a, b, c, d, e, f, g, h)
    return a + b + c + d + e + f + g + h
  end function
end class
function main(args)
  secret = lib.makeSecret()
  if secret.step(40) != 42 then return 1 end if
  if secret.step("word") != 4 then return 21 end if
  if lib.use(secret, 1) != 43 then return 2 end if
  if not lib.isSecret(secret) then return 3 end if
  record = lib.createAny(HostRecord, 39, 2)
  if lib.readAny(record) != 39 then return 4 end if
  lib.setAny(record, 42)
  if record.value != 42 or record.extra != 2 then return 5 end if
  native_record = lib.createAny(HostBinary, 39, 5000000000)
  if lib.readAny(native_record) != 39 then return 6 end if
  lib.setAny(native_record, 42)
  if native_record.value != 42 or native_record.extra != 5000000000 then return 7 end if
  if lib.callEight(HostSum()) != 36 then return 8 end if
  state = lib.state()
  if not (state is lib.State) then return 9 end if
  if not lib.isState(lib.State.Ready) then return 10 end if
  if not lib.isBinary(native_record) or lib.isBinary(record) then return 11 end if
  if lib.binarySize(native_record) != 16 or lib.binaryOffset(native_record) != 8 then return 12 end if
  if lib.binaryPointer(native_record) != nativeBinaryPtr(native_record) then return 13 end if
  refs = HostReferences(bytes(4, 17))
  if lib.binaryReference(refs, 0) != 0 or lib.binaryReference(refs, 1) != -1 then return 14 end if
  if typeof(lib.onlyInside) != "void" then return 15 end if
  lib.initializeOnly(42)
  if lib.onlyInside != 42 then return 16 end if
  lib.onlyInside = 43
  if lib.readOnly() != 43 then return 17 end if
  lib.nested.initializeOnly(52)
  if lib.nested.nestedOnly != 52 then return 18 end if
  secret.publish(61)
  if lib.methodOnly != 61 then return 19 end if
  lib.nested.writeExisting(62)
  if lib.sharedExisting != 5 or lib.nested.sharedExisting != 62 then return 20 end if
  print "native-semantic-extra=ok"
  print "revision=" + lib.revision()
  return 0
end function
"""

def run(command, *, cwd=None):
    result = subprocess.run([str(value) for value in command], cwd=cwd,
                            capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command!r}\n"
                           f"{result.stdout}{result.stderr}")
    return result.stdout


def exercise(compilers, work):
    target = 'windows-x64' if os.name == 'nt' else 'linux-x64'
    extension = '.dll' if os.name == 'nt' else '.so'
    for producer, compiler in compilers.items():
        folder = work / producer
        folder.mkdir()
        for name, source in [('prefix', PREFIX), ('semantics_lib', LIBRARY)]:
            path = folder / (name + '.ml')
            path.write_text(source, encoding='utf-8')
            image = folder / (name + extension)
            run([*compiler, path, image, '--target', target, '--emit', 'library', '-I', ROOT])
            path.rename(folder / (name + '.source-disabled'))

        image = folder / ('semantics_lib' + extension)
        # A separate process releases the OS mapping before Windows replaces it.
        run([sys.executable, '-c',
             'import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); '
             'lib.semantics_lib__run.restype=ctypes.c_int64; '
             'assert lib.semantics_lib__run()==42; '
             'lib.ml_library_shutdown.restype=ctypes.c_int64; '
             'assert lib.ml_library_shutdown()==0', image])

        caller = folder / 'caller.ml'
        caller.write_text(CALLER, encoding='utf-8')
        executables = []
        for consumer, consumer_compiler in compilers.items():
            executable = folder / ('caller-' + consumer + ('.exe' if os.name == 'nt' else ''))
            run([*consumer_compiler, caller, executable, '--target', target, '-I', ROOT])
            if os.name != 'nt':
                executable.chmod(0o755)
            output = run([executable], cwd=work)
            assert 'native-semantic-extra=ok' in output and 'revision=1' in output, output
            executables.append((consumer, executable, hashlib.sha256(executable.read_bytes()).digest()))

        replacement_source = folder / 'semantics_lib.ml'
        replacement_source.write_text(LIBRARY.replace('function revision() returns int\n  return 1',
                                                       'function revision() returns int\n  return 2'),
                                      encoding='utf-8')
        run([*compiler, replacement_source, image, '--target', target, '--emit', 'library', '-I', ROOT])
        replacement_source.unlink()
        for consumer, executable, original_hash in executables:
            assert hashlib.sha256(executable.read_bytes()).digest() == original_hash
            output = run([executable], cwd=work)
            assert 'native-semantic-extra=ok' in output and 'revision=2' in output, output
            print(f'PASS: {producer} library -> {consumer} host; shifted types, hidden members, '
                  'host binary constructor, eight-argument method, and replacement', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, help='rebuilt self-hosted compiler')
    args = parser.parse_args()
    compilers = {'python': [sys.executable, REFERENCE_ROOT / 'mlc_win64.py']}
    if args.native:
        compilers['native'] = [args.native.resolve()]
    with tempfile.TemporaryDirectory(prefix='mlc-native-semantic-import-') as directory:
        exercise(compilers, Path(directory))


if __name__ == '__main__':
    main()
