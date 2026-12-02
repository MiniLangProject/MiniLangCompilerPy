
"""Build and run a separately compiled library and caller with both compilers."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
LIBRARY = """\
function weighted(a as i64, b as i64, c as i64, d as i64, e as i64, f as i64) returns i64
  return a + b + c + d + e * 2 - -f
end function

function add(left as i64, right as i64) returns i64
  return left + right
end function

function constantValue() returns i64
  return -1
end function
"""
CALLER = """\
#if TARGET_OS == "windows"
extern function add(left as i64, right as i64) from "miniadd.dll" returns i64
extern function weighted(a as i64, b as i64, c as i64, d as i64, e as i64, f as i64) from "miniadd.dll" returns i64
extern function constantValue() from "miniadd.dll" returns i64
#elif TARGET_OS == "linux"
extern function add(left as i64, right as i64) from "$ORIGIN/libminiadd.so" returns i64
extern function weighted(a as i64, b as i64, c as i64, d as i64, e as i64, f as i64) from "$ORIGIN/libminiadd.so" returns i64
extern function constantValue() from "$ORIGIN/libminiadd.so" returns i64
#else
extern function add(left as i64, right as i64) from "libminiadd.so" returns i64
extern function weighted(a as i64, b as i64, c as i64, d as i64, e as i64, f as i64) from "libminiadd.so" returns i64
extern function constantValue() from "libminiadd.so" returns i64
#endif

function main(args)
  if add(20, 22) != 42 then return 1 end if
  if add(-50, 8) != -42 then return 2 end if
  if add(5000000000, 1) != 5000000001 then return 3 end if
  if weighted(1, 2, 3, 4, 5, 6) != 26 then return 4 end if
  if constantValue() != -1 then return 5 end if
  print "miniadd=ok"
  return 37
end function
"""


def run(command, *, expected=0):
    command = [str(part) for part in command]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=180)
    if result.returncode != expected:
        raise RuntimeError(f'{command!r}: expected exit {expected}, got {result.returncode}\n{result.stdout}')
    return result.stdout


def linux_path(path: Path) -> str:
    if os.name == 'nt':
        return run(['wsl.exe', '-e', 'wslpath', '-a', path]).strip()
    return str(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, required=True, help='rebuilt self-hosted compiler')
    parser.add_argument('--minux-root', type=Path, help='boot a copy of the MinUX BIOS image in this checkout')
    args = parser.parse_args()
    linux = ['wsl.exe', '-e'] if os.name == 'nt' else []
    with tempfile.TemporaryDirectory(prefix='mlc-library-') as temporary:
        work = Path(temporary)
        source = work/'library.ml'
        source.write_text(LIBRARY, encoding='utf-8')
        caller = work/'caller.ml'
        caller.write_text(CALLER, encoding='utf-8')
        invalid = work/'invalid.ml'
        invalid.write_text('function invalid(a as i64) returns i64\n  print a\n  return a\nend function\n',
                           encoding='utf-8')
        empty = work/'empty.ml'
        empty.touch()
        compilers = {
            'python': [sys.executable, ROOT/'mlc_win64.py'],
            'native': [args.native.resolve()],
        }
        for target in ('windows-x64', 'linux-x64', 'minux-x64'):
            windows = target == 'windows-x64'
            library_name = 'miniadd.dll' if windows else 'libminiadd.so'
            outputs = []
            for name, compiler in compilers.items():
                folder = work/target/name
                folder.mkdir(parents=True)
                library = folder/library_name
                exe = folder/('caller.exe' if windows else 'caller')
                options = ['--target', target, '-I', ROOT, '--no-incremental']
                bad_output = folder/'invalid-library'
                for bad_source, diagnostic in ((invalid, 'requires one return expression'),
                                               (empty, 'at least one exported function')):
                    message = run([*compiler, bad_source, bad_output, *options, '--emit', 'library'], expected=2)
                    if bad_output.exists() or diagnostic not in message:
                        raise RuntimeError(f'{name} {target}: unexpected result for {bad_source.name}\n{message}')
                run([*compiler, source, library, *options, '--emit', 'library'])
                run([*compiler, caller, exe, *options, '--emit', 'program'])
                outputs.append(library.read_bytes())
                if windows and os.name == 'nt':
                    result = run([exe], expected=37)
                elif target == 'linux-x64':
                    exe.chmod(0o755)
                    result = run([*linux, linux_path(exe)], expected=37)
                elif target == 'minux-x64' and args.minux_root:
                    result = run([*linux, 'python3', linux_path(ROOT/'tests/run_minux_guest.py'),
                                  '--minux-root', linux_path(args.minux_root.resolve()),
                                  '--work', linux_path(folder/'guest'),
                                  '--native-libraries', linux_path(folder), linux_path(exe)])
                else:
                    print(f'{target} {name}: compiled', flush=True)
                    continue
                if 'miniadd=ok' not in result:
                    raise RuntimeError(f'{name} {target}: missing caller confirmation\n{result}')
                print(f'{target} {name}: shared library call passed', flush=True)
            if outputs[0] != outputs[1]:
                raise RuntimeError(f'{target}: the two compilers emitted different library bytes')
            print(f'{target}: byte parity', flush=True)


if __name__ == '__main__':
    main()
