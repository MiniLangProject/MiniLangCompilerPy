"""Invalidate native caller fragments when an imported C ABI layout changes.

The native stub writes an independent 64-bit C value. A stale i32 out-argument
converter would truncate it even though the changed program compiled cleanly.
Set MINILANG_MACOS_ML_COMPILER to exercise self-hosted compiler parity too.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from macos_emulator import run_macho


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class ImportedFFILayoutCache(unittest.TestCase):
    def test_imported_out_struct_layout_change_invalidates_caller(self):
        compilers = [('python', [sys.executable, str(ROOT / 'mlc_win64.py')])]
        if os.environ.get('MINILANG_MACOS_ML_COMPILER'):
            compilers.append(('self-hosted', [os.environ['MINILANG_MACOS_ML_COMPILER']]))
        definitions = '''package defs
extern struct Rec
  value as FIELD
end struct
extern function fill(out value as Rec) from "/usr/lib/libSystem.B.dylib" symbol "probe_fill" returns bool
'''
        source = '''import defs
function main(args)
  result = defs.fill()
  print result.value
  return 0
end function
'''
        for name, command in compilers:
            with self.subTest(compiler=name), tempfile.TemporaryDirectory(prefix='mlc_ffi_layout_cache_') as temporary:
                directory = Path(temporary)
                imported = directory / 'defs.ml'
                imported.write_text(definitions.replace('FIELD', 'i32'))
                entry = directory / 'main.ml'
                entry.write_text(source)
                images = {}
                for phase in ('cold', 'warm', 'changed', 'clean'):
                    if phase == 'changed':
                        imported.write_text(definitions.replace('FIELD', 'i64'))
                    output = directory / phase
                    flags = [] if phase == 'clean' else ['--incremental-cache', str(directory / 'cache')]
                    result = subprocess.run(command + [str(entry), str(output), '--target', 'macos-arm64',
                                            '-I', str(directory), '-I', str(ROOT)] + flags,
                                            capture_output=True, timeout=180, cwd=ROOT)
                    log = (result.stdout + result.stderr).decode()
                    self.assertEqual(result.returncode, 0, log)
                    images[phase] = output.read_bytes()
                    if phase in ('warm', 'changed'):
                        counters = re.search(r'\[incremental\] reused=(\d+) compiled=(\d+) invalid=(\d+)', log)
                        self.assertIsNotNone(counters, log)
                        if phase == 'warm':
                            self.assertGreater(int(counters[1]), 0, log)
                            self.assertEqual(int(counters[2]), 0, log)
                        else:
                            self.assertEqual(int(counters[1]), 0, log)
                            self.assertGreater(int(counters[2]), 0, log)
                self.assertEqual(images['cold'], images['warm'])
                self.assertEqual(images['changed'], images['clean'])
                self.assertNotEqual(images['cold'], images['changed'])

                def fill(uc, arguments):
                    uc.mem_write(arguments[0], (5000000000).to_bytes(8, 'little'))
                    return 1

                for phase in ('changed', 'clean'):
                    self.assertEqual(run_macho(images[phase], native_functions={'probe_fill': fill},
                                              instruction_limit=6000000), (b'5000000000\n', 0))


if __name__ == '__main__':
    unittest.main()
