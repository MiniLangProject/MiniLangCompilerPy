"""Darwin SATB worker execution and native event protocol regression tests.

The independent A64 emulator executes separate pthread CPU contexts. It proves
the tested schedules and ABI transitions, not native hardware race freedom.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from mlc.arm64_compat import Arm64Compat
from mlc import darwin_gc
from mlc.darwin_runtime import emit_c_bridge
from mlc.macho import plan_macho_arm64, build_macho_arm64
from mlc.compiler import compile_to_exe
from macos_emulator import run_macho


def event_probe(manual, initial, wait_ms=0, signal=False):
    """Build an independent native protocol probe, returning wait status via exit."""
    cg = SimpleNamespace(asm=Arm64Compat())
    a = cg.asm
    a.mark('_start')
    a.native.mov_reg(4, 31)
    a.mov_r32_imm32('edx', int(manual))
    a.mov_r32_imm32('r8d', int(initial))
    a.call('__darwin_gc_CreateEventW')
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', 'event_create_failed')
    a.mov_r64_r64('r12', 'rax')
    if signal:
        a.mov_r64_r64('rcx', 'r12')
        a.call('__darwin_gc_SetEvent')
    a.mov_r64_r64('rcx', 'r12')
    a.mov_r32_imm32('edx', wait_ms)
    a.call('__darwin_gc_DarwinGCWait')
    # Store first and second wait results in stdout as raw 32-bit words.
    a.sub_rsp_imm8(16)
    a.mov_membase_disp_r32('rsp', 0, 'eax')
    a.mov_r64_r64('rcx', 'r12')
    a.mov_r32_imm32('edx', 0)
    a.call('__darwin_gc_DarwinGCWait')
    a.mov_membase_disp_r32('rsp', 4, 'eax')
    a.mov_r64_r64('rcx', 'r12')
    a.call('__darwin_gc_ResetEvent')
    a.mov_r64_r64('rcx', 'r12')
    a.mov_r32_imm32('edx', 0)
    a.call('__darwin_gc_DarwinGCWait')
    a.mov_membase_disp_r32('rsp', 8, 'eax')
    a.mov_r32_imm32('edi', 1)
    a.mov_r64_r64('rsi', 'rsp')
    a.mov_r32_imm32('edx', 12)
    a.call('__darwin_write')
    a.mov_r32_imm32('edi', 0)
    a.call('__darwin_exit')
    a.mark('event_create_failed')
    a.mov_r32_imm32('edi', 127)
    a.call('__darwin_exit')
    darwin_gc.emit_operations(a)
    specs = darwin_gc.SPECS + (
        ('calloc', ('u64', 'u64'), 'ptr', False),
        ('free', ('ptr',), 'void', False),
        ('clock_gettime', ('i32', 'ptr'), 'i32', True),
        ('write', ('i32', 'ptr', 'u64'), 'i64', True),
        ('exit', ('i32',), 'void', False),
    )
    imports = tuple(spec[0] for spec in specs) + ('__error',)
    for symbol, params, ret, errno in specs:
        emit_c_bridge(cg, '__darwin_' + symbol, symbol, params, ret, errno_result=errno)
    layout = plan_macho_arm64(len(a.buf), 0, 0, len(imports))
    labels = {'__darwin_got_' + name: layout.got_va + i * 8 for i, name in enumerate(imports)}
    text = a.finish(layout.text_va, labels)
    return build_macho_arm64(text, b'', b'', a.labels['_start'], imports)


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class DarwinConcurrentGCTests(unittest.TestCase):
    def test_event_auto_and_manual_reset(self):
        for manual in (False, True):
            for initial, signal in ((True, False), (False, True), (False, False)):
                with self.subTest(manual=manual, initial=initial, signal=signal):
                    result, status = run_macho(event_probe(manual, initial, signal=signal))
                    ready = initial or signal
                    self.assertEqual(status, 0)
                    self.assertEqual(struct.unpack('<III', result),
                                     (0 if ready else 258, 0 if ready and manual else 258, 258))

    def test_event_spurious_wakes_keep_original_deadline(self):
        waits = []
        def spurious(machine, arguments):
            waits.append(struct.unpack('<qq', machine.mem_read(arguments[2], 16)))
            return 0
        output, status = run_macho(event_probe(False, False, wait_ms=8),
            native_functions={'pthread_cond_timedwait_relative_np': spurious})
        self.assertEqual(status, 0)
        self.assertEqual(struct.unpack('<III', output), (258, 258, 258))
        self.assertGreater(len(waits), 1)
        self.assertLessEqual(len(waits), 8)
        self.assertTrue(all(left > right for left, right in zip(waits, waits[1:])))

    def test_event_predicate_wins_timeout_race(self):
        def signaled_at_timeout(machine, arguments):
            machine.mem_write(arguments[0] + 48, struct.pack('<I', 1))
            return 60  # ETIMEDOUT, but protected signaled state takes precedence.
        output, status = run_macho(event_probe(False, False, wait_ms=8),
            native_functions={'pthread_cond_timedwait_relative_np': signaled_at_timeout})
        self.assertEqual((struct.unpack('<III', output), status), ((0, 258, 258), 0))

    def test_event_initialization_failure_is_clean(self):
        # Destroy only successfully initialized objects before freeing storage.
        for failing in ('pthread_mutex_init', 'pthread_cond_init'):
            with self.subTest(failing=failing):
                trace = []
                image = event_probe(False, True)
                output, status = run_macho(image, native_trace=trace,
                    native_functions={failing: lambda machine, arguments: 22})
                self.assertEqual((output, status), (b'', 127))
                names = [name for name, _, _ in trace]
                self.assertIn('_free', names)
                self.assertEqual('_pthread_mutex_destroy' in names, failing == 'pthread_cond_init')

    def run_fixture(self, fixture, *, overflow=False, profile=False, quantums=(2048,)):
        with tempfile.TemporaryDirectory(prefix='minilang-darwin-gc-') as name:
            directory = Path(name)
            config = {'gc_concurrent': True, 'reserve_bytes': 32 * 1024 * 1024,
                      'commit_bytes': 1024 * 1024, 'gc_periodic': False}
            if overflow:
                config['gc_satb_limit_bytes'] = 64
            if profile:
                config['gc_lock_profile'] = True
            path = directory / 'python.macho'
            compile_to_exe(str(ROOT / fixture), str(path), include_dirs=[str(ROOT)],
                           target='macos-arm64', heap_config=config)
            images = [('python', path.read_bytes())]
            alternate = os.environ.get('MINILANG_MACOS_ML_COMPILER')
            if alternate:
                path = directory / 'selfhost.macho'
                command = [alternate, str(ROOT / fixture), str(path), '--target', 'macos-arm64',
                           '-I', str(ROOT), '--gc-concurrent', '--heap-reserve', '32m',
                           '--heap-commit', '1m', '--no-gc-periodic']
                if overflow:
                    command += ['--gc-satb-limit', '64']
                if profile:
                    command += ['--gc-lock-profile']
                result = subprocess.run(command, capture_output=True, timeout=180)
                self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode())
                images.append(('self-hosted', path.read_bytes()))
            for compiler, image in images:
                for quantum in quantums:
                    with self.subTest(compiler=compiler, quantum=quantum, overflow=overflow, profile=profile):
                        trace = []
                        output, status = run_macho(image, instruction_limit=40_000_000,
                            thread_quantum=quantum, native_trace=trace,
                            argv=('minilang-test', 'overflow') if overflow else ('minilang-test',))
                        self.assertEqual(status, 0, output)
                        self.assertIn(b'[OK]', output)
                        names = [name for name, _, _ in trace]
                        self.assertIn('_pthread_create', names)
                        self.assertIn('_pthread_cond_wait', names)
                        self.assertIn('_pthread_cond_broadcast', names)
                        self.assertIn('_pthread_cond_signal', names)
                        if b'progress=' in output:
                            self.assertGreater(int(re.search(rb'progress=(\d+)', output)[1]), 0)
                            self.assertGreater(int(re.search(rb'completed=(\d+)', output)[1]), 0)
                            overflows = int(re.search(rb'overflows=(\d+)', output)[1])
                            self.assertGreater(overflows, 0) if overflow else self.assertEqual(overflows, 0)

    def test_background_graph_transfers_and_reuse(self):
        self.run_fixture('tests/gc_macos_concurrent.ml', quantums=(257, 2048))

    def test_satb_overflow_retains_snapshot(self):
        self.run_fixture('tests/gc_macos_concurrent.ml', overflow=True)

    def test_frame_emergency_and_lock_profiling(self):
        self.run_fixture('tests/gc_macos_frame.ml', profile=True)


if __name__ == '__main__':
    unittest.main()
