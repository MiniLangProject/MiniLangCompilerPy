#!/usr/bin/env python3
"""Regression test for the x86-64 opcode emitter (mlc/asm.py).

Idea:
  - For every public Asm instruction helper, we keep a *golden* vector:
      method name + representative args/kwargs + expected emitted bytes.
  - The test replays all vectors and fails with a clear diff if any encoding
    changes.

This is primarily a *regression* safety net. If you intentionally change any
encodings, regenerate the golden file:

  python tests/gen_asm_opcodes_golden.py

Optional correctness cross-check:
  If NASM is on PATH and MINILANG_ASM_VERIFY_NASM=1 is set, we additionally
  assemble vectors that have a usable `asm` string and compare bytes.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


def _project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _load_golden() -> dict:
    p = Path(__file__).resolve().parent / "asm_opcodes_golden.json"
    return json.loads(p.read_text(encoding="utf-8"))


def _current_asm_methods() -> list[str]:
    # Import lazily so we can insert project_root into sys.path.
    import sys

    sys.path.insert(0, str(_project_root()))
    from mlc.asm import Asm

    ignore = {
        "emit",
        "align_loop",
        "emit8",
        "emit32",
        "emit64",
        "pos",
        "labels",
        "patches",
        "buf",
        "mark",
        "mark_debug_location",
        "finalize",
        "enable_listing",
        "disable_listing",
        "write_listing",
        "__getattribute__",
    }

    out = []
    for name, obj in Asm.__dict__.items():
        if not callable(obj) or name.startswith("_") or name in ignore:
            continue
        out.append(name)
    return sorted(out)


def _emit_bytes(method: str, args: list, kwargs: dict) -> bytes:
    import sys
    import inspect

    sys.path.insert(0, str(_project_root()))
    from mlc.asm import Asm

    a = Asm()
    a._peephole_enabled = False

    sig = inspect.signature(getattr(Asm, method))
    if "label" in sig.parameters:
        # Vectors use label "L"; define it at position 0 so rel32/rip32 patching
        # is deterministic.
        a.mark("L")

    getattr(a, method)(*args, **kwargs)
    return a.finalize()


def _to_nasm_line(s: str) -> str:
    # Convert the trace-friendly pseudo-asm into NASM-friendly syntax.
    # The main incompatibility is the RIP spelling.
    s = s.replace("[rip+", "[rel ")
    s = s.replace("]", "]")
    return s


def _assemble_with_nasm(lines: list[str]) -> bytes:
    nasm = shutil.which("nasm")
    if not nasm:
        raise FileNotFoundError("nasm not found on PATH")

    src = "BITS 64\nDEFAULT REL\nL:\n" + "\n".join(lines) + "\n"
    with tempfile.TemporaryDirectory(prefix="ml_asm_nasm_") as td:
        td_p = Path(td)
        asm_p = td_p / "t.asm"
        bin_p = td_p / "t.bin"
        asm_p.write_text(src, encoding="utf-8")
        p = subprocess.run([nasm, "-f", "bin", "-o", str(bin_p), str(asm_p)], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip() or "nasm failed")
        return bin_p.read_bytes()


class TestAsmOpcodeVectors(unittest.TestCase):
    def test_debug_locations_record_metadata_without_emitting_instructions(self):
        """Source markers refer to code offsets without inserting opcode bytes."""
        import sys
        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm

        a = Asm()
        a.nop()
        a.mark_debug_location('fixture.ml', 7, 3, 'main')
        a.nop()
        a.mark_debug_location('fixture.ml', 8, 1, 'main')
        self.assertEqual(a.finalize(), b'\x90\x90')
        self.assertEqual(len(a.debug_locations), 2)
        for location, offset, line, column in zip(a.debug_locations, (1, 2), (7, 8), (3, 1)):
            label, filename, actual_line, actual_column, function = location
            self.assertEqual(a.labels[label], offset)
            self.assertEqual((filename, actual_line, actual_column, function),
                             ('fixture.ml', line, column, 'main'))

    def test_word_and_scalar_single_memory_encodings(self):
        """Pin prefixes, REX/SIB and disp8/disp32 bytes independently of codegen.

        These x86-64 instruction encodings were specified independently and
        cross-checked with GNU as, not copied from the emitter under test.
        Register arguments use the emitter's existing 8/32/64-bit spellings;
        the r16 helpers select the word operation with the 0x66 prefix.
        """
        vectors = [
            ('mov_membase_disp_r16', ['rbp', -16, 'r11'], '6644895df0'),
            ('mov_r16_membase_disp', ['r11', 'rbp', -16], '66448b5df0'),
            ('movss_membase_disp_xmm', ['rbp', -16, 'xmm9'], 'f3440f114df0'),
            ('movss_xmm_membase_disp', ['xmm9', 'rbp', -16], 'f3440f104df0'),
            ('mov_r16_membase_disp', ['rax', 'rax', 0], '668b00'),
            ('mov_r16_membase_disp', ['r15', 'r12', 128], '66458bbc2480000000'),
            ('mov_membase_disp_r16', ['rsp', 0, 'rcx'], '66890c24'),
            ('mov_membase_disp_r16', ['r13', -129, 'r8'], '664589857fffffff'),
            ('movss_xmm_membase_disp', ['xmm0', 'rax', 0], 'f30f1000'),
            ('movss_xmm_membase_disp', ['xmm15', 'r12', 128], 'f3450f10bc2480000000'),
            ('movss_membase_disp_xmm', ['rsp', 0, 'xmm1'], 'f30f110c24'),
            ('movss_membase_disp_xmm', ['r13', -129, 'xmm8'], 'f3450f11857fffffff'),
        ]
        for method, args, expected in vectors:
            with self.subTest(method=method, args=args):
                self.assertEqual(_emit_bytes(method, args, {}).hex(), expected)

    def test_listing_toggle_preserves_state_and_spill_hooks(self):
        """Listing changes only observation, including for encoder subclasses."""
        import sys
        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm

        class ExtendedAsm(Asm):
            __slots__ = ('custom',)

        for cls in (Asm, ExtendedAsm):
            a = cls()
            if cls is ExtendedAsm:
                a.custom = 'subclass state'
            spills = []
            a._before_call = lambda: spills.append(a.pos)
            a.mark('target')
            a.enable_listing('unused.asm')
            a.enable_listing('unused.asm')
            a.call('target')
            traced = len(a._trace)
            self.assertGreater(traced, 0)
            a.disable_listing()
            self.assertIs(type(a), cls)
            if cls is ExtendedAsm:
                self.assertEqual(a.custom, 'subclass state')
            a.disable_listing()
            a.call('target')
            self.assertEqual(len(a._trace), traced)
            a.enable_listing('unused.asm')
            a.call('target')
            self.assertGreater(len(a._trace), traced)
            self.assertEqual(len(spills), 3)
            a.disable_listing()
            plain = cls()
            plain.mark('target')
            for _ in range(3):
                plain.call('target')
            self.assertEqual(a.finalize(), plain.finalize())

    def test_loop_alignment_survives_forward_and_backward_branches(self):
        import sys
        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm
        for prefix in range(32):
            a = Asm()
            a.emit(b'\x90' * prefix)
            a.jcc('e', 'after')
            a.align_loop(12)
            a.mark('loop')
            self.assertEqual((12 + a.pos) % 16, 0)
            loop = a.pos
            a.nop()
            a.jmp('loop')
            a.mark('after')
            self.assertEqual(a.labels['loop'], loop)
            self.assertEqual(a.finalize()[loop:loop + 3], b'\x90\xeb\xfd')

    """Verify exact x64 encodings and the assembler's local peephole rules."""

    def setUp(self) -> None:
        """Make tests independently runnable instead of depending on test order."""
        import sys
        sys.path.insert(0, str(_project_root()))

    def test_memory_emission_matches_standalone_operand_encoder(self):
        """Exercise SIB/REX and signed displacement edges against the old encoder."""
        from mlc.asm import Asm
        for reg in (0, 7, 8, 15):
            for base in range(16):
                for index in (None, 1, 7, 9, 15):
                    for scale in ((1,) if index is None else (1, 2, 4, 8)):
                        for disp in (-2147483648, -129, -128, -1, 0, 127, 128, 2147483647):
                            a = Asm()
                            rx, rb, tail = a._encode_mem(reg, base, disp, index_id=index, scale=scale)
                            for width in (0, 1):
                                for force in (False, True):
                                    a.buf.clear()
                                    a._emit_mem_instruction(b"\x0f\xb1", reg, base, disp,
                                        w=width, index_id=index, scale=scale, force=force,
                                        prefix=b"\xf0", immediate=b"\x7f")
                                    expected = b"\xf0" + a._rex(width, reg >> 3, rx, rb, force=force) + b"\x0f\xb1" + tail + b"\x7f"
                                    self.assertEqual(bytes(a.buf), expected, (reg, base, index, scale, disp, width, force))

    def test_invalid_memory_operand_keeps_stream_intact(self):
        from mlc.asm import Asm
        for index, scale in ((4, 1), (12, 1), (1, 3)):
            a = Asm()
            a.emit(b"\x90")
            with self.assertRaises(ValueError):
                a._emit_mem_instruction(b"\x8b", 0, 0, index_id=index, scale=scale)
            self.assertEqual(bytes(a.buf), b"\x90")

    def test_compact_immediate_boundaries(self) -> None:
        """Independent opcode expectations cover accumulator, mask and REX edges."""
        vectors = [
            ('and_r64_imm', ['rax', 7], '83e007'),
            ('and_r64_imm', ['r8', 7], '4183e007'),
            ('and_r64_imm', ['rax', 128], '2580000000'),
            ('and_r64_imm', ['rax', 0x7fffffff], '25ffffff7f'),
            ('and_r64_imm', ['rax', -1], '4883e0ff'),
            ('and_r64_imm', ['rax', 0x80000000], '482500000080'),
            ('and_r64_imm', ['r8', -2147483648], '4981e000000080'),
            ('add_r64_imm', ['rax', 127], '4883c07f'),
            ('add_r64_imm', ['rax', 128], '480580000000'),
            ('sub_r32_imm', ['eax', 128], '2d80000000'),
            ('cmp_r64_imm', ['rax', -129], '483d7fffffff'),
            ('xor_r8_imm8', ['al', 255], '34ff'),
            ('or_r8_imm8', ['r8b', 7], '4180c807'),
            ('test_r64_imm32', ['rax', -1], '48a9ffffffff'),
            ('test_rax_imm32', [8], '48a908000000'),
            ('and_rax_imm8', [7], '83e007'),
            ('cmp_rax_imm32', [128], '483d80000000'),
            ('test_r64_imm32', ['r8', 7], '49f7c007000000'),
            ('bt_r64_r64', ['rax', 'rcx'], '480fa3c8'),
            ('bts_r64_r64', ['rax', 'rcx'], '480fabc8'),
            ('bt_r64_r64', ['r10', 'r8'], '4d0fa3c2'),
            ('bts_r64_r64', ['r10', 'r8'], '4d0fabc2'),
        ]
        for method, args, expected in vectors:
            with self.subTest(method=method, args=args):
                self.assertEqual(_emit_bytes(method, args, {}).hex(), expected)

    def test_generic_rip_lea(self) -> None:
        """Pin REX.R and signed displacements independently of the golden file."""
        from mlc.asm import Asm

        a = Asm()
        a.lea_r64_rip('rcx', 'target')
        a.mark('target')
        self.assertEqual(a.finalize().hex(), '488d0d00000000')
        a = Asm()
        a.mark('target')
        a.lea_r64_rip('r11', 'target')
        self.assertEqual(a.finalize().hex(), '4c8d1df9ffffff')

    def test_implicit_one_shifts(self) -> None:
        """Do not reinterpret masked-zero or multi-bit counts as implicit one."""
        for width in (32, 64):
            for reg, rex in [('eax' if width == 32 else 'rax', '' if width == 32 else '48'),
                             ('r9d' if width == 32 else 'r9', '41' if width == 32 else '49')]:
                for operation, modrm in [('shl', 0xe0), ('shr', 0xe8), ('sar', 0xf8)]:
                    for count in (0, 1, 2, 31, 32, 33, 63, 64, 65, 255, 257):
                        byte = count & 255
                        tail = ('d1' if byte == 1 else 'c1') + f'{modrm + (reg.startswith("r9")):02x}'
                        if byte != 1:
                            tail += f'{byte:02x}'
                        with self.subTest(width=width, reg=reg, operation=operation, count=count):
                            self.assertEqual(_emit_bytes(f'{operation}_r{width}_imm8', [reg, count], {}).hex(), rex + tail)

    def test_fallthrough_branch_pairs(self) -> None:
        """All sixteen conditions invert and retain correct rel32 targets."""
        from mlc.asm import Asm

        conditions = ('o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a',
                      's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g')
        for opcode, condition in enumerate(conditions):
            with self.subTest(condition=condition):
                a = Asm()
                a.enable_listing('unused.asm')
                a.jcc(condition, 'yes')
                a.jmp('no')
                a.mark('yes')
                a.nop()
                a.mark('no')
                self.assertEqual(a.finalize(), bytes([15, 0x80 + (opcode ^ 1), 1, 0, 0, 0, 0x90]))
                self.assertEqual(a.labels, {'yes': 6, 'no': 7})
                self.assertEqual(a.patches, [(2, 'no', 'rel32')])
                self.assertEqual(a._trace[0].refs, ('no',))
                self.assertEqual(a._trace[0].text, a._format_call('jcc', (conditions[opcode ^ 1], 'no'), {})[0])

    def test_branch_pair_barriers_and_relocations(self) -> None:
        """Labels/instructions are barriers; earlier calls and RIP references survive."""
        from mlc.asm import Asm

        for barrier in ('label', 'nop'):
            a = Asm()
            a.jcc('e', 'yes')
            if barrier == 'label':
                a.mark('other_entry')
            else:
                a.nop()
            a.jmp('no')
            a.mark('yes')
            a.nop()
            a.mark('no')
            self.assertEqual(a.finalize()[:2], b'\x0f\x84')
            self.assertEqual(len(a.patches), 1)
        a = Asm()
        a.call('no')
        a.lea_rax_rip('yes')
        a.jcc('e', 'yes')
        a.jmp('no')
        a.mark('yes')
        a.nop()
        a.mark('no')
        code = a.finalize()
        for pos, label, _ in a.patches:
            self.assertEqual(int.from_bytes(code[pos:pos + 4], 'little', signed=True) + pos + 4, a.labels[label])

    @unittest.skipUnless(os.name == 'nt' and __import__('platform').machine().lower() in ('amd64', 'x86_64'),
                         'native Windows x64 flag equivalence test')
    def test_compact_native_results_and_flags(self) -> None:
        """Execute old/new instructions and compare full results plus defined flags."""
        import ctypes
        import struct
        from mlc.asm import Asm

        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
        kernel.VirtualAlloc.restype = ctypes.c_void_p
        kernel.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        kernel.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
        kernel.FlushInstructionCache.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]

        def execute(instruction, reg, value):
            # Preserve RBX, use it for the output pointer, and capture FLAGS
            # before any later instruction can modify them. No executable
            # file or shared process state is modified by this test.
            a = Asm()
            a.push_reg('rbx')
            a.mov_r64_r64('rbx', 'rdx')
            a.mov_r64_r64(reg, 'rcx')
            a.emit(b'\xf8')  # CLC: deterministic carry input for zero shifts.
            a.emit(instruction)
            a.emit(b'\x9c\x41\x5b')  # PUSHFQ; POP R11.
            a.mov_membase_disp_r64('rbx', 0, 'r11')
            a.mov_r64_r64('rax', reg)
            a.pop_reg('rbx')
            a.ret()
            code = a.finalize()
            address = kernel.VirtualAlloc(None, len(code), 0x3000, 0x04)
            self.assertTrue(address, ctypes.get_last_error())
            try:
                ctypes.memmove(address, code, len(code))
                old_protect = ctypes.c_uint32()
                self.assertTrue(kernel.VirtualProtect(address, len(code), 0x20, ctypes.byref(old_protect)))
                self.assertTrue(kernel.FlushInstructionCache(ctypes.c_void_p(-1), address, len(code)))
                fn = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64))(address)
                flags = ctypes.c_uint64()
                result = fn(value, ctypes.byref(flags))
                return result, flags.value
            finally:
                self.assertTrue(kernel.VirtualFree(address, 0, 0x8000))

        inputs = (0, 1, 127, 0x80000000, 0xffffffff, 0x8000000000000000, 0xffffffffffffffff, 0x123456789abcdef0)
        # Register bit indexes are modulo 64; CF must report the old bit.
        # Test independently of generated golden vectors, including aliases
        # across bitmap words and the sign bit of a loaded qword.
        for method in ('bt_r64_r64', 'bts_r64_r64'):
            for index in (0, 1, 7, 8, 31, 32, 63, 64, 65, 127, 4095):
                a = Asm()
                a.mov_r64_imm64('r8', index)
                getattr(a, method)('r10', 'r8')
                for value in inputs:
                    result, flags = execute(a.finalize(), 'r10', value)
                    bit = 1 << (index % 64)
                    self.assertEqual(flags & 1, int(bool(value & bit)))
                    self.assertEqual(result, value | bit if method.startswith('bts') else value)
        for reg, rid in [('rax', 0), ('rcx', 1), ('rdx', 2), ('r8', 8), ('r10', 10)]:
            for mask in (0, 1, 7, 127, 128, 0x7fffffff, 0x80000000, -1, -2147483648):
                prefix = bytes([0x48 | (rid >> 3)])
                old = prefix + (bytes([0x83, 0xe0 | (rid & 7), mask & 255]) if -128 <= mask <= 127
                                else bytes([0x81, 0xe0 | (rid & 7)]) + struct.pack('<I', mask & 0xffffffff))
                new = _emit_bytes('and_r64_imm', [reg, mask], {})
                for value in inputs:
                    with self.subTest(reg=reg, mask=mask, value=value):
                        before, bf = execute(old, reg, value)
                        after, af = execute(new, reg, value)
                        self.assertEqual(after, before)
                        self.assertEqual(af & 0x8c5, bf & 0x8c5)  # CF/PF/ZF/SF/OF; AF is undefined.
            for width in (32, 64):
                for operation, subop in [('shl', 4), ('shr', 5), ('sar', 7)]:
                    prefix = bytes([(0x48 if width == 64 else 0x40) | (rid >> 3)]) if width == 64 or rid >= 8 else b''
                    old = prefix + bytes([0xc1, 0xc0 | (subop << 3) | (rid & 7), 1])
                    new = _emit_bytes(f'{operation}_r{width}_imm8', [reg, 1], {})
                    for value in inputs:
                        before, bf = execute(old, reg, value)
                        after, af = execute(new, reg, value)
                        self.assertEqual(after, before)
                        self.assertEqual(af & 0x8c5, bf & 0x8c5)

    def test_push_pop_peephole_requires_true_adjacency(self) -> None:
        """An intervening instruction may legitimately end in a PUSH opcode byte."""
        import sys

        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm

        a = Asm()
        a.push_reg("rax")
        a.mov_r32_imm32("eax", 0x50000000)
        a.pop_reg("rax")
        self.assertEqual(a.finalize(), bytes.fromhex("50b80000005058"))

    def test_short_backward_branches(self) -> None:
        """Backward edges and local forward edges use their shortest encoding."""
        import sys

        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm

        a = Asm()
        a.mark("loop")
        a.nop()
        a.jmp("loop")
        self.assertEqual(a.finalize(), bytes.fromhex("90ebfd"))

        a = Asm()
        a.mark("loop")
        a.nop()
        a.jcc("ne", "loop")
        self.assertEqual(a.finalize(), bytes.fromhex("9075fd"))

        a = Asm()
        a.jmp("later")
        a.nop()
        a.mark("later")
        self.assertEqual(a.finalize(), bytes.fromhex("eb0190"))

        a = Asm()
        a.jcc("e", "later")
        a.nop()
        a.mark("later")
        self.assertEqual(a.finalize(), bytes.fromhex("740190"))

    def test_forward_branch_boundaries_and_relocations(self) -> None:
        """Local relaxation preserves calls, RIP operands and external labels."""
        import sys
        import struct
        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm

        for size in (0, 1, 126, 127, 128):
            a = Asm()
            a.jcc('ne', 'done')
            for _ in range(size):
                a.nop()
            a.mark('done')
            result = a.finalize()
            if size == 0:
                self.assertEqual(result, b'')
                continue
            self.assertEqual(len(result), size + (2 if size <= 127 else 6))
            self.assertEqual(result[0], 0x75 if size <= 127 else 0x0f)
        for prefix in (0, 254, 255, 256, 65530):
            a = Asm()
            a.mark('before')
            a.emit(b'\x90' * prefix)
            a.jcc('e', 'done')
            a.call('before')
            a.lea_rax_rip('done')
            a.mark('done')
            result = a.finalize()
            self.assertEqual(result[prefix:prefix + 2], bytes((0x74, 12)))
            self.assertEqual(prefix + 7 + struct.unpack_from('<i', result, prefix + 3)[0], 0)
            self.assertEqual(struct.unpack_from('<i', result, prefix + 10)[0], 0)
        for barrier in ('label', 'backward'):
            a = Asm()
            a.mark('before')
            a.jcc('e', 'done')
            if barrier == 'label':
                a.mark('middle')
            else:
                a.jmp('before')
            a.nop()
            a.mark('done')
            self.assertEqual(a.finalize()[0], 0x74 if barrier == 'label' else 0x0f)
            if barrier == 'label':
                self.assertEqual(a.labels['middle'], 2)

    def test_adjacent_error_path_joins(self) -> None:
        """Fallthrough error blocks retain the previous edge and PC fixups."""
        import sys
        import struct
        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm

        for prefix in (0, 65531):
            for size in (29, 126, 127, 128):
                with self.subTest(prefix=prefix, size=size):
                    a = Asm()
                    a.emit(b'\x90' * prefix)
                    a.jmp('done')
                    a.mark('non_numeric')
                    a.mov_r32_imm32('ecx', 1200)
                    a.lea_rdx_rip('payload')
                    a.call('make_error')
                    a.emit(b'\x90' * (size - 17))
                    # No redundant JMP done: the error block falls through.
                    a.mark('done')
                    a.nop()
                    a.jmp('following')
                    a.mark('neighbor')
                    a.nop()
                    a.mark('following')
                    a.mark('make_error')
                    a.ret()
                    a.mark('payload')
                    a.emit(b'\0' * 8)
                    code = a.finalize()
                    width = 2 if size <= 127 else 5
                    body = prefix + width
                    done = body + size
                    self.assertEqual(code[prefix], 0xEB if width == 2 else 0xE9)
                    self.assertEqual(a.labels['non_numeric'], body)
                    self.assertEqual(a.labels['done'], done)
                    self.assertEqual(code[done + 1:done + 4], bytes.fromhex('eb0190'))
                    self.assertEqual(a.labels['neighbor'], done + 3)
                    self.assertEqual(body + 12 + struct.unpack_from('<i', code, body + 8)[0], a.labels['payload'])
                    self.assertEqual(body + 17 + struct.unpack_from('<i', code, body + 13)[0], a.labels['make_error'])

    def test_forward_branch_listing(self) -> None:
        import sys
        sys.path.insert(0, str(_project_root()))
        from mlc.asm import Asm
        a = Asm()
        a.enable_listing('unused.asm')
        a.jcc('e', 'done')
        a.nop()
        a.mark('done')
        self.assertEqual([(e.start, e.end) for e in a._trace], [(0, 2), (2, 3)])

    def test_vectors_match_golden(self) -> None:
        golden = _load_golden()
        vectors = golden.get("vectors", [])
        self.assertIsInstance(vectors, list)

        by_name = {v["name"]: v for v in vectors}
        current = _current_asm_methods()

        missing = [m for m in current if m not in by_name]
        extra = [m for m in by_name.keys() if m not in current]

        if missing or extra:
            msg = []
            if missing:
                msg.append("Missing vectors for: " + ", ".join(missing))
            if extra:
                msg.append("Golden has extra vectors for: " + ", ".join(extra))
            msg.append("Regenerate with: python tests/gen_asm_opcodes_golden.py")
            self.fail("\n".join(msg))

        # Replay
        for name in current:
            v = by_name[name]
            exp_hex = v["hex"]
            got = _emit_bytes(name, v.get("args", []), v.get("kwargs", {}))
            got_hex = got.hex()
            if got_hex != exp_hex:
                self.fail(
                    "\n".join(
                        [
                            f"Opcode vector mismatch: {name}",
                            f"  args  : {v.get('args', [])}",
                            f"  kwargs: {v.get('kwargs', {})}",
                            f"  asm   : {v.get('asm', '')}",
                            f"  expected: {exp_hex}",
                            f"  got     : {got_hex}",
                            "Regenerate with: python tests/gen_asm_opcodes_golden.py",
                        ]
                    )
                )

    def test_optional_nasm_verification(self) -> None:
        # Off by default (to avoid requiring extra tooling on all setups)
        if os.environ.get("MINILANG_ASM_VERIFY_NASM") not in ("1", "true", "TRUE", "yes", "YES"):
            self.skipTest("MINILANG_ASM_VERIFY_NASM not enabled")

        if not shutil.which("nasm"):
            self.fail("MINILANG_ASM_VERIFY_NASM=1 but nasm was not found on PATH")

        golden = _load_golden()
        vectors = golden.get("vectors", [])

        checked = 0
        for v in vectors:
            asm_line = (v.get("asm") or "").strip()
            if not asm_line or asm_line.startswith(";"):
                continue

            try:
                ref = _assemble_with_nasm([_to_nasm_line(asm_line)])
            except Exception:
                # Not all pseudo-asm strings are NASM-compatible.
                continue

            got = _emit_bytes(v["name"], v.get("args", []), v.get("kwargs", {}))
            self.assertEqual(ref, got, f"NASM mismatch for {v['name']}: {asm_line}")
            checked += 1

        if checked == 0:
            self.fail("MINILANG_ASM_VERIFY_NASM=1 but no vectors could be assembled via NASM")


if __name__ == "__main__":
    unittest.main(verbosity=2)
