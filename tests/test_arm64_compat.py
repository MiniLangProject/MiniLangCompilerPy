"""Differential instruction tests for the managed native A64 adapter.

Unicorn is an optional *test-only* dependency.  Production emission uses the
Python standard library exclusively.  The reference executes the established
x64 encoder, independently from the A64 emitter under test.
"""
from __future__ import annotations

import ast
import inspect
from pathlib import Path
import random
import struct
import unittest

from mlc.asm import Asm
from mlc.arm64_compat import Arm64Compat

try:
    import unicorn as uc
    from unicorn import arm64_const as arm
    from unicorn import x86_const as x86
except ImportError:
    uc = None


CODE, DATA, STACK = 0x100000, 0x200000, 0x300000
MASK64 = (1 << 64) - 1
REGS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi") + tuple(f"r{i}" for i in range(8, 16))
X86_REGS = tuple(getattr(x86, "UC_X86_REG_" + name.upper()) for name in REGS) if uc else ()
ARM_REGS = tuple(getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(16)) if uc else ()
DEFINED_FLAGS = 0x8C5  # OF SF ZF PF CF; AF is not consumed by MiniLang.


def execute(assembler, initial, vectors, flags, memory):
    is_arm = isinstance(assembler, Arm64Compat)
    code = assembler.finish(CODE) if is_arm else assembler.finalize()
    machine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM) if is_arm else uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    machine.mem_map(CODE, ((len(code) + 4095) // 4096 + 1) * 4096)
    machine.mem_write(CODE, code)
    machine.mem_map(DATA, 0x10000)
    machine.mem_write(DATA, bytes(memory))
    machine.mem_map(STACK, 0x20000)
    for rid, value in zip(ARM_REGS if is_arm else X86_REGS, initial):
        machine.reg_write(rid, value)
    for index, value in enumerate(vectors):
        machine.reg_write((arm.UC_ARM64_REG_Q0 if is_arm else x86.UC_X86_REG_XMM0) + index, value & ((1 << 128) - 1))
        if is_arm:
            machine.reg_write(arm.UC_ARM64_REG_Q0 + index + 16, value >> 128)
        else:
            machine.reg_write(x86.UC_X86_REG_YMM0 + index, value)
    if is_arm:
        nzcv = ((flags & 0x80) << 24) | ((flags & 0x40) << 24) | ((flags & 1) << 29) | ((flags & 0x800) << 17)
        machine.reg_write(arm.UC_ARM64_REG_NZCV, nzcv)
        machine.reg_write(arm.UC_ARM64_REG_X24, 0 if flags & 4 else 1)
        machine.reg_write(arm.UC_ARM64_REG_SP, initial[4] & ~15)
        machine.reg_write(arm.UC_ARM64_REG_X18, 0x123456789ABCDEF0)
        machine.reg_write(arm.UC_ARM64_REG_X27, DATA)
    else:
        machine.reg_write(x86.UC_X86_REG_EFLAGS, flags | 2)
        machine.reg_write(x86.UC_X86_REG_MXCSR, 0x1F80)
        machine.reg_write(x86.UC_X86_REG_GS_BASE, DATA)
    machine.emu_start(CODE, CODE + len(code), count=500000)
    registers = tuple(machine.reg_read(rid) for rid in (ARM_REGS if is_arm else X86_REGS))
    outputs = []
    for index in range(16):
        if is_arm:
            outputs.append(machine.reg_read(arm.UC_ARM64_REG_Q0 + index) | (machine.reg_read(arm.UC_ARM64_REG_Q0 + index + 16) << 128))
        else:
            outputs.append(machine.reg_read(x86.UC_X86_REG_YMM0 + index))
    if is_arm:
        nzcv = machine.reg_read(arm.UC_ARM64_REG_NZCV)
        parity = machine.reg_read(arm.UC_ARM64_REG_X24) & 255
        flags = ((nzcv >> 24) & 0xC0) | ((nzcv >> 29) & 1) | ((nzcv >> 17) & 0x800)
        flags |= 4 if parity.bit_count() % 2 == 0 else 0
        assert machine.reg_read(arm.UC_ARM64_REG_X18) == 0x123456789ABCDEF0
        assert machine.reg_read(arm.UC_ARM64_REG_SP) == (registers[4] & ~15)
    else:
        flags = machine.reg_read(x86.UC_X86_REG_EFLAGS)
    return registers, outputs, flags, bytes(machine.mem_read(DATA, len(memory)))


@unittest.skipIf(uc is None, "optional Unicorn package is not installed")
class AdapterDifferentialTests(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(0xA64)

    def compare(self, operations, *, initial=None, vectors=None, flags=None, flag_mask=DEFINED_FLAGS, vector_mask=(1 << 256) - 1, memory=None):
        initial = list(initial) if initial is not None else [self.rng.getrandbits(64) for _ in range(16)]
        initial[4] = STACK + 0x10008
        vectors = vectors if vectors is not None else [self.rng.getrandbits(256) for _ in range(16)]
        flags = self.rng.getrandbits(12) & DEFINED_FLAGS if flags is None else flags
        memory = memory if memory is not None else bytes(self.rng.getrandbits(8) for _ in range(256))
        assemblers = (Asm(), Arm64Compat())
        for assembler in assemblers:
            for name, args in operations:
                getattr(assembler, name)(*args)
        reference = execute(assemblers[0], initial, vectors, flags, memory)
        actual = execute(assemblers[1], initial, vectors, flags, memory)
        self.assertEqual(reference[0], actual[0], operations)
        self.assertEqual([x & vector_mask for x in reference[1]], [x & vector_mask for x in actual[1]], operations)
        self.assertEqual(reference[2] & flag_mask, actual[2] & flag_mask, operations)
        self.assertEqual(reference[3], actual[3], operations)
        return actual

    def test_integer_widths_flags_and_conditions(self):
        for width, dst, src in ((64, "rax", "r10"), (32, "eax", "r10d"), (8, "al", "r10b")):
            for op in ("add", "sub", "and", "or", "xor", "cmp", "test"):
                if width == 8 and op in ("xor", "add", "sub", "cmp"):
                    continue  # those register forms are not part of the old API
                for _ in range(5):
                    self.compare([(f"{op}_r{width}_r{width}", (dst, src))])
            for op in ("add", "sub", "and", "or", "xor", "cmp"):
                for immediate in (-1, 0, 1, 127, 128, 255):
                    self.compare([(f"{op}_r{width}_" + ("imm8" if width == 8 else "imm"), (dst, immediate))])
        for flags in range(16):
            state = ((flags & 1) << 11) | ((flags & 2) << 6) | ((flags & 4) << 4) | ((flags & 8) >> 3)
            for cc in ("e", "ne", "b", "be", "a", "ae", "s", "ns", "o", "no", "l", "le", "g", "ge", "p", "np"):
                self.compare([("setcc_r8", ("al", cc))], flags=state | (4 if flags & 2 else 0))

    def test_shift_rotate_bit_and_multiply(self):
        for width, reg in ((32, "eax"), (64, "rax")):
            for op in ("shl", "shr", "sar") + (("rol", "ror") if width == 64 else ()):
                for count in (0, 1, 2, 31, 32, 63, 64, 255):
                    mask = DEFINED_FLAGS if count & (width - 1) in (0, 1) else DEFINED_FLAGS & ~0x800
                    self.compare([(f"{op}_r{width}_imm8", (reg, count))], flag_mask=mask)
        for op in ("inc_r64", "dec_r64", "inc_r32", "dec_r32", "neg_r64"):
            for value in (0, 1, MASK64, 0x7FFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000):
                initial = [value] * 16
                self.compare([(op, ("rax",))], initial=initial)
        for _ in range(10):
            self.compare([("imul_r64_r64", ("rax", "r10"))], flag_mask=0x801)
            self.compare([("mul_r64", ("r10",))], flag_mask=0x801)
            self.compare([("bts_r64_r64", ("rax", "r10"))], flag_mask=1)
            self.compare([("bt_r64_r64", ("rax", "r10"))], flag_mask=1)
        for op in ("bsf_r64_r64", "bsr_r64_r64", "bsf_r32_r32", "bsr_r32_r32"):
            args = ("eax", "r10d") if "r32" in op else ("rax", "r10")
            for _ in range(5): self.compare([(op, args)], flag_mask=0x40)

    def test_division_and_stack_flags(self):
        for _ in range(30):
            initial = [self.rng.getrandbits(64) for _ in range(16)]
            initial[10] |= 1
            initial[2] %= initial[10]
            self.compare([("div_r64", ("r10",))], initial=initial, flag_mask=0)
            self.compare([("cqo", ()), ("idiv_r64", ("r10",))], initial=initial, flag_mask=0)
        self.compare([("emit", (b"\x9c",)), ("xor_eax_eax", ()), ("emit", (b"\x9d",))])
        self.compare([("push_rbx", ()), ("pop_r12", ())])

    def test_memory_atomic_and_bulk(self):
        initial = [0] * 16
        initial[3], initial[6], initial[7], initial[1] = DATA, DATA, DATA + 128, 17
        for width in (8, 16, 32, 64):
            reg = {8: "al", 16: "rax", 32: "eax", 64: "rax"}[width]
            self.compare([(f"mov_r{width}_membase_disp", (reg, "rbx", 3)), (f"mov_membase_disp_r{width}", ("rbx", 80, reg))], initial=initial)
        for size in (32, 64):
            initial[0] = 0
            initial[10] = 123
            self.compare([(f"lock_cmpxchg_membase_disp_r{size}", ("rbx", 8, "r10"))], initial=initial)
            self.compare([(f"lock_cmpxchg_membase_disp_r{size}", ("rbx", 8, "r10"))], initial=initial, memory=bytes(256))
        initial[0] = 0xFFFF000000000000
        self.compare([("lock_cmpxchg_membase_disp_r32", ("rbx", 8, "r10d"))], initial=initial, memory=bytes(256))
        for op in ("rep_movsb", "rep_stosb", "repe_cmpsb"):
            self.compare([(op, ())], initial=initial)
        initial[1] = 4
        for op in ("rep_movsq", "rep_stosq"):
            self.compare([(op, ())], initial=initial)
        initial[0] = DATA
        for code in (b"\xf0\x48\xff\x00", b"\xf0\x4c\x01\x10"):
            self.compare([("emit", (code,))], initial=initial)

    def test_internal_calls_and_thread_local_roots(self):
        self.compare([("call", ("callee",)), ("jmp", ("done",)),
                      ("mark", ("callee",)), ("push_rbx", ()),
                      ("mov_rax_imm64", (42,)), ("pop_rbx", ()), ("ret", ()),
                      ("mark", ("done",))])
        memory = bytearray(256)
        struct.pack_into("<Q", memory, 40, DATA + 128)
        struct.pack_into("<Q", memory, 128 + 56, 12345)
        self.compare([("mov_rax_rip_qword", ("gc_tmp0",)),
                      ("mov_rip_qword_r11", ("gc_tmp1",))], memory=memory)

    def test_far_logical_branches_preserve_stack_registers_and_flags(self):
        # Map two small pages 256 MiB apart, so a real native far branch is
        # exercised without constructing a huge synthetic compiler buffer.
        remote = CODE + 0x10000000
        for operation, taken in (("call", True), ("jmp", True),
                                 ("jcc", True), ("jcc", False)):
            with self.subTest(operation=operation, taken=taken):
                main, callee = Arm64Compat(), Arm64Compat()
                if operation == "jcc":
                    main.jcc("e", "remote")
                    main.mov_r64_imm64("rax", 99)
                else:
                    getattr(main, operation)("remote")
                code = main.finish(CODE, {"remote": remote})
                callee.mov_r64_imm64("rax", 77)
                if operation == "call":
                    callee.ret()
                else:
                    callee.jmp("resume")
                far_code = callee.finish(remote, {"resume": CODE + len(code)})
                machine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
                for address in (CODE, remote):
                    machine.mem_map(address, 4096)
                machine.mem_map(STACK, 0x20000)
                machine.mem_write(CODE, code)
                machine.mem_write(remote, far_code)
                initial = [0x1000 + index for index in range(16)]
                initial[4] = STACK + 0x10008
                for register, value in zip(ARM_REGS, initial):
                    machine.reg_write(register, value)
                flags = 0xF0000000 if taken else 0xB0000000
                machine.reg_write(arm.UC_ARM64_REG_NZCV, flags)
                machine.reg_write(arm.UC_ARM64_REG_SP, initial[4] & ~15)
                machine.reg_write(arm.UC_ARM64_REG_X18, 0x123456789ABCDEF0)
                machine.reg_write(arm.UC_ARM64_REG_X24, 0xA5)
                machine.emu_start(CODE, CODE + len(code), count=200)
                self.assertEqual(machine.reg_read(ARM_REGS[0]), 77 if taken else 99)
                self.assertEqual([machine.reg_read(register) for register in ARM_REGS[1:]], initial[1:])
                self.assertEqual(machine.reg_read(arm.UC_ARM64_REG_SP), initial[4] & ~15)
                self.assertEqual(machine.reg_read(arm.UC_ARM64_REG_NZCV), flags)
                self.assertEqual(machine.reg_read(arm.UC_ARM64_REG_X18), 0x123456789ABCDEF0)
                self.assertEqual(machine.reg_read(arm.UC_ARM64_REG_X24), 0xA5)

    def test_floating_values_and_unordered_flags(self):
        values = (0.0, -0.0, 0.1, -3.5, 1e30, float("inf"), -float("inf"), float("nan"), float(1 << 63), -float(1 << 63))
        for left in values:
            vectors = [self.rng.getrandbits(256) for _ in range(16)]
            bits = struct.unpack("<Q", struct.pack("<d", left))[0]
            vectors[0] = (vectors[0] & ~MASK64) | bits
            self.compare([("cvttsd2si_r64_xmm", ("rax", "xmm0"))], vectors=vectors)
            for mode in range(4):
                self.compare([("roundsd_xmm_xmm_imm8", ("xmm1", "xmm0", mode))], vectors=vectors)
            for right in values[:5] + (float("nan"),):
                vectors[1] = (vectors[1] & ~MASK64) | struct.unpack("<Q", struct.pack("<d", right))[0]
                self.compare([("ucomisd_xmm_xmm", ("xmm0", "xmm1"))], vectors=vectors)
        for op in ("addsd", "subsd", "mulsd", "divsd", "movsd", "movapd", "cvtsd2ss", "cvtss2sd"):
            self.compare([(op + "_xmm_xmm", ("xmm0", "xmm1"))])
        self.compare([("cvtsi2sd_xmm_r64", ("xmm2", "rax"))])

    def test_simd_crc_and_carryless_product(self):
        for op in ("xorpd", "pxor", "pand", "pcmpeqb", "pcmpeqw", "punpcklqdq"):
            self.compare([(op + "_xmm_xmm", ("xmm0", "xmm1"))])
        self.compare([("pmovmskb_r32_xmm", ("eax", "xmm0"))])
        for op in ("psrldq", "pslldq"):
            for count in (0, 1, 7, 8, 9, 15, 16, 255):
                self.compare([(op + "_xmm_imm8", ("xmm0", count))])
        for select in (0, 1, 16, 17):
            self.compare([("pclmulqdq_xmm_xmm_imm8", ("xmm0", "xmm1", select))])
        initial = [0] * 16
        initial[3] = DATA
        for op in ("crc32_r64_membase_disp", "crc32_r32_membase_disp8"):
            self.compare([(op, ("eax" if "r32_" in op else "rax", "rbx", 3))], initial=initial)


class AdapterSurfaceTests(unittest.TestCase):
    def test_no_used_primitive_falls_through_to_x64_emission(self):
        root = Path(__file__).resolve().parents[1]
        files = list((root / "mlc" / "codegen").glob("*.py"))
        files += [root / "mlc" / "linux_runtime.py", root / "mlc" / "sysv_runtime.py"]
        used = set()
        for path in files:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute): continue
                receiver = node.func.value
                if isinstance(receiver, ast.Name) and receiver.id in ("a", "asm") or isinstance(receiver, ast.Attribute) and receiver.attr == "asm":
                    used.add(node.func.attr)
        for name in used:
            self.assertTrue(hasattr(Arm64Compat, name), name)
            if getattr(Arm64Compat, name) is getattr(Asm, name, None):
                source = inspect.getsource(getattr(Asm, name))
                self.assertNotIn("self.emit", source, name)
                self.assertNotIn("_emit_mem", source, name)

    def test_unknown_raw_bytes_are_a_hard_error(self):
        assembler = Arm64Compat()
        with self.assertRaisesRegex(ValueError, "unsupported compiler-owned"):
            assembler.emit(b"\x48\x89\xc0")


if __name__ == "__main__":
    unittest.main()
