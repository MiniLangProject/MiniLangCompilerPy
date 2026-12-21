"""Native A64 lowering for MiniLang's established macro-assembler interface.

The x64 register names are logical registers, not machine code.  The shared
contract is documented in docs/MACOS_RUNTIME_ABI.md.  No instruction decoder,
external assembler, or runtime instruction interpreter is involved.
"""
from __future__ import annotations

from pathlib import Path
from .asm import Asm
from .arm64 import Arm64


class Arm64Compat(Asm):
    def __init__(self):
        super().__init__()
        self.native = Arm64()
        self.buf = self.native.buf
        self.labels = self.native.labels
        self.patches = self.native.patches
        self.debug_locations = []
        self.debug_functions = []
        self.arch = 'arm64'
        self._label_defs = []
        self._serial = 0
        self._before_call = None
        self._on_call_label = None
        self._peephole_enabled = False
        self._trace_enabled = False
        self._listing_path = None
        self.missing_operations = set()

    @property
    def pos(self):
        return self.native.pos

    def _label(self, stem="local"):
        self._serial += 1
        return f"__a64compat_{stem}_{self._serial}"

    def _r(self, name):
        if isinstance(name, int):
            if name == 18 or not 0 <= name <= 31:
                raise ValueError(f"invalid adapter register: {name}")
            return name
        return self._rid_any(name)

    @staticmethod
    def _v(name):
        return int(name[3:]) if isinstance(name, str) else name

    def _word(self, word):
        self.native.emit_u32(word & 0xFFFFFFFF)

    def _mrs(self, rd):
        self._word(0xD53B4200 | rd)

    def _msr(self, rn):
        self._word(0xD51B4200 | rn)

    def _imm(self, rd, value):
        self.native.mov_imm(rd, int(value) & 0xFFFFFFFFFFFFFFFF)

    def _mov(self, rd, rn, width=64):
        self._word((0xAA0003E0 if width == 64 else 0x2A0003E0) | (rn << 16) | rd)

    def _ubfx(self, rd, rn, start, width):
        self._word(0xD3400000 | (start << 16) | ((start + width - 1) << 10) | (rn << 5) | rd)

    def _bfi(self, rd, rn, start, width):
        self._word(0xB3400000 | (((-start) & 63) << 16) | ((width - 1) << 10) | (rn << 5) | rd)

    def _sync_sp(self):
        self.native.lsr_imm(28, 4, 4)
        self.native.lsl_imm(28, 28, 4)
        self.native.mov_reg(31, 28)

    def _written(self, rd):
        if rd == 4:
            self._sync_sp()

    def _result(self, rd, rn, width):
        if width < 32:
            self._bfi(rd, rn, 0, width)
        else:
            self._mov(rd, rn, width)
        self._written(rd)

    def _barrier(self):
        # Conservative ordering also covers legacy x64 publication/poll sites.
        # Ordinary LDR/STR retain support for unaligned native-memory APIs.
        self._word(0xD5033BBF)  # DMB ISH

    def _addr(self, base, disp=0, index=None, scale=1, rd=19):
        b = self._r(base)
        if index is None:
            self._mov(rd, b)
        else:
            if scale not in (1, 2, 4, 8):
                raise ValueError("invalid logical address scale")
            self._word(0x8B000000 | (self._r(index) << 16) | ((scale.bit_length() - 1) << 10) | (b << 5) | rd)
        if disp:
            self._imm(20, disp)
            self.native.add_reg(rd, rd, 20)
        return rd

    def _load(self, rd, address, size=8):
        self._barrier()
        self.native.ldr(rd, address, 0, size)
        self._barrier()

    def _store(self, rs, address, size=8):
        self._barrier()
        self.native.str(rs, address, 0, size)
        self._barrier()

    def _mem_load(self, dst, base, disp=0, size=8, index=None, scale=1, zero=False):
        d = self._r(dst)
        self._addr(base, disp, index, scale)
        if size < 4 and not zero:
            self._load(21, 19, size)
            self._result(d, 21, size * 8)
        else:
            self._load(d, 19, size)
            self._written(d)

    def _mem_store(self, base, disp, src, size=8, index=None, scale=1):
        self._addr(base, disp, index, scale)
        self._store(self._r(src), 19, size)

    def _rip_addr(self, label, rd=19):
        offset = self._gc_tmp_context_offset(label)
        if offset is not None:
            self.native.ldr(rd, 27, 40)
            self.native.add_imm(rd, rd, offset)
        else:
            self.native.address(rd, label)
        return rd

    def _rip_load(self, rd, label, size=8):
        self._rip_addr(label)
        self._load(rd, 19, size)

    def _rip_store(self, rs, label, size=8):
        self._rip_addr(label)
        self._store(rs, 19, size)

    def mov_r64_rip_qword(self, dst, label):
        self._rip_load(self._r(dst), label)
        self._written(self._r(dst))

    def mov_rip_qword_r64(self, label, src):
        self._rip_store(self._r(src), label)

    def _invert_carry(self):
        self._mrs(22)
        self._imm(23, 1 << 29)
        self.native.eor_reg(22, 22, 23)
        self._msr(22)

    def _alu(self, op, dst, src, width=64, immediate=False, write=True):
        """Integer operation; x19/x20 operands, x21 result, x22/x23 flags."""
        d = self._r(dst)
        self._mov(19, d)
        if immediate:
            self._imm(20, src)
        else:
            self._mov(20, self._r(src))
        self._alu_regs(op, 19, 20, width)
        if write:
            self._result(d, 21, width)

    def _alu_regs(self, op, left, right, width=64):
        # Shift narrow operands to the high bits so A64 N/V/C exactly describe
        # the logical 8/16-bit operation.  W instructions handle 32-bit writes.
        if left != 19:
            self._mov(19, left)
        if right != 20:
            self._mov(20, right)
        shift = 64 - width if width < 32 else 0
        if shift:
            self.native.lsl_imm(19, 19, shift)
            self.native.lsl_imm(20, 20, shift)
        wide = width != 32
        sf = 0x80000000 if wide else 0
        if op in ("add", "sub", "cmp"):
            self._word(sf | (0x2B000000 if op == "add" else 0x6B000000) | (20 << 16) | (19 << 5) | 21)
            if op != "add":
                self._invert_carry()
        elif op in ("and", "test", "or", "xor"):
            opcode = {"and": 0x0A000000, "test": 0x0A000000, "or": 0x2A000000, "xor": 0x4A000000}[op]
            self._word(sf | opcode | (20 << 16) | (19 << 5) | 21)
            self._word(sf | 0x6A00001F | (21 << 16) | (21 << 5))
        else:
            raise ValueError(f"unsupported ALU operation {op}")
        if shift:
            self.native.lsr_imm(21, 21, shift)
        self._mov(24, 21)

    def _carry_from(self, saved):
        self._mrs(22)
        self._ubfx(23, saved, 29, 1)
        self._bfi(22, 23, 29, 1)
        self._msr(22)

    def _incdec(self, reg, delta, width=64):
        self._mrs(26)
        self._alu("add" if delta > 0 else "sub", reg, 1, width, True)
        self._carry_from(26)

    def _parity(self, rd=16):
        self._mov(rd, 24)
        for shift in (4, 2, 1):
            self.native.lsr_imm(17, rd, shift)
            self.native.eor_reg(rd, rd, 17)
        self._imm(17, 1)
        self.native.eor_reg(rd, rd, 17)
        self.native.and_reg(rd, rd, 17)

    def _condition(self, cc, rd=16):
        aliases = {"z": "e", "nz": "ne", "c": "b", "nae": "b", "nc": "ae", "nb": "ae", "na": "be", "nbe": "a", "pe": "p", "po": "np", "nge": "l", "nl": "ge", "ng": "le", "nle": "g"}
        cc = aliases.get(cc, cc)
        conds = {"e": "eq", "ne": "ne", "o": "vs", "no": "vc", "s": "mi", "ns": "pl", "b": "cs", "ae": "cc", "l": "lt", "ge": "ge", "le": "le", "g": "gt"}
        if cc in conds:
            self.native.cset(rd, conds[cc])
        elif cc in ("be", "a"):
            self._mrs(rd)
            self.native.lsr_imm(17, rd, 1)
            self.native.orr_reg(rd, rd, 17)
            self._ubfx(rd, rd, 29, 1)
            if cc == "a":
                self._imm(17, 1)
                self.native.eor_reg(rd, rd, 17)
        elif cc in ("p", "np"):
            self._parity(rd)
            if cc == "np":
                self._imm(17, 1)
                self.native.eor_reg(rd, rd, 17)
        else:
            raise ValueError(f"unsupported logical condition {cc}")

    def mark(self, name):
        self._label_defs.append((self.pos, name))
        self.native.mark(name)

    def align_loop(self, stream_base=0, alignment=16):
        if alignment < 4 or alignment % 4 or stream_base % 4:
            raise ValueError("ARM64 loop alignment must be a multiple of four bytes")
        while (self.pos + stream_base) % alignment:
            self.nop()

    def nop(self):
        self.native.nop()

    def jmp(self, label):
        self.native.jump(label)

    def jmp_r64(self, reg):
        self.native.br(self._r(reg))

    def jcc(self, cc, label):
        # A local inverse branch followed by a fixed-size jump also reaches
        # helpers beyond B's 128-MiB range in a self-hosted compiler image.
        skip = self._label("jcc")
        self._condition(cc)
        self.native.cbz(16, skip)
        self.native.jump(label)
        self.mark(skip)

    def _hooks(self, label=None):
        if self._before_call is not None:
            self._before_call()
        if label is not None and self._on_call_label is not None:
            self._on_call_label(label)

    def _push(self, reg):
        if reg == 4:
            self._mov(23, 4)
            reg = 23
        self.native.sub_imm(4, 4, 8)
        self._sync_sp()
        self.native.str(reg, 4)

    def _pop(self, reg):
        self.native.ldr(23 if reg == 4 else reg, 4)
        self.native.add_imm(4, 4, 8)
        if reg == 4:
            self._mov(4, 23)
        self._sync_sp()

    def _call(self, label=None, reg=None):
        done = self._label("return")
        if reg is not None:
            self._mov(25, reg)
        self.native.address(16, done)
        self._push(16)
        if label is not None:
            self.native.jump(label)
        else:
            self.native.br(25)
        self.mark(done)

    def call(self, label):
        self._hooks(label)
        self._call(label=label)

    def call_rax(self):
        self._hooks()
        self._call(reg=0)

    def call_membase_disp(self, base, disp=0):
        self._hooks()
        self._addr(base, disp)
        self._load(16, 19)
        self._call(reg=16)

    def call_rip_qword(self, label):
        if label.startswith("elfiat_runtime_"):
            self.call("__darwin_" + label[len("elfiat_runtime_"):])
            return
        self._hooks()
        self._rip_addr(label)
        self._load(16, 19)
        self._call(reg=16)

    def ret(self):
        self._pop(16)
        self.native.br(16)

    def leave(self):
        self.mov_r64_r64("rsp", "rbp")
        self.pop_reg("rbp")

    def push_reg(self, reg):
        self._push(self._r(reg))

    def pop_reg(self, reg):
        self._pop(self._r(reg))

    def mov_r64_imm64(self, dst, imm):
        d = self._r(dst)
        self._imm(d, imm)
        self._written(d)

    def mov_r32_imm32(self, dst, imm):
        self.mov_r64_imm64(dst, imm & 0xFFFFFFFF)

    def mov_r64_r64(self, dst, src):
        self._mov(self._r(dst), self._r(src))
        self._written(self._r(dst))

    def mov_r32_r32(self, dst, src):
        self._mov(self._r(dst), self._r(src), 32)
        self._written(self._r(dst))

    def mov_r8_r8(self, dst, src):
        self._result(self._r(dst), self._r(src), 8)

    def mov_membase_disp_imm32(self, base, disp, imm, *, qword=False):
        self._addr(base, disp)
        value = imm & 0xFFFFFFFF
        if qword and value & 0x80000000:
            value -= 1 << 32
        self._imm(21, value)
        self._store(21, 19, 8 if qword else 4)

    def mov_membase_disp_imm8(self, base, disp, imm):
        self._addr(base, disp)
        self._imm(21, imm & 255)
        self._store(21, 19, 1)

    def lea_r64_rip(self, dst, label):
        self._rip_addr(label, self._r(dst))
        self._written(self._r(dst))

    def lea_r64_membase_disp(self, dst, base, disp=0):
        self._addr(base, disp)
        self._mov(self._r(dst), 19)
        self._written(self._r(dst))

    def lea_r64_mem_bis(self, dst, base, index, scale=8, disp=0):
        self._addr(base, disp, index, scale)
        self._mov(self._r(dst), 19)
        self._written(self._r(dst))

    def mov_rax_gs_qword_28(self):
        self.native.ldr(0, 27, 40)

    def mov_r10_gs_qword_28(self):
        self.native.ldr(10, 27, 40)

    def mov_r11_gs_qword_28(self):
        self.native.ldr(11, 27, 40)

    def mov_gs_qword_28_rax(self):
        self.native.str(0, 27, 40)

    def cmp_r8_membase_disp(self, reg8, base, disp=0):
        self._addr(base, disp)
        self._load(20, 19, 1)
        self._alu_regs("cmp", self._r(reg8), 20, 8)

    def cmp_membase_disp_imm8(self, base, disp, imm):
        self._addr(base, disp)
        self._load(21, 19, 1)
        self._imm(20, imm & 255)
        self._alu_regs("cmp", 21, 20, 8)

    def test_r64_imm32(self, reg, imm):
        # x86 TEST r64,imm32 sign extends its immediate.
        imm &= 0xFFFFFFFF
        self._alu("test", reg, imm - (1 << 32) if imm & 0x80000000 else imm, 64, True, False)

    def setcc_r8(self, dst8, cc):
        self._condition(cc)
        self._result(self._r(dst8), 16, 8)

    def cmovcc_r64_r64(self, cc, dst, src):
        done = self._label("cmov")
        self._condition(cc)
        self.native.cbz(16, done)
        self.mov_r64_r64(dst, src)
        self.mark(done)

    def movzx_r32_r8(self, dst32, src8):
        self._ubfx(self._r(dst32), self._r(src8), 0, 8)
        self._written(self._r(dst32))

    def movzx_r32_membase_disp(self, dst32, base, disp=0):
        self._mem_load(dst32, base, disp, 1, zero=True)

    def neg_r64(self, reg):
        self._mov(20, self._r(reg))
        self._imm(19, 0)
        self._alu_regs("sub", 19, 20, 64)
        self._result(self._r(reg), 21, 64)

    def inc_r64(self, reg): self._incdec(reg, 1)
    def dec_r64(self, reg): self._incdec(reg, -1)
    def inc_r32(self, reg): self._incdec(reg, 1, 32)
    def dec_r32(self, reg): self._incdec(reg, -1, 32)

    def _mem_incdec(self, base, disp, delta):
        self._addr(base, disp, rd=25)
        self._load(21, 25)
        self._incdec(21, delta)
        self._store(21, 25)

    def inc_membase_disp_qword(self, base, disp): self._mem_incdec(base, disp, 1)
    def dec_membase_disp_qword(self, base, disp): self._mem_incdec(base, disp, -1)

    def _shift(self, op, reg, count, width=64, variable=False):
        d = self._r(reg)
        self._mov(19, d, width)
        if variable:
            self._ubfx(20, 1, 0, 6 if width == 64 else 5)
        else:
            self._imm(20, count & (width - 1))
        done = self._label("shift_done")
        self.native.cbz(20, done)
        self._mrs(26)
        sf = 0x80000000 if width == 64 else 0
        if op in ("rol", "ror"):
            if op == "rol":
                self.native.neg(21, 20)
            else:
                self._mov(21, 20)
            self._word(sf | 0x1AC02C00 | (21 << 16) | (19 << 5) | 21)
            self._ubfx(22, 21, 0 if op == "rol" else width - 1, 1)
            self._mov(23, 26)
            self._bfi(23, 22, 29, 1)
            # OF is defined for a one-bit rotate only.  Keeping the original
            # value for other counts is an allowed architectural result.
            multi = self._label("rotate_multi")
            self.native.sub_imm(25, 20, 1)
            self.native.cbnz(25, multi)
            self._ubfx(25, 21, width - 1, 1)
            if op == "ror":
                self._ubfx(22, 21, width - 2, 1)
            self.native.eor_reg(25, 25, 22)
            self._bfi(23, 25, 28, 1)
            self.mark(multi)
            self._msr(23)
        else:
            opcode = {"shl": 0x1AC02000, "shr": 0x1AC02400, "sar": 0x1AC02800}[op]
            self._word(sf | opcode | (20 << 16) | (19 << 5) | 21)
            if op == "shl":
                self._imm(22, width)
                self.native.sub_reg(22, 22, 20)
            else:
                self.native.sub_imm(22, 20, 1)
            self.native.lsrv(22, 19, 22)
            self._ubfx(22, 22, 0, 1)
            self._word(sf | 0x6A00001F | (21 << 16) | (21 << 5))
            self._mrs(23)
            self._bfi(23, 22, 29, 1)
            multi = self._label("shift_multi")
            self.native.sub_imm(25, 20, 1)
            self.native.cbnz(25, multi)
            if op == "shl":
                self._ubfx(25, 21, width - 1, 1)
                self.native.eor_reg(25, 25, 22)
                self._bfi(23, 25, 28, 1)
            elif op == "shr":
                self._ubfx(25, 19, width - 1, 1)
                self._bfi(23, 25, 28, 1)
            self.mark(multi)
            self._msr(23)
            self._mov(24, 21)
        self._result(d, 21, width)
        self.mark(done)
        if width == 32:
            self._mov(d, d, 32)
            self._written(d)

    def _bit(self, value, index, setting=False):
        d = self._r(value)
        self._mrs(22)
        self._ubfx(20, self._r(index), 0, 6)
        self.native.lsrv(21, d, 20)
        self._ubfx(21, 21, 0, 1)
        self._bfi(22, 21, 29, 1)
        self._msr(22)
        if setting:
            self._imm(21, 1)
            self.native.lslv(21, 21, 20)
            self.native.orr_reg(d, d, 21)
            self._written(d)

    def bt_r64_r64(self, value, index): self._bit(value, index)
    def bts_r64_r64(self, dst, index): self._bit(dst, index, True)

    def _bitscan(self, dst, src, width, reverse):
        self._mov(19, self._r(src), width)
        self._mrs(22)
        done = self._label("bitscan_done")
        empty = self._label("bitscan_empty")
        self.native.cbz(19, empty)
        if not reverse:
            self._word((0xDAC00000 if width == 64 else 0x5AC00000) | (19 << 5) | 19)
        self._word((0xDAC01000 if width == 64 else 0x5AC01000) | (19 << 5) | 21)
        if reverse:
            self._imm(20, width - 1)
            self.native.sub_reg(21, 20, 21)
        self._result(self._r(dst), 21, width)
        self._imm(20, 0)
        self.native.b(done)
        self.mark(empty)
        self._imm(20, 1)
        self.mark(done)
        self._bfi(22, 20, 30, 1)
        self._msr(22)

    def bsf_r32_r32(self, dst, src): self._bitscan(dst, src, 32, False)
    def bsr_r32_r32(self, dst, src): self._bitscan(dst, src, 32, True)
    def bsf_r64_r64(self, dst, src): self._bitscan(dst, src, 64, False)
    def bsr_r64_r64(self, dst, src): self._bitscan(dst, src, 64, True)

    def _mul_flags(self, overflow, saved):
        self._bfi(saved, overflow, 29, 1)
        self._bfi(saved, overflow, 28, 1)
        self._msr(saved)

    def _imul(self, dst, src, imm=None):
        d = self._r(dst)
        self._mov(19, self._r(src))
        if imm is None:
            self._mov(20, d)
        else:
            imm &= 0xFFFFFFFF
            self._imm(20, imm - (1 << 32) if imm & 0x80000000 else imm)
        self._mrs(26)
        self._word(0x9B407C00 | (20 << 16) | (19 << 5) | 22)  # SMULH
        self.native.mul(21, 19, 20)
        self.native.asr_imm(23, 21, 63)
        self.native.cmp_reg(22, 23)
        self.native.cset(23, "ne")
        self._mul_flags(23, 26)
        self._result(d, 21, 64)

    def imul_r64_r64(self, dst, src): self._imul(dst, src)
    def imul_r64_r64_imm(self, dst, src, imm): self._imul(dst, src, imm)

    def mul_r64(self, src):
        self._mov(19, self._r(src))
        self._mrs(26)
        self._word(0x9BC07C00 | (19 << 16) | 2)  # UMULH x2,x0,x19
        self.native.mul(0, 0, 19)
        self.native.cmp_imm(2, 0)
        self.native.cset(23, "ne")
        self._mul_flags(23, 26)

    def cqo(self):
        self.native.asr_imm(2, 0, 63)

    def _divide_unsigned(self):
        """x21:x20 / x19 -> x20 quotient, x21 remainder (clobber 22/23/25/28)."""
        valid = self._label("division_valid")
        bad = self._label("division_trap")
        loop = self._label("division_loop")
        subtract = self._label("division_subtract")
        nextbit = self._label("division_next")
        self.native.cbz(19, bad)
        self.native.cmp_reg(21, 19)
        self.native.b_cond("lo", valid)
        self.mark(bad)
        self.native.brk(0xD1)
        self.mark(valid)
        self._imm(22, 64)
        self.mark(loop)
        self.native.lsr_imm(23, 21, 63)
        self.native.lsl_imm(21, 21, 1)
        self.native.lsr_imm(25, 20, 63)
        self.native.orr_reg(21, 21, 25)
        self.native.lsl_imm(20, 20, 1)
        self.native.cbnz(23, subtract)
        self.native.cmp_reg(21, 19)
        self.native.b_cond("lo", nextbit)
        self.mark(subtract)
        self.native.sub_reg(21, 21, 19)
        self.native.add_imm(20, 20, 1)
        self.mark(nextbit)
        self.native.sub_imm(22, 22, 1)
        self.native.cbnz(22, loop)

    def div_r64(self, src):
        self._mov(19, self._r(src))
        self._mov(20, 0)
        self._mov(21, 2)
        self._mrs(26)
        self._divide_unsigned()
        self._mov(0, 20)
        self._mov(2, 21)
        self._msr(26)

    def idiv_r64(self, src):
        self._mov(19, self._r(src))
        self._mov(20, 0)
        self._mov(21, 2)
        self._mrs(26)
        self.native.asr_imm(16, 21, 63)
        self.native.asr_imm(17, 19, 63)
        self.native.eor_reg(17, 17, 16)
        positive = self._label("idiv_positive_dividend")
        self.native.cbz(16, positive)
        self._word(0xEB000000 | (20 << 16) | (31 << 5) | 20)  # SUBS low,0,low
        self._word(0xDA000000 | (21 << 16) | (31 << 5) | 21)  # SBC high,0,high
        self.mark(positive)
        self.native.asr_imm(23, 19, 63)
        self.native.eor_reg(19, 19, 23)
        self.native.sub_reg(19, 19, 23)
        self._divide_unsigned()
        qpositive = self._label("idiv_positive_quotient")
        qdone = self._label("idiv_quotient_done")
        valid = self._label("idiv_negative_valid")
        self.native.cbz(17, qpositive)
        self._imm(22, 1 << 63)
        self.native.cmp_reg(20, 22)
        self.native.b_cond("ls", valid)
        self.native.brk(0xD1)
        self.mark(valid)
        self.native.neg(20, 20)
        self.native.b(qdone)
        self.mark(qpositive)
        self.native.lsr_imm(22, 20, 63)
        self.native.cbz(22, qdone)
        self.native.brk(0xD1)
        self.mark(qdone)
        rdone = self._label("idiv_remainder_done")
        self.native.cbz(16, rdone)
        self.native.neg(21, 21)
        self.mark(rdone)
        self._mov(0, 20)
        self._mov(2, 21)
        self._msr(26)

    def _push_flags(self):
        self._mrs(19)
        self._imm(20, 2)
        for source, target in ((29, 0), (30, 6), (31, 7), (28, 11)):
            self._ubfx(21, 19, source, 1)
            self._bfi(20, 21, target, 1)
        self._parity()
        self._bfi(20, 16, 2, 1)
        self._push(20)

    def _pop_flags(self):
        self._pop(19)
        self._imm(20, 0)
        for source, target in ((0, 29), (6, 30), (7, 31), (11, 28)):
            self._ubfx(21, 19, source, 1)
            self._bfi(20, 21, target, 1)
        self._ubfx(24, 19, 2, 1)
        self._imm(21, 1)
        self.native.eor_reg(24, 24, 21)
        self._msr(20)

    def _cmpxchg(self, base, disp, src, width):
        self._addr(base, disp, rd=25)
        self._mov(26, 0, width)
        loop = self._label("cas_retry")
        mismatch = self._label("cas_mismatch")
        done = self._label("cas_done")
        size = width // 8
        self._barrier()
        self.mark(loop)
        self._word((0xC85FFC00 if width == 64 else 0x885FFC00) | (25 << 5) | 20)  # LDAXR
        self._word((0xEB00001F if width == 64 else 0x6B00001F) | (20 << 16) | (26 << 5))
        self.native.b_cond("ne", mismatch)
        self._word((0xC800FC00 if width == 64 else 0x8800FC00) | (21 << 16) | (25 << 5) | self._r(src))  # STLXR
        self.native.cbnz(21, loop)
        self.native.b(done)
        self.mark(mismatch)
        self._word(0xD5033F5F)  # CLREX
        self.mark(done)
        self._mov(25, 20, width)
        self._alu_regs("cmp", 26, 20, width)
        self._mov(0, 25, width)
        self._barrier()

    def lock_cmpxchg_membase_disp_r32(self, base, disp, src): self._cmpxchg(base, disp, src, 32)
    def lock_cmpxchg_membase_disp_r64(self, base, disp, src): self._cmpxchg(base, disp, src, 64)

    def _atomic_update(self, op):
        self._mov(25, 0)
        self._mrs(26)
        loop = self._label("atomic_update")
        self._barrier()
        self.mark(loop)
        self._word(0xC85FFC00 | (25 << 5) | 19)
        if op == "inc":
            self.native.add_imm(20, 19, 1)
        else:
            self.native.add_reg(20, 19, 10)
        self._word(0xC800FC00 | (21 << 16) | (25 << 5) | 20)
        self.native.cbnz(21, loop)
        if op == "inc":
            self._imm(20, 1)
        else:
            self._mov(20, 10)
        self._alu_regs("add", 19, 20)
        if op == "inc":
            self._carry_from(26)
        self._barrier()

    def _rep(self, size, store=False, compare=False):
        done = self._label("rep_done")
        loop = self._label("rep_loop")
        self.native.cbz(1, done)
        self.mark(loop)
        if compare:
            self._load(21, 6, 1)
            self._load(20, 7, 1)
            self._alu_regs("cmp", 21, 20, 8)
        else:
            if not store:
                self._load(21, 6, size)
            self._store(0 if store else 21, 7, size)
        if not store:
            self.native.add_imm(6, 6, size)
        self.native.add_imm(7, 7, size)
        self.native.sub_imm(1, 1, 1)
        if compare:
            self.native.b_cond("ne", done)
        self.native.cbnz(1, loop)
        self.mark(done)

    def rep_movsb(self): self._rep(1)
    def rep_movsq(self): self._rep(8)
    def rep_stosb(self): self._rep(1, True)
    def rep_stosq(self): self._rep(8, True)
    def repe_cmpsb(self): self._rep(1, False, True)

    def cpuid(self):
        # Native ARM does not advertise an x86 SIMD/CRC capability.  Every
        # emitted accelerated routine still has a real native implementation.
        for reg in (0, 1, 2, 3): self._imm(reg, 0)

    def xgetbv(self):
        self._imm(0, 0)
        self._imm(2, 0)

    def _vget(self, rd, vn, lane=0):
        self._word(0x4E083C00 | (lane << 20) | (vn << 5) | rd)  # UMOV Xd,Vn.D[lane]

    def _vput(self, vd, rn, lane=0):
        self._word(0x4E081C00 | (lane << 20) | (rn << 5) | vd)  # INS Vd.D[lane],Xn

    def _fp_memory(self, load, vector, base, disp, size):
        self._addr(base, disp)
        self._barrier()
        opcode = {4: 0xBD000000, 8: 0xFD000000, 16: 0x3D800000}[size]
        if load:
            opcode |= 0x00400000
        self._word(opcode | (19 << 5) | self._v(vector))
        self._barrier()

    def movsd_xmm_xmm(self, dst, src):
        self._vget(23, self._v(src))
        self._vput(self._v(dst), 23)

    def movsd_xmm_membase_disp(self, dst, base, disp=0): self._fp_memory(True, dst, base, disp, 8)
    def movsd_membase_disp_xmm(self, base, disp, src): self._fp_memory(False, src, base, disp, 8)
    def movss_xmm_membase_disp(self, dst, base, disp=0): self._fp_memory(True, dst, base, disp, 4)
    def movss_membase_disp_xmm(self, base, disp, src): self._fp_memory(False, src, base, disp, 4)
    def movdqu_xmm_membase_disp(self, dst, base, disp=0): self._fp_memory(True, dst, base, disp, 16)
    def movdqu_membase_disp_xmm(self, base, disp, src): self._fp_memory(False, src, base, disp, 16)

    def _fp_binary(self, op, dst, src):
        d, s = self._v(dst), self._v(src)
        self._vget(23, d, 1)
        opcode = {"add": 0x1E602800, "sub": 0x1E603800, "mul": 0x1E600800, "div": 0x1E601800}[op]
        self._word(opcode | (s << 16) | (d << 5) | d)
        self._vput(d, 23, 1)

    def addsd_xmm_xmm(self, dst, src): self._fp_binary("add", dst, src)
    def subsd_xmm_xmm(self, dst, src): self._fp_binary("sub", dst, src)
    def mulsd_xmm_xmm(self, dst, src): self._fp_binary("mul", dst, src)
    def divsd_xmm_xmm(self, dst, src): self._fp_binary("div", dst, src)

    def ucomisd_xmm_xmm(self, a, b):
        self.native.fcmp(self._v(a), self._v(b))
        self.native.cset(19, "vs")
        self.native.cset(20, "mi")
        self.native.cset(21, "eq")
        self.native.orr_reg(20, 20, 19)
        self.native.orr_reg(21, 21, 19)
        self.native.lsl_imm(20, 20, 29)
        self.native.lsl_imm(21, 21, 30)
        self.native.orr_reg(20, 20, 21)
        self._imm(24, 1)
        self.native.eor_reg(24, 24, 19)
        self._msr(20)

    def cvtsi2sd_xmm_r64(self, dst, src):
        d = self._v(dst)
        self._vget(23, d, 1)
        self.native.scvtf(d, self._r(src))
        self._vput(d, 23, 1)

    def cvttsd2si_r64_xmm(self, dst, src):
        d, s = self._r(dst), self._v(src)
        self._mrs(26)
        self._vget(19, s)
        self._ubfx(19, 19, 0, 63)
        self._imm(20, 0x43E0000000000000)  # abs(double) >= 2**63, incl. NaN
        self.native.cmp_reg(19, 20)
        ordinary = self._label("fp_to_int_valid")
        done = self._label("fp_to_int_done")
        self.native.b_cond("lo", ordinary)
        self._imm(d, 1 << 63)  # x86 integer-indefinite on every invalid input
        self.native.b(done)
        self.mark(ordinary)
        self.native.fcvtzs(d, s)
        self.mark(done)
        self._msr(26)
        self._written(d)

    def cvtsd2ss_xmm_xmm(self, dst, src):
        d, s = self._v(dst), self._v(src)
        self._vget(22, d)
        self._vget(23, d, 1)
        self._word(0x1E624000 | (s << 5) | d)
        self._vget(21, d)
        self._bfi(22, 21, 0, 32)
        self.native.fmov_d_x(d, 22)
        self._vput(d, 23, 1)

    def cvtss2sd_xmm_xmm(self, dst, src):
        d, s = self._v(dst), self._v(src)
        self._vget(23, d, 1)
        self._word(0x1E22C000 | (s << 5) | d)
        self._vput(d, 23, 1)

    def roundsd_xmm_xmm_imm8(self, dst, src, imm):
        d, s = self._v(dst), self._v(src)
        self._vget(23, d, 1)
        opcode = 0x1E67C000 if imm & 4 else (0x1E644000, 0x1E654000, 0x1E64C000, 0x1E65C000)[imm & 3]
        self._word(opcode | (s << 5) | d)
        self._vput(d, 23, 1)

    def movq_xmm_r64(self, dst, src): self.native.fmov_d_x(self._v(dst), self._r(src))
    def movq_r64_xmm(self, dst, src):
        self.native.fmov_x_d(self._r(dst), self._v(src))
        self._written(self._r(dst))
    def movd_r32_xmm(self, dst, src):
        self._word(0x1E260000 | (self._v(src) << 5) | self._r(dst))
        self._written(self._r(dst))

    def _vector_binary(self, op, dst, src1, src2):
        opcode = {"xor": 0x6E201C00, "and": 0x4E201C00, "or": 0x4EA01C00,
                  "eq8": 0x6E208C00, "eq16": 0x6E608C00, "zip64": 0x4EC03800}[op]
        self._word(opcode | (src2 << 16) | (src1 << 5) | dst)

    def xorpd_xmm_xmm(self, dst, src): self._vector_binary("xor", self._v(dst), self._v(dst), self._v(src))
    def pxor_xmm_xmm(self, dst, src): self.xorpd_xmm_xmm(dst, src)
    def pand_xmm_xmm(self, dst, src): self._vector_binary("and", self._v(dst), self._v(dst), self._v(src))
    def movapd_xmm_xmm(self, dst, src): self._vector_binary("or", self._v(dst), self._v(src), self._v(src))
    def pcmpeqb_xmm_xmm(self, dst, src): self._vector_binary("eq8", self._v(dst), self._v(dst), self._v(src))
    def pcmpeqw_xmm_xmm(self, dst, src): self._vector_binary("eq16", self._v(dst), self._v(dst), self._v(src))
    def punpcklqdq_xmm_xmm(self, dst, src): self._vector_binary("zip64", self._v(dst), self._v(dst), self._v(src))

    def _movemask(self, dst, src, upper=False):
        self._vget(19, src)
        self._vget(20, src, 1)
        if not upper:
            self._imm(self._r(dst), 0)
        for index in range(16):
            self._ubfx(21, 19 if index < 8 else 20, 7 + (index % 8) * 8, 1)
            self.native.lsl_imm(21, 21, index + (16 if upper else 0))
            self.native.orr_reg(self._r(dst), self._r(dst), 21)
        self._written(self._r(dst))

    def pmovmskb_r32_xmm(self, dst32, src): self._movemask(dst32, self._v(src))

    def _vector_byte_shift(self, dst, imm, left):
        d = self._v(dst)
        count = (imm & 255) * 8
        self._vget(19, d)
        self._vget(20, d, 1)
        if count >= 128:
            self._imm(19, 0)
            self._imm(20, 0)
        elif count >= 64:
            if left:
                self.native.lsl_imm(20, 19, count - 64)
                self._imm(19, 0)
            else:
                self.native.lsr_imm(19, 20, count - 64)
                self._imm(20, 0)
        elif count:
            if left:
                self.native.lsr_imm(21, 19, 64 - count)
                self.native.lsl_imm(20, 20, count)
                self.native.orr_reg(20, 20, 21)
                self.native.lsl_imm(19, 19, count)
            else:
                self.native.lsl_imm(21, 20, 64 - count)
                self.native.lsr_imm(19, 19, count)
                self.native.orr_reg(19, 19, 21)
                self.native.lsr_imm(20, 20, count)
        self._vput(d, 19)
        self._vput(d, 20, 1)

    def psrldq_xmm_imm8(self, dst, imm): self._vector_byte_shift(dst, imm, False)
    def pslldq_xmm_imm8(self, dst, imm): self._vector_byte_shift(dst, imm, True)

    def vmovdqu_ymm_membase_disp(self, dst, base, disp=0):
        d = self._v(dst)
        self._fp_memory(True, d, base, disp, 16)
        self._fp_memory(True, d + 16, base, disp + 16, 16)

    def vmovdqu_membase_disp_ymm(self, base, disp, src):
        s = self._v(src)
        self._fp_memory(False, s, base, disp, 16)
        self._fp_memory(False, s + 16, base, disp + 16, 16)

    def _ymm_binary(self, op, dst, src1, src2):
        d, a, b = self._v(dst), self._v(src1), self._v(src2)
        self._vector_binary(op, d, a, b)
        self._vector_binary(op, d + 16, a + 16, b + 16)

    def vpcmpeqb_ymm_ymm_ymm(self, dst, src1, src2): self._ymm_binary("eq8", dst, src1, src2)
    def vpcmpeqw_ymm_ymm_ymm(self, dst, src1, src2): self._ymm_binary("eq16", dst, src1, src2)
    def vpxor_ymm_ymm_ymm(self, dst, src1, src2): self._ymm_binary("xor", dst, src1, src2)
    def vpmovmskb_r32_ymm(self, dst32, src):
        self._movemask(dst32, self._v(src))
        self._movemask(dst32, self._v(src) + 16, True)

    def vzeroupper(self):
        for reg in range(16, 32):
            self._vector_binary("xor", reg, reg, reg)

    def pclmulqdq_xmm_xmm_imm8(self, dst, src, imm):
        self._vget(19, self._v(dst), imm & 1)
        self._vget(20, self._v(src), (imm >> 4) & 1)
        self._imm(21, 0)
        self._imm(22, 0)
        self._imm(25, 0)
        self._imm(23, 64)
        loop, skip = self._label("clmul_loop"), self._label("clmul_skip")
        self.mark(loop)
        self._ubfx(26, 20, 0, 1)
        self.native.cbz(26, skip)
        self.native.eor_reg(21, 21, 19)
        self.native.eor_reg(22, 22, 25)
        self.mark(skip)
        self.native.lsr_imm(26, 19, 63)
        self.native.lsl_imm(25, 25, 1)
        self.native.orr_reg(25, 25, 26)
        self.native.lsl_imm(19, 19, 1)
        self.native.lsr_imm(20, 20, 1)
        self.native.sub_imm(23, 23, 1)
        self.native.cbnz(23, loop)
        self._vput(self._v(dst), 21)
        self._vput(self._v(dst), 22, 1)

    def _crc32(self, dst, base, disp, size):
        self._addr(base, disp)
        self._load(20, 19, size)
        self._mov(19, self._r(dst), 32)
        self._imm(22, 0x82F63B78)
        # Reflected Castagnoli CRC, exactly matching x86 CRC32C (no initial
        # or final complement).  No optional ARM ISA feature is required.
        for _ in range(size):
            self._ubfx(21, 20, 0, 8)
            self.native.eor_reg(19, 19, 21)
            for _ in range(8):
                self._ubfx(21, 19, 0, 1)
                self.native.neg(21, 21)
                self.native.and_reg(21, 21, 22)
                self.native.lsr_imm(19, 19, 1)
                self.native.eor_reg(19, 19, 21)
            self.native.lsr_imm(20, 20, 8)
        self._mov(self._r(dst), 19, 32)
        self._written(self._r(dst))

    def crc32_r64_membase_disp(self, dst64, base, disp=0): self._crc32(dst64, base, disp, 8)
    def crc32_r32_membase_disp8(self, dst32, base, disp=0): self._crc32(dst32, base, disp, 1)

    def finish(self, text_va=0, symbols=None):
        if self.missing_operations:
            raise ValueError("unsupported ARM64 operations: " + ", ".join(sorted(self.missing_operations)))
        return self.native.finish(text_va, symbols)

    def finalize(self):
        return self.finish()

    def enable_listing(self, path, **kwargs):
        self._listing_path = path

    def disable_listing(self):
        self._listing_path = None

    def write_listing(self, path=None, *, base_addr=0, **kwargs):
        target = path or self._listing_path
        if target is None:
            return
        labels = {}
        for name, pos in self.labels.items():
            labels.setdefault(pos, []).append(name)
        lines = ["; Native A64 words; logical Asm interface"]
        for offset in range(0, len(self.buf), 4):
            lines.extend(name + ":" for name in labels.get(offset, ()))
            lines.append(f"{base_addr + offset:016x}  {int.from_bytes(self.buf[offset:offset+4], 'little'):08x}")
        Path(target).write_text("\n".join(lines) + "\n", encoding="utf-8")

    def emit8(self, value):
        raise ValueError("raw byte emission is not an ARM64 macro operation")

    def emit32(self, value):
        raise ValueError("raw x64 word emission is not an ARM64 macro operation")

    def emit64(self, value):
        raise ValueError("inline data emission requires an explicit ARM64 data island")

    def emit(self, data):
        data = bytes(data)
        if data == b"\xf3\x90":
            self._word(0xD503203F)  # YIELD
        elif data == b"\x0f\x0b":
            self.native.brk(0xBAD)
        elif data == b"\x0f\x05":
            self.call("__darwin_syscall")
        elif data == b"\x9c":
            self._push_flags()
        elif data == b"\x9d":
            self._pop_flags()
        elif data in (b"\xf0\x48\xff\x00", b"\x48\xff\x00"):
            self._atomic_update("inc")
        elif data in (b"\xf0\x4c\x01\x10", b"\x4c\x01\x10"):
            self._atomic_update("add")
        else:
            self.missing_operations.add("raw:" + data.hex())
            raise ValueError(f"unsupported compiler-owned raw sequence for ARM64: {data.hex()}")


# The old convenience API is deliberately kept; these factories replace every
# primitive family, while thin aliases in Asm call the native methods above.
def _install_integer_methods():
    for width in (8, 32, 64):
        for op in ("add", "sub", "and", "or", "xor", "cmp", "test"):
            def rr(self, dst, src, _op=op, _width=width):
                self._alu(_op, dst, src, _width, False, _op not in ("cmp", "test"))
            setattr(Arm64Compat, f"{op}_r{width}_r{width}", rr)
            def ri(self, dst, imm, _op=op, _width=width):
                if _width == 64:
                    imm &= 0xFFFFFFFF
                    if imm & 0x80000000:
                        imm -= 1 << 32
                self._alu(_op, dst, imm, _width, True, _op not in ("cmp", "test"))
            for suffix in ("imm", "imm8", "imm32"):
                setattr(Arm64Compat, f"{op}_r{width}_{suffix}", ri)
    for width in (8, 16, 32, 64):
        def load(self, dst, base, disp=0, _size=width // 8):
            self._mem_load(dst, base, disp, _size)
        def store(self, base, disp, src, _size=width // 8):
            self._mem_store(base, disp, src, _size)
        setattr(Arm64Compat, f"mov_r{width}_membase_disp", load)
        setattr(Arm64Compat, f"mov_membase_disp_r{width}", store)
    for width in (32, 64):
        def load_bis(self, dst, base, index, scale=8, disp=0, _size=width // 8):
            self._mem_load(dst, base, disp, _size, index, scale)
        def store_bis(self, base, index, scale, disp, src, _size=width // 8):
            self._mem_store(base, disp, src, _size, index, scale)
        setattr(Arm64Compat, f"mov_r{width}_mem_bis", load_bis)
        setattr(Arm64Compat, f"mov_mem_bis_r{width}", store_bis)
    for name, rid in (("rax", 0), ("rdx", 2), ("r8", 8), ("r9", 9), ("r11", 11)):
        def lea(self, label, _rid=rid): self.lea_r64_rip(_rid, label)
        def load(self, label, _rid=rid): self._rip_load(_rid, label)
        def store(self, label, _rid=rid): self._rip_store(_rid, label)
        setattr(Arm64Compat, f"lea_{name}_rip", lea)
        setattr(Arm64Compat, f"mov_{name}_rip_qword", load)
        setattr(Arm64Compat, f"mov_rip_qword_{name}", store)
    Arm64Compat.mov_eax_rip_dword = lambda self, label: self._rip_load(0, label, 4)
    Arm64Compat.mov_rip_dword_eax = lambda self, label: self._rip_store(0, label, 4)
    for width in (32, 64):
        for op in ("shl", "shr", "sar", "rol", "ror"):
            def shift_imm(self, reg, imm, _op=op, _width=width):
                self._shift(_op, reg, imm, _width)
            def shift_cl(self, reg, _op=op, _width=width):
                self._shift(_op, reg, 0, _width, True)
            setattr(Arm64Compat, f"{op}_r{width}_imm8", shift_imm)
            setattr(Arm64Compat, f"{op}_r{width}_cl", shift_cl)


_install_integer_methods()
