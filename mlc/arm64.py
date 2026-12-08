"""Deterministic AArch64 encoder used by the native macOS backend.

This module writes instruction words directly; no assembler or third-party
package is invoked. Registers are integer indices. Register 31 denotes SP or
ZR according to the instruction, and Apple's reserved x18 is rejected. Labels
are code-relative; external symbols supplied to ``finish`` are absolute VAs.

Instruction definitions follow Arm's A64 ISA (DDI 0602). Address relocations
use the architecture's 4-KiB ADRP pages, independently of Mach-O's VM pages.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Mapping


CONDITIONS = {
    "eq": 0, "ne": 1, "hs": 2, "cs": 2, "lo": 3, "cc": 3,
    "mi": 4, "pl": 5, "vs": 6, "vc": 7, "hi": 8, "ls": 9,
    "ge": 10, "lt": 11, "gt": 12, "le": 13, "al": 14,
}


@dataclass(frozen=True)
class Fixup:
    offset: int
    kind: str
    label: str
    addend: int = 0


def _reg(value: int) -> int:
    if not isinstance(value, int) or value < 0 or value > 31 or value == 18:
        raise ValueError(f"invalid ARM64 register x{value} (x18 is reserved)")
    return value


def _vreg(value: int) -> int:
    if not isinstance(value, int) or not 0 <= value <= 31:
        raise ValueError(f"invalid ARM64 floating-point register d{value}")
    return value


def _condition(value: str) -> int:
    if value not in CONDITIONS:
        raise ValueError(f"unknown ARM64 condition: {value}")
    return CONDITIONS[value]


def _signed(value: int, bits: int, description: str) -> int:
    if not -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
        raise ValueError(f"{description} is outside signed {bits}-bit range")
    return value & ((1 << bits) - 1)


class Arm64:
    """Mutable instruction buffer; resolving fixups never changes its template."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.patches: list[Fixup] = []

    @property
    def pos(self) -> int:
        return len(self.buf)

    @property
    def size(self) -> int:
        return len(self.buf)

    def emit_u32(self, word: int) -> None:
        if not isinstance(word, int) or not 0 <= word <= 0xFFFFFFFF:
            raise ValueError("ARM64 instruction must be an unsigned 32-bit word")
        self.buf.extend(struct.pack("<I", word))

    def mark(self, label: str) -> None:
        if not isinstance(label, str) or not label or label in self.labels:
            raise ValueError(f"invalid or duplicate ARM64 label: {label!r}")
        self.labels[label] = self.pos

    def _fix(self, word: int, kind: str, label: str, addend: int = 0) -> None:
        if not isinstance(label, str) or not label:
            raise ValueError("ARM64 fixup requires a nonempty label")
        self.patches.append(Fixup(self.pos, kind, label, addend))
        self.emit_u32(word)

    def mov_imm_parts(self, rd: int, low: int, high: int) -> None:
        """Load exactly 64 bits from two unsigned 32-bit halves."""
        _reg(rd)
        if rd == 31 or not 0 <= low <= 0xFFFFFFFF or not 0 <= high <= 0xFFFFFFFF:
            raise ValueError("MOV immediate requires a GPR and two 32-bit halves")
        words = (low & 0xFFFF, low >> 16, high & 0xFFFF, high >> 16)
        self.emit_u32(0xD2800000 | (words[0] << 5) | rd)
        for index in range(1, 4):
            if words[index]:
                self.emit_u32(0xF2800000 | (index << 21) | (words[index] << 5) | rd)

    def mov_imm(self, rd: int, value: int) -> None:
        if not isinstance(value, int) or not -(1 << 63) <= value < (1 << 64):
            raise ValueError("MOV immediate must fit a 64-bit bit pattern")
        self.mov_imm_parts(rd, value & 0xFFFFFFFF, (value >> 32) & 0xFFFFFFFF)

    def mov_reg(self, rd: int, rn: int) -> None:
        _reg(rd); _reg(rn)
        # MOV to/from SP is ADD-immediate, not the ORR alias with XZR.
        self.emit_u32((0x91000000 | (rn << 5) | rd) if 31 in (rd, rn)
                      else (0xAA0003E0 | (rn << 16) | rd))

    def _rrr(self, opcode: int, rd: int, rn: int, rm: int) -> None:
        self.emit_u32(opcode | (_reg(rm) << 16) | (_reg(rn) << 5) | _reg(rd))

    def add_reg(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x8B000000, rd, rn, rm)

    def sub_reg(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0xCB000000, rd, rn, rm)

    def and_reg(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x8A000000, rd, rn, rm)

    def orr_reg(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0xAA000000, rd, rn, rm)

    def eor_reg(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0xCA000000, rd, rn, rm)

    def mul(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9B007C00, rd, rn, rm)

    def sdiv(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9AC00C00, rd, rn, rm)

    def udiv(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9AC00800, rd, rn, rm)

    def msub(self, rd: int, rn: int, rm: int, ra: int) -> None:
        self._rrr(0x9B008000 | (_reg(ra) << 10), rd, rn, rm)

    def neg(self, rd: int, rn: int) -> None:
        self.sub_reg(rd, 31, rn)

    def lslv(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9AC02000, rd, rn, rm)

    def lsrv(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9AC02400, rd, rn, rm)

    def asrv(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9AC02800, rd, rn, rm)

    def _immediate(self, opcode: int, rd: int, rn: int, value: int) -> None:
        _reg(rd); _reg(rn)
        shift = 0
        if value > 4095 and value % 4096 == 0:
            value //= 4096
            shift = 1 << 22
        if not isinstance(value, int) or not 0 <= value <= 4095:
            raise ValueError("ADD/SUB immediate must be imm12 or imm12 << 12")
        self.emit_u32(opcode | shift | (value << 10) | (rn << 5) | rd)

    def add_imm(self, rd: int, rn: int, value: int) -> None:
        self._immediate(0x91000000, rd, rn, value)

    def sub_imm(self, rd: int, rn: int, value: int) -> None:
        self._immediate(0xD1000000, rd, rn, value)

    def _shift(self, opcode: int, rd: int, rn: int, count: int, left: bool) -> None:
        if not isinstance(count, int) or not 0 <= count < 64:
            raise ValueError("ARM64 shift must be in 0..63")
        immr, imms = ((-count) & 63, 63 - count) if left else (count, 63)
        self.emit_u32(opcode | (immr << 16) | (imms << 10) | (_reg(rn) << 5) | _reg(rd))

    def lsl_imm(self, rd: int, rn: int, count: int) -> None:
        self._shift(0xD3400000, rd, rn, count, True)

    def lsr_imm(self, rd: int, rn: int, count: int) -> None:
        self._shift(0xD3400000, rd, rn, count, False)

    def asr_imm(self, rd: int, rn: int, count: int) -> None:
        self._shift(0x93400000, rd, rn, count, False)

    def cmp_reg(self, rn: int, rm: int) -> None:
        self._rrr(0xEB000000, 31, rn, rm)

    def cmp_imm(self, rn: int, value: int) -> None:
        self._immediate(0xF1000000, 31, rn, value)

    def tst_reg(self, rn: int, rm: int) -> None:
        self._rrr(0xEA000000, 31, rn, rm)

    def cset(self, rd: int, condition: str) -> None:
        cond = _condition(condition)
        if cond >= 14:
            raise ValueError("CSET requires a conditional condition code")
        self.emit_u32(0x9A9F07E0 | ((cond ^ 1) << 12) | _reg(rd))

    def b(self, label: str) -> None:
        self._fix(0x14000000, "branch26", label)

    def jump(self, label: str, scratch: int = 16) -> None:
        """Layout-stable branch with ADRP reach; the scratch GPR may change.

        Reserve three words. Nearby targets become a single B followed by two
        unreachable NOPs; distant targets use ADRP/ADD/BR. Ordinary B retains
        its strict instruction semantics and never silently clobbers a GPR.
        """
        _reg(scratch)
        if scratch == 31:
            raise ValueError("jump scratch must be a GPR")
        self._fix(0x90000000 | scratch, "jump", label)
        self.nop()
        self.nop()

    def bl(self, label: str) -> None:
        self._fix(0x94000000, "branch26", label)

    def b_cond(self, condition: str, label: str) -> None:
        self._fix(0x54000000 | _condition(condition), "branch19", label)

    def cbz(self, rn: int, label: str) -> None:
        self._fix(0xB4000000 | _reg(rn), "branch19", label)

    def cbnz(self, rn: int, label: str) -> None:
        self._fix(0xB5000000 | _reg(rn), "branch19", label)

    def blr(self, rn: int) -> None:
        if rn == 31:
            raise ValueError("BLR cannot target register 31")
        self.emit_u32(0xD63F0000 | (_reg(rn) << 5))

    def br(self, rn: int) -> None:
        if rn == 31:
            raise ValueError("BR cannot target register 31")
        self.emit_u32(0xD61F0000 | (_reg(rn) << 5))

    def ret(self) -> None:
        self.emit_u32(0xD65F03C0)

    def nop(self) -> None:
        self.emit_u32(0xD503201F)

    def brk(self, immediate: int = 0) -> None:
        if not 0 <= immediate < 65536:
            raise ValueError("BRK immediate must fit 16 bits")
        self.emit_u32(0xD4200000 | (immediate << 5))

    def _memory(self, load: bool, rt: int, rn: int, offset: int, size: int) -> None:
        _reg(rt); _reg(rn)
        if size not in (1, 2, 4, 8):
            raise ValueError("ARM64 memory size must be 1, 2, 4 or 8")
        scale = {1: 0, 2: 1, 4: 2, 8: 3}[size]
        op = (scale << 30) | (0x00400000 if load else 0)
        if 0 <= offset <= 4095 * size and offset % size == 0:
            word = 0x39000000 | op | ((offset // size) << 10)
        elif -256 <= offset <= 255:
            word = 0x38000000 | op | ((offset & 511) << 12)
        else:
            raise ValueError("ARM64 memory offset does not fit scaled imm12 or signed imm9")
        self.emit_u32(word | (rn << 5) | rt)

    def ldr(self, rt: int, rn: int, offset: int = 0, size: int = 8) -> None:
        self._memory(True, rt, rn, offset, size)

    def str(self, rt: int, rn: int, offset: int = 0, size: int = 8) -> None:
        self._memory(False, rt, rn, offset, size)

    def _pair(self, opcode: int, rt: int, rt2: int, rn: int, offset: int) -> None:
        _reg(rt); _reg(rt2); _reg(rn)
        if offset % 8 or not -512 <= offset <= 504:
            raise ValueError("ARM64 pair offset must be a signed imm7 scaled by 8")
        if rn != 31 and rn in (rt, rt2):
            raise ValueError("ARM64 pair writeback base cannot overlap a data register")
        if rn == 31 and offset % 16:
            raise ValueError("ARM64 stack writeback must preserve 16-byte alignment")
        if opcode == 0xA8C00000 and rt == rt2:
            raise ValueError("LDP destinations must differ")
        self.emit_u32(opcode | (((offset // 8) & 127) << 15) | (rt2 << 10) | (rn << 5) | rt)

    def stp_pre(self, rt: int, rt2: int, rn: int, offset: int) -> None:
        self._pair(0xA9800000, rt, rt2, rn, offset)

    def ldp_post(self, rt: int, rt2: int, rn: int, offset: int) -> None:
        self._pair(0xA8C00000, rt, rt2, rn, offset)

    def address(self, rd: int, label: str, addend: int = 0) -> None:
        """ADRP+ADD a named address; valid across signed 21-bit 4-KiB pages."""
        _reg(rd)
        if rd == 31:
            raise ValueError("address destination must be a GPR")
        self._fix(0x90000000 | rd, "page21", label, addend)
        self._fix(0x91000000 | (rd << 5) | rd, "pageoff12", label, addend)

    def load_address(self, rd: int, label: str, addend: int = 0) -> None:
        """ADRP+LDR load an aligned pointer slot, e.g. a Mach-O GOT entry."""
        _reg(rd)
        if rd == 31:
            raise ValueError("pointer destination must be a GPR")
        self._fix(0x90000000 | rd, "page21", label, addend)
        self._fix(0xF9400000 | (rd << 5) | rd, "pageoff_load8", label, addend)

    def fmov_d_x(self, vd: int, rn: int) -> None:
        self.emit_u32(0x9E670000 | (_reg(rn) << 5) | _vreg(vd))

    def fmov_x_d(self, rd: int, vn: int) -> None:
        self.emit_u32(0x9E660000 | (_vreg(vn) << 5) | _reg(rd))

    def _frrr(self, opcode: int, vd: int, vn: int, vm: int) -> None:
        self.emit_u32(opcode | (_vreg(vm) << 16) | (_vreg(vn) << 5) | _vreg(vd))

    def fadd(self, vd: int, vn: int, vm: int) -> None:
        self._frrr(0x1E602800, vd, vn, vm)

    def fsub(self, vd: int, vn: int, vm: int) -> None:
        self._frrr(0x1E603800, vd, vn, vm)

    def fmul(self, vd: int, vn: int, vm: int) -> None:
        self._frrr(0x1E600800, vd, vn, vm)

    def fdiv(self, vd: int, vn: int, vm: int) -> None:
        self._frrr(0x1E601800, vd, vn, vm)

    def fcmp(self, vn: int, vm: int) -> None:
        self.emit_u32(0x1E602000 | (_vreg(vm) << 16) | (_vreg(vn) << 5))

    def scvtf(self, vd: int, rn: int) -> None:
        self.emit_u32(0x9E620000 | (_reg(rn) << 5) | _vreg(vd))

    def fcvtzs(self, rd: int, vn: int) -> None:
        self.emit_u32(0x9E780000 | (_vreg(vn) << 5) | _reg(rd))

    def adr(self, rd: int, label: str, addend: int = 0) -> None:
        if _reg(rd) == 31:
            raise ValueError("ADR destination must be a GPR")
        self._fix(0x10000000 | rd, "adr21", label, addend)

    def mrs_nzcv(self, rd: int) -> None:
        self.emit_u32(0xD53B4200 | _reg(rd))

    def msr_nzcv(self, rn: int) -> None:
        self.emit_u32(0xD51B4200 | _reg(rn))

    def alu_reg(self, rd: int, rn: int, rm: int, kind: str,
                width: int = 64, set_flags: bool = False) -> None:
        words = {"add": 0x8B000000, "sub": 0xCB000000, "and": 0x8A000000,
                 "orr": 0xAA000000, "eor": 0xCA000000}
        if kind not in words or width not in (32, 64):
            raise ValueError("invalid ARM64 arithmetic operation or width")
        word = words[kind]
        if set_flags:
            if kind not in ("add", "sub", "and"):
                raise ValueError("only ADD/SUB/AND have a flag-setting form")
            word |= 0x60000000 if kind == "and" else 0x20000000
        self._rrr(word & (0xFFFFFFFF if width == 64 else 0x7FFFFFFF), rd, rn, rm)

    def bitfield(self, rd: int, rn: int, lsb: int, count: int,
                 signed: bool = False, width: int = 64) -> None:
        if width not in (32, 64) or lsb < 0 or count <= 0 or lsb + count > width:
            raise ValueError("invalid ARM64 bitfield")
        word = (0x93400000 if signed else 0xD3400000) if width == 64 else (0x13000000 if signed else 0x53000000)
        self.emit_u32(word | (lsb << 16) | ((lsb + count - 1) << 10) | (_reg(rn) << 5) | _reg(rd))

    def csel(self, rd: int, rn: int, rm: int, condition: str, width: int = 64) -> None:
        if width not in (32, 64):
            raise ValueError("CSEL width must be 32 or 64")
        self._rrr((0x9A800000 if width == 64 else 0x1A800000) | (_condition(condition) << 12), rd, rn, rm)

    def umulh(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9BC07C00, rd, rn, rm)

    def smulh(self, rd: int, rn: int, rm: int) -> None:
        self._rrr(0x9B407C00, rd, rn, rm)

    def clz(self, rd: int, rn: int, width: int = 64) -> None:
        if width not in (32, 64):
            raise ValueError("CLZ width must be 32 or 64")
        self.emit_u32((0xDAC01000 if width == 64 else 0x5AC01000) | (_reg(rn) << 5) | _reg(rd))

    def rbit(self, rd: int, rn: int, width: int = 64) -> None:
        if width not in (32, 64):
            raise ValueError("RBIT width must be 32 or 64")
        self.emit_u32((0xDAC00000 if width == 64 else 0x5AC00000) | (_reg(rn) << 5) | _reg(rd))

    def _fp_memory(self, load: bool, vt: int, rn: int, offset: int, size: int) -> None:
        _vreg(vt); _reg(rn)
        words = {4: 0xBD000000, 8: 0xFD000000, 16: 0x3D800000}
        if size not in words:
            raise ValueError("FP memory size must be 4, 8 or 16")
        word = words[size] | (0x00400000 if load else 0)
        if offset >= 0 and offset % size == 0 and offset // size <= 4095:
            word |= (offset // size) << 10
        elif -256 <= offset <= 255:
            word = (word - 0x01000000) | ((offset & 511) << 12)
        else:
            raise ValueError("FP memory offset does not fit scaled imm12 or signed imm9")
        self.emit_u32(word | (rn << 5) | vt)

    def ldr_fp(self, vt: int, rn: int, offset: int = 0, size: int = 8) -> None:
        self._fp_memory(True, vt, rn, offset, size)

    def str_fp(self, vt: int, rn: int, offset: int = 0, size: int = 8) -> None:
        self._fp_memory(False, vt, rn, offset, size)

    def fmov(self, vd: int, vn: int, width: int = 64) -> None:
        if width not in (32, 64):
            raise ValueError("FMOV width must be 32 or 64")
        self.emit_u32((0x1E604000 if width == 64 else 0x1E204000) | (_vreg(vn) << 5) | _vreg(vd))

    def fmov_s_w(self, vd: int, rn: int) -> None:
        self.emit_u32(0x1E270000 | (_reg(rn) << 5) | _vreg(vd))

    def fmov_w_s(self, rd: int, vn: int) -> None:
        self.emit_u32(0x1E260000 | (_vreg(vn) << 5) | _reg(rd))

    def fcvt_s_d(self, vd: int, vn: int) -> None:
        self.emit_u32(0x1E624000 | (_vreg(vn) << 5) | _vreg(vd))

    def fcvt_d_s(self, vd: int, vn: int) -> None:
        self.emit_u32(0x1E22C000 | (_vreg(vn) << 5) | _vreg(vd))

    def fneg(self, vd: int, vn: int) -> None:
        self.emit_u32(0x1E614000 | (_vreg(vn) << 5) | _vreg(vd))

    def fabs(self, vd: int, vn: int) -> None:
        self.emit_u32(0x1E60C000 | (_vreg(vn) << 5) | _vreg(vd))

    def fsqrt(self, vd: int, vn: int) -> None:
        self.emit_u32(0x1E61C000 | (_vreg(vn) << 5) | _vreg(vd))

    def _atomic_load(self, opcode: int, rt: int, rn: int, size: int) -> None:
        if size not in (4, 8):
            raise ValueError("atomic width must be 4 or 8 bytes")
        self.emit_u32((opcode if size == 8 else opcode & 0xBFFFFFFF) | (_reg(rn) << 5) | _reg(rt))

    def ldar(self, rt: int, rn: int, size: int = 8) -> None:
        self._atomic_load(0xC8DFFC00, rt, rn, size)

    def stlr(self, rt: int, rn: int, size: int = 8) -> None:
        self._atomic_load(0xC89FFC00, rt, rn, size)

    def ldaxr(self, rt: int, rn: int, size: int = 8) -> None:
        self._atomic_load(0xC85FFC00, rt, rn, size)

    def stlxr(self, status: int, rt: int, rn: int, size: int = 8) -> None:
        _reg(status)
        if status != 31 and status in (rt, rn):
            raise ValueError("STLXR status cannot overlap data or base")
        self._atomic_load(0xC800FC00 | (status << 16), rt, rn, size)

    def dmb_ish(self) -> None:
        self.emit_u32(0xD5033BBF)

    def clrex(self) -> None:
        self.emit_u32(0xD5033F5F)

    def yield_hint(self) -> None:
        self.emit_u32(0xD503203F)

    def finish(self, base: int = 0, symbols: Mapping[str, int] | None = None) -> bytes:
        """Resolve into a copy. Invalid/unresolved references are hard errors."""
        if base < 0 or base % 4:
            raise ValueError("ARM64 code base must be nonnegative and word-aligned")
        external = symbols or {}
        collisions = self.labels.keys() & external.keys()
        if collisions:
            raise ValueError(f"ARM64 internal/external label collision: {sorted(collisions)[0]}")
        result = bytearray(self.buf)
        for patch in self.patches:
            if patch.label in self.labels:
                address = base + self.labels[patch.label] + patch.addend
            elif patch.label in external:
                address = external[patch.label] + patch.addend
            else:
                raise ValueError(f"unresolved ARM64 label: {patch.label}")
            if address < 0:
                raise ValueError("ARM64 fixup address must be nonnegative")
            pc = base + patch.offset
            word = struct.unpack_from("<I", result, patch.offset)[0]
            if patch.kind == "jump":
                distance = address - pc
                if distance % 4:
                    raise ValueError("ARM64 branch target must be word-aligned")
                if -(1 << 27) <= distance < (1 << 27):
                    word = 0x14000000 | ((distance // 4) & 0x3FFFFFF)
                else:
                    scratch = word & 31
                    pages = _signed((address >> 12) - (pc >> 12), 21, "ARM64 far jump ADRP displacement")
                    word |= ((pages & 3) << 29) | ((pages >> 2) << 5)
                    struct.pack_into("<II", result, patch.offset + 4,
                                     0x91000000 | ((address & 4095) << 10) | (scratch << 5) | scratch,
                                     0xD61F0000 | (scratch << 5))
            elif patch.kind in ("branch26", "branch19"):
                distance = address - pc
                if distance % 4:
                    raise ValueError("ARM64 branch target must be word-aligned")
                bits = 26 if patch.kind == "branch26" else 19
                encoded = _signed(distance // 4, bits, "ARM64 branch displacement")
                word |= encoded if bits == 26 else encoded << 5
            elif patch.kind == "adr21":
                distance = _signed(address - pc, 21, "ARM64 ADR displacement")
                word |= ((distance & 3) << 29) | ((distance >> 2) << 5)
            elif patch.kind == "page21":
                pages = _signed((address >> 12) - (pc >> 12), 21, "ARM64 ADRP displacement")
                word |= ((pages & 3) << 29) | ((pages >> 2) << 5)
            elif patch.kind == "pageoff12":
                word |= (address & 4095) << 10
            elif patch.kind == "pageoff_load8":
                if address % 8:
                    raise ValueError("ARM64 pointer slot must be 8-byte aligned")
                word |= ((address & 4095) >> 3) << 10
            else:
                raise ValueError(f"unknown ARM64 relocation: {patch.kind}")
            struct.pack_into("<I", result, patch.offset, word)
        return bytes(result)


A64 = Arm64
