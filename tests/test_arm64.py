"""Independent opcode vectors, relocation limits and optional ML parity."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.arm64 import Arm64


def probe() -> bytes:
    """Keep this sequence paired with MiniLangCompilerML/tests/arm64_probe.ml."""
    a = Arm64()
    a.mark("entry")
    a.stp_pre(29, 30, 31, -16)
    a.mov_reg(29, 31)
    a.sub_imm(31, 31, 32)
    a.mov_imm(0, 42)
    a.mov_imm(1, -7)
    a.mov_imm_parts(2, 0x89ABCDEF, 0xFEDCBA98)
    a.mov_reg(3, 0)
    a.add_reg(4, 0, 3)
    a.sub_reg(5, 4, 0)
    a.add_imm(6, 5, 4096)
    a.and_reg(7, 5, 4)
    a.orr_reg(8, 7, 1)
    a.eor_reg(9, 8, 2)
    a.mul(10, 4, 5)
    a.sdiv(11, 10, 4)
    a.udiv(12, 10, 4)
    a.msub(13, 11, 4, 10)
    a.neg(14, 1)
    a.lslv(15, 5, 3)
    a.lsrv(16, 5, 3)
    a.asrv(17, 1, 3)
    a.lsl_imm(19, 0, 3)
    a.lsr_imm(20, 2, 63)
    a.asr_imm(21, 1, 63)
    a.cmp_reg(0, 1)
    a.cmp_imm(0, 42)
    a.tst_reg(0, 1)
    a.cset(22, "eq")
    a.str(0, 31, 8, 8)
    a.ldr(23, 31, 8, 8)
    a.str(0, 29, -7, 1)
    a.ldr(24, 29, -7, 1)
    a.ldr(25, 29, 2, 2)
    a.str(0, 29, 4, 4)
    a.b_cond("eq", "done")
    a.cbz(0, "done")
    a.cbnz(1, "entry")
    a.bl("callee")
    a.b("done")
    a.mark("callee")
    a.address(0, "string")
    a.load_address(16, "got")
    a.blr(16)
    a.fmov_d_x(0, 0)
    a.fmov_x_d(0, 0)
    a.fadd(0, 1, 2)
    a.fsub(3, 4, 5)
    a.fmul(6, 7, 8)
    a.fdiv(9, 10, 11)
    a.fcmp(0, 1)
    a.scvtf(2, 3)
    a.fcvtzs(4, 5)
    a.ret()
    a.mark("done")
    a.add_imm(31, 31, 32)
    a.ldp_post(29, 30, 31, 16)
    a.ret()
    return a.finish(0x100004000, {"string": 0x100003FED, "got": 0x100010018})


class Arm64Tests(unittest.TestCase):
    def test_known_instruction_words(self) -> None:
        # A64 instruction words from Arm's instruction bitfields; fixed golden
        # values independently exercise each operand position and SP handling.
        a = Arm64()
        a.stp_pre(29, 30, 31, -16)
        a.mov_reg(29, 31)
        a.mov_imm(0, 42)
        a.add_reg(0, 1, 2)
        a.sdiv(0, 1, 2)
        a.msub(0, 1, 2, 3)
        a.ldr(0, 31, 8)
        a.str(0, 31, -8)
        a.cmp_imm(0, 42)
        a.cset(0, "eq")
        a.ldp_post(29, 30, 31, 16)
        a.ret()
        self.assertEqual(list(struct.unpack("<12I", a.finish())), [
            0xA9BF7BFD, 0x910003FD, 0xD2800540, 0x8B020020,
            0x9AC20C20, 0x9B028C20, 0xF94007E0, 0xF81F83E0,
            0xF100A81F, 0x9A9F17E0, 0xA8C17BFD, 0xD65F03C0,
        ])

    def test_fixups_forward_backward_and_repeat_resolution(self) -> None:
        a = Arm64()
        a.mark("start")
        a.b("end")
        a.b_cond("ne", "start")
        a.mark("end")
        a.bl("start")
        want = struct.pack("<III", 0x14000002, 0x54FFFFE1, 0x97FFFFFE)
        template = bytes(a.buf)
        self.assertEqual(a.finish(), want)
        self.assertEqual(a.finish(0x100004000), want)
        self.assertEqual(bytes(a.buf), template)

    def test_adrp_uses_instruction_pages_and_handles_negative_distance(self) -> None:
        a = Arm64()
        a.address(0, "before")
        a.load_address(16, "slot")
        # ADRP -1 architectural page, ADD #0xfed; ADRP +12 pages, LDR #24.
        want = [0xF0FFFFE0, 0x913FB400, 0x90000070, 0xF9400E10]
        got = a.finish(0x100004000, {"before": 0x100003FED, "slot": 0x100010018})
        self.assertEqual(list(struct.unpack("<4I", got)), want)

    def test_branch_signed_boundaries(self) -> None:
        for cond, bits in [(False, 26), (True, 19)]:
            for displacement in [-(1 << (bits - 1)) * 4, ((1 << (bits - 1)) - 1) * 4]:
                a = Arm64()
                if cond:
                    a.b_cond("ne", "target")
                else:
                    a.b("target")
                base = 0x200000000
                a.finish(base, {"target": base + displacement})
            for displacement in [-(1 << (bits - 1)) * 4 - 4, (1 << (bits - 1)) * 4, 1]:
                a = Arm64()
                if cond:
                    a.b_cond("ne", "target")
                else:
                    a.b("target")
                with self.assertRaises(ValueError):
                    a.finish(0x200000000, {"target": 0x200000000 + displacement})

    def test_page_boundaries_and_pointer_alignment(self) -> None:
        for delta in [-(1 << 20), (1 << 20) - 1]:
            a = Arm64(); a.address(0, "target")
            a.finish(0x200000000, {"target": 0x200000000 + delta * 4096})
        for delta in [-(1 << 20) - 1, 1 << 20]:
            a = Arm64(); a.address(0, "target")
            with self.assertRaises(ValueError):
                a.finish(0x200000000, {"target": 0x200000000 + delta * 4096})
        a = Arm64(); a.load_address(0, "target")
        with self.assertRaisesRegex(ValueError, "8-byte"):
            a.finish(0, {"target": 3})

    def test_bad_operands_and_labels(self) -> None:
        cases = [lambda a: a.mov_imm(18, 1), lambda a: a.mov_reg(32, 0),
                 lambda a: a.add_imm(0, 0, 4097), lambda a: a.lsl_imm(0, 0, 64),
                 lambda a: a.ldr(0, 0, 32768), lambda a: a.str(0, 0, -257),
                 lambda a: a.stp_pre(0, 1, 31, -8),
                 lambda a: a.ldp_post(0, 1, 0, 16), lambda a: a.cset(0, "al")]
        for case in cases:
            with self.assertRaises(ValueError):
                case(Arm64())
        a = Arm64(); a.mark("label")
        with self.assertRaises(ValueError):
            a.mark("label")
        with self.assertRaises(ValueError):
            a.finish(0, {"label": 4})
        a = Arm64(); a.b("missing")
        with self.assertRaisesRegex(ValueError, "unresolved"):
            a.finish()

    @unittest.skipUnless(os.environ.get("MINILANG_ARM64_ML_PROBE"), "set MINILANG_ARM64_ML_PROBE to a built ML probe")
    def test_selfhosted_emitter_parity(self) -> None:
        actual = subprocess.check_output([os.environ["MINILANG_ARM64_ML_PROBE"]], text=True).strip()
        self.assertEqual(actual, probe().hex())


if __name__ == "__main__":
    unittest.main()
