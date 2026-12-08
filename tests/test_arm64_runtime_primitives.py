"""Independent A64 words for the managed runtime's FP/atomic/flags primitives."""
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
    a = Arm64()
    a.alu_reg(0, 1, 2, "add", 32, True)
    a.alu_reg(0, 1, 2, "sub", 64, True)
    a.alu_reg(0, 1, 2, "and", 32, True)
    a.bitfield(3, 4, 0, 8, True)
    a.csel(5, 6, 7, "ne")
    a.umulh(8, 9, 10)
    a.smulh(11, 12, 13)
    a.clz(0, 1)
    a.rbit(2, 3, 32)
    a.mrs_nzcv(16)
    a.msr_nzcv(17)
    a.ldr_fp(0, 31, 16, 8)
    a.str_fp(1, 31, 32, 16)
    a.ldr_fp(2, 29, -8, 4)
    a.fmov(2, 3)
    a.fmov(4, 5, 32)
    a.fmov_s_w(6, 7)
    a.fmov_w_s(8, 9)
    a.fcvt_s_d(10, 11)
    a.fcvt_d_s(12, 13)
    a.fneg(14, 15)
    a.fabs(16, 17)
    a.fsqrt(18, 19)
    a.ldar(0, 1)
    a.stlr(2, 3, 4)
    a.ldaxr(4, 5)
    a.stlxr(6, 7, 8)
    a.dmb_ish()
    a.clrex()
    a.yield_hint()
    return a.finish()


def jump_probe() -> bytes:
    a = Arm64()
    a.jump("near")
    a.mark("near")
    a.jump("forward")
    a.jump("backward")
    return a.finish(0x100000000, {"forward": 0x120000124, "backward": 0xE0000124})


class RuntimePrimitiveTests(unittest.TestCase):
    def test_instruction_words(self):
        self.assertEqual(list(struct.unpack("<30I", probe())), [
            0x2B020020, 0xEB020020, 0x6A020020, 0x93401C83, 0x9A8710C5,
            0x9BCA7D28, 0x9B4D7D8B, 0xDAC01020, 0x5AC00062, 0xD53B4210,
            0xD51B4211, 0xFD400BE0, 0x3D800BE1, 0xBC5F83A2, 0x1E604062,
            0x1E2040A4, 0x1E2700E6, 0x1E260128, 0x1E62416A, 0x1E22C1AC,
            0x1E6141EE, 0x1E60C230, 0x1E61C272, 0xC8DFFC20, 0x889FFC62,
            0xC85FFCA4, 0xC806FD07, 0xD5033BBF, 0xD5033F5F, 0xD503203F,
        ])

    def test_adr_byte_displacement_and_limits(self):
        a = Arm64(); a.adr(0, "next"); a.mark("next")
        self.assertEqual(a.finish(), bytes.fromhex("20000010"))
        for delta in (-1048576, -1, 1048575):
            a = Arm64(); a.adr(0, "external")
            a.finish(0x200000, {"external": 0x200000 + delta})
        for delta in (-1048577, 1048576):
            a = Arm64(); a.adr(0, "external")
            with self.assertRaises(ValueError):
                a.finish(0x200000, {"external": 0x200000 + delta})

    def test_invalid_operands(self):
        for action in (lambda a: a.alu_reg(0, 1, 2, "orr", 64, True),
                       lambda a: a.bitfield(0, 1, 63, 2),
                       lambda a: a.ldr_fp(0, 1, 65536),
                       lambda a: a.ldr_fp(32, 1),
                       lambda a: a.ldar(18, 1),
                       lambda a: a.ldar(0, 1, 2),
                       lambda a: a.stlxr(0, 0, 1)):
            with self.assertRaises(ValueError):
                action(Arm64())

    def test_layout_stable_far_jumps(self):
        self.assertEqual(struct.unpack("<9I", jump_probe()), (
            0x14000003, 0xD503201F, 0xD503201F,
            0x90100010, 0x91049210, 0xD61F0200,
            0x90F00010, 0x91049210, 0xD61F0200))
        for delta, first in ((-134217728, 0x16000000), (134217724, 0x15FFFFFF)):
            a = Arm64(); a.jump("target")
            raw = a.finish(0x100000000, {"target": 0x100000000 + delta})
            self.assertEqual(struct.unpack("<3I", raw), (first, 0xD503201F, 0xD503201F))
        for address in (0, 0x1FFFFF000):
            a = Arm64(); a.jump("target")
            self.assertEqual(len(a.finish(0x100000000, {"target": address})), 12)
        for address in (0x200000000, 0x100000001):
            a = Arm64(); a.jump("target")
            with self.assertRaises(ValueError):
                a.finish(0x100000000, {"target": address})

    @unittest.skipUnless(os.environ.get("MINILANG_ARM64_RUNTIME_PROBE"), "set MINILANG_ARM64_RUNTIME_PROBE")
    def test_minilang_byte_parity(self):
        output = subprocess.check_output([os.environ["MINILANG_ARM64_RUNTIME_PROBE"]], text=True, timeout=10)
        self.assertEqual(output.strip(), probe().hex() + "\n" + jump_probe().hex())


if __name__ == "__main__":
    unittest.main()
