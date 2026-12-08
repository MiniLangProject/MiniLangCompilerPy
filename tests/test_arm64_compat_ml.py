"""Cross-compiler native lowering and managed call/root metadata contract.

The companion MiniLang probe executes on a supported build host. Optional
Unicorn tests in test_arm64_compat.py independently check machine semantics.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.arm64_compat import Arm64Compat


def probe():
    a = Arm64Compat()
    a.mark("entry")
    a.mov_r64_imm64("rax", -7)
    a.mov_r32_imm32("r11d", 0xFFFFFFFF)
    a.mov_r64_imm64("r10", 0xFEDCBA9889ABCDEF)
    a.mov_r64_imm64("rdx", (1152921504606846975 << 3) | 1)
    a.mov_r64_r64("rsp", "rbp")
    a.push_reg("rax")
    a.pop_reg("r8")
    a.add_r64_r64("r8", "rax")
    a.sub_r32_imm("r11d", 3)
    a.cmp_r64_imm("rax", -1)
    a.setcc_r8("al", "be")
    a.mov_membase_disp_r64("rbp", -16, "r8")
    a.mov_r64_membase_disp("rdx", "rbp", -16)
    a.mov_r64_mem_bis("r9", "rbp", "rcx", 8, 24)
    a.mov_rax_rip_qword("gc_tmp0")
    a.lea_r64_rip("r11", "data")
    a.jcc("np", "done")
    a.shl_r64_imm8("r8", 3)
    a.sar_r64_cl("r9")
    a.imul_r64_r64_imm("rax", "r8", -17)
    a.imul_r64_r64_imm("rax", "r8", 0)
    a.lea_r64_mem_bis("rdx", "r8", 0, 2, 4)
    a.mul_r64("r8")
    a.cqo()
    a.idiv_r64("r9")
    a.movq_xmm_r64("xmm0", "rax")
    a.cvtsi2sd_xmm_r64("xmm1", "rdx")
    a.addsd_xmm_xmm("xmm0", "xmm1")
    a.ucomisd_xmm_xmm("xmm0", "xmm1")
    a.cvttsd2si_r64_xmm("rax", "xmm0")
    a.cvtsd2ss_xmm_xmm("xmm2", "xmm0")
    a.cvtss2sd_xmm_xmm("xmm3", "xmm2")
    a.roundsd_xmm_xmm_imm8("xmm4", "xmm3", 3)
    a.movdqu_xmm_membase_disp("xmm5", "rbp", -48)
    a.pcmpeqb_xmm_xmm("xmm4", "xmm5")
    a.pmovmskb_r32_xmm("eax", "xmm4")
    a.pclmulqdq_xmm_xmm_imm8("xmm4", "xmm5", 17)
    a.crc32_r32_membase_disp8("eax", "rbp", -3)
    a.lock_cmpxchg_membase_disp_r64("rbp", -8, "r8")
    a.rep_movsq()
    a.emit([0x9C])
    a.emit([0x9D])
    a.emit([0xF3, 0x90])
    a.emit([0xF0, 0x48, 0xFF, 0])
    a.lea_rax_rip("fn_helper")
    a.call_rax()
    dirty = [True]
    def spill():
        if dirty[0]:
            a.mov_membase_disp_r64("rsp", 32, "r8")
            dirty[0] = False
    a._before_call = spill
    a.call("fn_helper")
    a.call_rip_qword("elfiat_runtime_write")
    a.mark("done")
    a.ret()
    a.mark("fn_helper")
    a.ret()
    a.mark("__darwin_write")
    a.ret()
    assert not dirty[0]
    return a.finish(0x100004000, {"data": 0x100123456})


class ManagedAdapterParity(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("MINILANG_ARM64_COMPAT_PROBE"), "set MINILANG_ARM64_COMPAT_PROBE")
    def test_minilang_native_bytes_and_metadata(self):
        completed = subprocess.run([os.environ["MINILANG_ARM64_COMPAT_PROBE"]], capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(completed.stdout.strip(), probe().hex())


if __name__ == "__main__":
    unittest.main()
