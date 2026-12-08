"""Self-hosted parity for typed Darwin C ABI planning and complete bridges."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.arm64_compat import Arm64Compat
from mlc.darwin_abi import iat_label, signature_key
from mlc.darwin_runtime import argument_plan, emit_c_bridge


PARAMS = ["i32", "u32", "bool", "i64", "u64", "ptr", "pointer", "i32", "u32", "bool", "double", "double"]


def probe_output():
    sig = {"params": PARAMS, "ret_ty": "double", "variadic_fixed": 2}
    out_sig = {"params": [{"ty": "double", "out": True}], "ret_ty": "void", "variadic_fixed": -1}
    lines = [iat_label("/usr/lib/libSystem.B.dylib", "symbol__ä", sig), signature_key(out_sig)]
    plan, outgoing = argument_plan(PARAMS)
    lines.extend(f"{source[0]}:{source[1]}/{dest[0]}:{dest[1]}" for source, dest, *_ in plan)
    lines.append(str(outgoing))
    cg = SimpleNamespace(asm=Arm64Compat())
    emit_c_bridge(cg, "bridge_fixed", "probe", PARAMS, "i32")
    emit_c_bridge(cg, "bridge_variadic", "probe", PARAMS, "double", variadic_fixed=2)
    emit_c_bridge(cg, "bridge_errno", "probe", ["ptr"], "i64", errno_result=True)
    emit_c_bridge(cg, "bridge_errno_i32", "probe", [], "i32", errno_result=True)
    emit_c_bridge(cg, "bridge_errno_u32", "probe", [], "u32", errno_result=True)
    narrow = ["i8", "u8", "i16", "u16", "i32", "u32", "i8", "u8", "i16", "u16", "f32", "double", "f32", "f32", "f32", "f32", "f32", "f32", "f32"]
    emit_c_bridge(cg, "bridge_narrow", "probe", narrow, "f32")
    emit_c_bridge(cg, "bridge_promoted", "probe", narrow, "i8", variadic_fixed=3)
    lines.append(cg.asm.finish(0x100004000, {"__darwin_got_probe": 0x100100000, "__darwin_got___error": 0x100100008}).hex())
    return "\n".join(lines) + "\n"


class DarwinMLParity(unittest.TestCase):
    def test_apple_natural_stack_widths(self):
        plan, outgoing = argument_plan(PARAMS)
        self.assertEqual([item[1] for item in plan], [
            ("reg", 0), ("reg", 1), ("reg", 2), ("reg", 3), ("reg", 4), ("reg", 5),
            ("reg", 6), ("reg", 7), ("stack", 0), ("stack", 4), ("fp", 0), ("fp", 1)])
        self.assertEqual(outgoing, 16)
        varargs, outgoing = argument_plan(PARAMS, 2)
        self.assertEqual([item[1] for item in varargs[2:]], [("stack", 8 * i) for i in range(10)])
        self.assertEqual(outgoing, 80)

    def test_float32_and_narrow_stack_widths(self):
        params = ["i64"] * 8 + ["i8", "u16", "u8", "i32"] + ["double"] * 8 + ["f32", "double"]
        plan, outgoing = argument_plan(params)
        self.assertEqual([item[1] for item in plan[8:12]], [("stack", 0), ("stack", 2), ("stack", 4), ("stack", 8)])
        self.assertEqual([item[1] for item in plan[-2:]], [("stack", 12), ("stack", 16)])
        self.assertEqual(outgoing, 32)
        self.assertEqual(signature_key({"params": ["i8", "u8", "i16", "u16", "f32"], "ret_ty": "f32", "variadic_fixed": -1}), "p5_s1_u1_s2_u2_f4_rf4_v0")

    @unittest.skipUnless(importlib.util.find_spec("unicorn"), "requires optional test-only Unicorn")
    def test_errno_accepts_zero_extended_c_int_minus_one(self):
        # A C callee defines W0 for int, with zeroed or otherwise unspecified
        # upper bits. Exercise actual A64, independently of the layout planner.
        import unicorn
        from unicorn import arm64_const as arm
        code, data, stack, stub = 0x100000, 0x200000, 0x300000, 0x400000
        for result_type in ("i32", "u32"):
            for native_result in (0xFFFFFFFF, 13):
                with self.subTest(result_type=result_type, native_result=native_result):
                    cg = SimpleNamespace(asm=Arm64Compat())
                    cg.asm.call("bridge")
                    cg.asm.jmp("done")
                    emit_c_bridge(cg, "bridge", "probe", [], result_type, errno_result=True)
                    cg.asm.mark("done")
                    end = code + cg.asm.native.size
                    cg.asm.native.nop()
                    raw = cg.asm.finish(code, {"__darwin_got_probe": data, "__darwin_got___error": data + 8})
                    machine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
                    machine.mem_map(code, 0x10000)
                    machine.mem_write(code, raw)
                    machine.mem_map(data, 4096)
                    machine.mem_write(data, struct.pack("<QQI", stub, stub + 16, 9))
                    machine.mem_map(stack, 0x20000)
                    machine.mem_map(stub, 4096)
                    machine.mem_write(stub, struct.pack("<I", 0xD65F03C0))
                    machine.mem_write(stub + 16, struct.pack("<I", 0xD65F03C0))
                    machine.reg_write(arm.UC_ARM64_REG_X4, stack + 0x10000)
                    machine.reg_write(arm.UC_ARM64_REG_SP, stack + 0x10000)
                    calls = []
                    def native(uc, address, size, user_data):
                        if address == stub:
                            self.assertEqual(uc.reg_read(arm.UC_ARM64_REG_SP) % 16, 0)
                            uc.reg_write(arm.UC_ARM64_REG_W0, native_result)
                        elif address == stub + 16:
                            calls.append("errno")
                            uc.reg_write(arm.UC_ARM64_REG_X0, data + 16)
                    machine.hook_add(unicorn.UC_HOOK_CODE, native)
                    machine.emu_start(code, end, count=10000)
                    self.assertEqual(machine.reg_read(arm.UC_ARM64_REG_PC), end)
                    self.assertEqual(machine.reg_read(arm.UC_ARM64_REG_X0), (1 << 64) - 9 if native_result == 0xFFFFFFFF else 13)
                    self.assertEqual(calls, ["errno"] if native_result == 0xFFFFFFFF else [])

    @unittest.skipUnless(os.environ.get("MINILANG_DARWIN_BRIDGE_PROBE"), "set MINILANG_DARWIN_BRIDGE_PROBE")
    def test_selfhost_bridge_bytes_and_signatures(self):
        result = subprocess.run([os.environ["MINILANG_DARWIN_BRIDGE_PROBE"]], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, probe_output())


if __name__ == "__main__":
    unittest.main()
