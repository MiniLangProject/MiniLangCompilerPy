#!/usr/bin/env python3
"""Address-slot encodings and live x64 state preservation for module imports."""

from __future__ import annotations

import ctypes
import json
import mmap
import os
import platform
import struct
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.asm import Asm


DATA_VECTORS = (
    ("mov_eax_rip_dword", "488b05f9ffffff8b00"),
    ("mov_rax_rip_qword", "488b05f9ffffff488b00"),
    ("mov_rdx_rip_qword", "488b15f9ffffff488b12"),
    ("mov_rip_dword_eax", "41524c8b15f7ffffff418902415a"),
    ("mov_rip_qword_rax", "41524c8b15f7ffffff498902415a"),
    ("mov_rip_qword_rdx", "41524c8b15f7ffffff498912415a"),
    ("mov_rip_qword_r11", "41524c8b15f7ffffff4d891a415a"),
    ("mov_rip_qword_r8", "41524c8b15f7ffffff4d8902415a"),
    ("mov_rip_qword_r9", "41524c8b15f7ffffff4d890a415a"),
)
LEA_REGS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


class TestSharedRuntimeAsm(unittest.TestCase):
    def test_data_slots_have_one_local_relocation(self):
        for method, expected in DATA_VECTORS:
            with self.subTest(method=method):
                a = Asm()
                a.shared_data_slots = {"remote": "slot", "slot": "must_not_recurse"}
                a.mark("slot")
                getattr(a, method)("remote")
                self.assertEqual(bytes.fromhex(expected), a.finalize())
                self.assertEqual([("slot", "rip32")], [(p[1], p[2]) for p in a.patches])

    def test_addresses_cover_all_registers_and_code_labels(self):
        for code in (False, True):
            for index, reg in enumerate(LEA_REGS):
                with self.subTest(code=code, reg=reg):
                    a = Asm()
                    slots = a.shared_call_slots if code else a.shared_data_slots
                    slots["remote"] = "slot"
                    a.mark("slot")
                    a.lea_r64_rip(reg, "remote")
                    expected = bytes((0x4C if index >= 8 else 0x48, 0x8B,
                                      ((index & 7) << 3) | 5)) + struct.pack("<i", -7)
                    self.assertEqual(expected, a.finalize())
            for reg in ("rax", "rdx", "r8", "r9", "r11"):
                a = Asm()
                slots = a.shared_call_slots if code else a.shared_data_slots
                slots["remote"] = "slot"
                a.mark("slot")
                getattr(a, "lea_" + reg + "_rip")("remote")
                generic = Asm()
                generic.shared_data_slots["remote"] = "slot"
                generic.mark("slot")
                generic.lea_r64_rip(reg, "remote")
                self.assertEqual(generic.finalize(), a.finalize())

    def test_calls_tailcalls_and_conditional_tailcalls(self):
        for method, args, expected in (
                ("call", ("remote",), "ff15faffffff"),
                ("jmp", ("remote",), "ff25faffffff"),
                ("jcc", ("ne", "remote"), "7406ff25f8ffffff"),
                ("jcc", ("e", "remote"), "7506ff25f8ffffff")):
            with self.subTest(method=method, args=args):
                a = Asm()
                a.shared_call_slots = {"remote": "slot", "slot": "must_not_recurse"}
                a.mark("slot")
                getattr(a, method)(*args)
                self.assertEqual(bytes.fromhex(expected), a.finalize())
        a = Asm()
        a.shared_call_slots["remote"] = "slot"
        a.mark("slot")
        hooks = []
        a._before_call = lambda: hooks.append("before")
        a._on_call_label = lambda label: hooks.append(label)
        a.call("remote")
        self.assertEqual(["before", "remote"], hooks)
        a.call_rip_qword("slot")
        self.assertEqual(["before", "remote", "before"], hooks)
        self.assertEqual(["slot", "slot"], [p[1] for p in a.patches])

    def test_thread_temporary_roots_keep_their_context_routing(self):
        for method, _expected in DATA_VECTORS[1:3] + DATA_VECTORS[4:]:
            normal, shared = Asm(), Asm()
            shared.shared_data_slots["gc_tmp3"] = "must_not_use_global_root"
            getattr(normal, method)("gc_tmp3")
            getattr(shared, method)("gc_tmp3")
            self.assertEqual(normal.finalize(), shared.finalize())
            self.assertEqual([], shared.patches)

    def test_empty_maps_preserve_existing_golden_vectors(self):
        golden = json.loads(Path(__file__).with_name("asm_opcodes_golden.json").read_text())
        affected = {method for method, _ in DATA_VECTORS}
        affected.update({"lea_r64_rip", "call", "jmp", "jcc", "call_rip_qword"})
        affected.update("lea_" + reg + "_rip" for reg in ("rax", "rdx", "r8", "r9", "r11"))
        checked = set()
        for vector in golden["vectors"]:
            if vector["name"] not in affected:
                continue
            a = Asm()
            a._peephole_enabled = False
            a.mark("L")
            getattr(a, vector["name"])(*vector["args"], **vector.get("kwargs", {}))
            self.assertEqual(vector["hex"], a.finalize().hex(), vector["name"])
            checked.add(vector["name"])
        self.assertGreaterEqual(len(checked), 18)

    def test_forward_relaxation_rebases_address_slot_fixups(self):
        a = Asm()
        a.shared_data_slots["remote"] = "slot"
        a.jcc("e", "done")
        a.mov_rax_rip_qword("remote")
        a.mark("done")
        a.mark("slot")
        self.assertEqual("740a488b0503000000488b00", a.finalize().hex())

    def test_listing_covers_every_redirected_instruction(self):
        a = Asm()
        a.enable_listing("unused.asm")
        a.shared_data_slots["remote"] = "slot"
        a.shared_call_slots["fn_remote"] = "code_slot"
        a.mov_rax_rip_qword("remote")
        a.mov_rip_qword_r11("remote")
        a.lea_r64_rip("r12", "fn_remote")
        a.call("fn_remote")
        a.jcc("b", "fn_remote")
        a.jmp("fn_remote")
        self.assertEqual(0, a._trace[0].start)
        self.assertEqual(a.pos, a._trace[-1].end)
        for previous, following in zip(a._trace, a._trace[1:]):
            self.assertEqual(previous.end, following.start)
        refs = {ref for entry in a._trace for ref in entry.refs}
        self.assertEqual({"slot", "code_slot"}, refs)

    @unittest.skipUnless(platform.machine().lower() in ("amd64", "x86_64")
                         and (os.name == "nt" or sys.platform.startswith("linux")),
                         "native Linux/Windows x64 state-preservation probe")
    def test_live_registers_flags_stack_and_host_memory(self):
        # Isolate a malformed instruction stream so a crash is a test failure.
        result = subprocess.run([sys.executable, __file__, "--native-probe"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("shared runtime machine-state probes passed", result.stdout)


def _native_probe():
    preserved = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")
    sentinels = {reg: 0x8765432100000000 + i * 0x11111111
                 for i, reg in enumerate(LEA_REGS) if reg != "rsp"}
    cases = [(name, ("remote",), "data") for name, _ in DATA_VECTORS]
    cases += [("lea_r64_rip", (reg, "remote"), "data") for reg in LEA_REGS if reg != "rsp"]
    cases += [("lea_r64_rip", (reg, "fn_remote"), "code") for reg in LEA_REGS if reg != "rsp"]
    cases += [("call", ("fn_remote",), "call"), ("jmp", ("fn_remote",), "jmp")]
    cases += [("jcc", (cc, "fn_remote"), "branch") for cc in ("e", "ne", "b", "ae")]
    for method, args, kind in cases:
        for equal in (False, True):
            outputs = (ctypes.c_uint64 * 20)()
            target = ctypes.c_uint64(0x1020304050607080)
            a = Asm()
            a.shared_data_slots["remote"] = "data_slot"
            a.shared_call_slots["fn_remote"] = "code_slot"

            def save_rax(index):
                a.emit(b"\x48\xa3" + struct.pack("<Q", ctypes.addressof(outputs) + index * 8))

            def save_reg(reg, index):
                if reg == "rax":
                    save_rax(index)
                else:
                    a.push_reg("rax")
                    if reg == "rsp":
                        a.lea_r64_membase_disp("rax", "rsp", 8)
                    else:
                        a.mov_r64_r64("rax", reg)
                    save_rax(index)
                    a.pop_reg("rax")

            def save_flags(index):
                a.push_reg("rax")
                a.emit(b"\x9c")  # PUSHFQ; MOV/PUSH/POP leave the status flags unchanged.
                a.pop_reg("rax")
                save_rax(index)
                a.pop_reg("rax")

            for reg in preserved:
                a.push_reg(reg)
            a.sub_rsp_imm8(40)  # Win64 shadow space and call alignment on both platforms.
            for reg, value in sentinels.items():
                a.mov_r64_imm64(reg, value)
            a.cmp_r64_r64("rax", "rax" if equal else "rcx")
            save_flags(16)
            save_reg("rsp", 18)
            getattr(a, method)(*args)
            a.mark("resume")
            save_flags(17)
            for index, reg in enumerate(LEA_REGS):
                save_reg(reg, index)
            a.add_rsp_imm8(40)
            for reg in reversed(preserved):
                a.pop_reg(reg)
            a.mov_rax_imm64(0)
            a.ret()
            a.mark("callee")
            a.push_reg("rax")
            a.mov_rax_imm64(1)
            save_rax(19)
            a.pop_reg("rax")
            if kind in ("jmp", "branch"):
                a.jmp("resume")
            else:
                a.ret()
            a.mark("data_slot")
            a.emit64(ctypes.addressof(target))
            a.mark("code_slot")
            a.emit64(0)
            code = bytearray(a.finalize())

            if os.name == "nt":
                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.VirtualAlloc.restype = ctypes.c_void_p
                kernel.VirtualAlloc.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32)
                address = kernel.VirtualAlloc(None, len(code), 0x3000, 0x40)
                if not address:
                    raise OSError(ctypes.get_last_error(), "VirtualAlloc")
                memory = None
            else:
                memory = mmap.mmap(-1, len(code), prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
                address = ctypes.addressof(ctypes.c_ubyte.from_buffer(memory))
            try:
                struct.pack_into("<Q", code, a.labels["code_slot"], address + a.labels["callee"])
                ctypes.memmove(address, bytes(code), len(code))
                ctypes.CFUNCTYPE(ctypes.c_uint64)(address)()
                expected = dict(sentinels)
                if method.startswith("mov_") and not method.startswith("mov_rip"):
                    reg = "rdx" if method == "mov_rdx_rip_qword" else "rax"
                    expected[reg] = target.value & (0xFFFFFFFF if "dword" in method else 0xFFFFFFFFFFFFFFFF)
                elif method == "lea_r64_rip":
                    expected[args[0]] = ctypes.addressof(target) if kind == "data" else address + a.labels["callee"]
                elif method.startswith("mov_rip"):
                    src = method.rsplit("_", 1)[1]
                    value = sentinels["rax" if src == "eax" else src]
                    if src == "eax":
                        value = 0x1020304000000000 | (value & 0xFFFFFFFF)
                    assert target.value == value, (method, "host memory", hex(target.value), hex(value))
                for index, reg in enumerate(LEA_REGS):
                    value = outputs[18] if reg == "rsp" else expected[reg]
                    assert outputs[index] == value, (method, args, reg, hex(outputs[index]), hex(value))
                assert outputs[16] == outputs[17], (method, "flags", outputs[16], outputs[17])
                if kind in ("call", "jmp"):
                    assert outputs[19] == 1, (method, "callee was not reached")
                elif kind == "branch":
                    taken = equal if args[0] in ("e", "ae") else not equal
                    assert outputs[19] == int(taken), (args, equal, "conditional transfer")
            finally:
                if memory is not None:
                    memory.close()
                else:
                    kernel.VirtualFree.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32)
                    kernel.VirtualFree(address, 0, 0x8000)
    print("shared runtime machine-state probes passed")


if __name__ == "__main__":
    if "--native-probe" in sys.argv:
        _native_probe()
    else:
        unittest.main(verbosity=2)
