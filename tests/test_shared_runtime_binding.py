"""Execute descriptor binding independently of DLL loading and language parsing."""
from __future__ import annotations

import ctypes as C
import mmap
import platform
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.asm import Asm
from mlc.data import DataBuilder, RDataBuilder
from mlc import shared_runtime as runtime
from mlc.tools import enc_void


class BindingImage:
    def __init__(self):
        cg = SimpleNamespace(asm=Asm(), data=DataBuilder(), rdata=RDataBuilder(),
                             heap_config={}, used_helpers=set(), native_host_helpers_emitted=False)
        runtime.emit_host_helpers(cg)
        cg.asm.mark('fn_make_error_const')
        cg.asm.mov_rax_imm64(0xBEEF)  # Distinct diagnostic result; no heap needed.
        cg.asm.ret()
        self.cg = cg
        self.rdata_base = (len(cg.asm.buf) + 7) & ~7
        self.data_base = (self.rdata_base + len(cg.rdata.data) + 7) & ~7
        payload = bytearray(self.data_base + len(cg.data.data))
        payload[:len(cg.asm.buf)] = cg.asm.buf
        payload[self.rdata_base:self.rdata_base + len(cg.rdata.data)] = cg.rdata.data
        payload[self.data_base:] = cg.data.data
        labels = dict(cg.asm.labels)
        labels.update({name: self.rdata_base + value[0] for name, value in cg.rdata.labels.items()})
        labels.update({name: self.data_base + value for name, value in cg.data.labels.items()})
        for offset, label, _kind in cg.asm.patches:
            struct.pack_into('<i', payload, offset, labels[label] - offset - 4)
        self.memory = mmap.mmap(-1, len(payload), prot=7)
        self.memory.write(payload)
        self.address = C.addressof(C.c_char.from_buffer(self.memory))
        self.root_head = C.c_uint64.from_address(self.address + labels[runtime.ROOTS_HEAD])
        self.bind_address = self.address + labels[runtime.BIND_LABEL]

    def close(self):
        self.memory.close()

    def bind(self, descriptor, host_table, crc=123, castagnoli=456):
        a = Asm()
        saved = ('rbx', 'rbp', 'rsi', 'rdi', 'r12', 'r13', 'r14', 'r15')
        for reg in saved:
            a.push_reg(reg)
        a.sub_rsp_imm8(40)
        for reg, value in zip(('rcx', 'rdx', 'r8', 'r9'),
                              (C.addressof(descriptor), C.addressof(host_table), crc, castagnoli)):
            a.mov_r64_imm64(reg, value)
        a.mov_rax_imm64(self.bind_address)
        a.call_rax()
        a.add_rsp_imm8(40)
        for reg in reversed(saved):
            a.pop_reg(reg)
        a.ret()
        code = a.finalize()
        with mmap.mmap(-1, len(code), prot=7) as shim:
            shim.write(code)
            entry = C.addressof(C.c_char.from_buffer(shim))
            return C.CFUNCTYPE(C.c_uint64)(entry)()


class BindingFixture:
    def __init__(self, missing=False):
        self.strings = [C.create_string_buffer(key) for key in
                        (b'r:fn_alloc', b't:struct:Counter', b'g:private', b'o:struct:Counter')]
        self.slots = (C.c_uint64 * 4)(11, 12, 13, 14)
        self.inputs = (C.c_uint64 * 10)()
        for index, key in enumerate(self.strings):
            self.inputs[index * 2] = C.addressof(key)
            self.inputs[index * 2 + 1] = C.addressof(self.slots) + index * 8
        self.host = (C.c_uint64 * 8)(C.addressof(self.strings[0]), 101,
                                   C.addressof(self.strings[1]), 202,
                                   0 if missing else C.addressof(self.strings[3]), 303, 0, 0)
        self.attached = C.c_uint64()
        self.state = C.c_uint64()
        self.roots = (C.c_uint64 * 3)(0, C.addressof(self.slots), 4)
        self.descriptor = (C.c_uint64 * 12)(runtime.MAGIC, 1, 0, 123, 456,
                                          C.addressof(self.inputs), C.addressof(self.host),
                                          C.addressof(self.roots), 1,
                                          C.addressof(self.attached), C.addressof(self.state), 0)


@unittest.skipUnless(sys.platform.startswith('linux') and platform.machine().lower() in ('x86_64', 'amd64'),
                     'native Linux x64 descriptor validation')
class TestSharedRuntimeBinding(unittest.TestCase):
    def setUp(self):
        self.image = BindingImage()

    def tearDown(self):
        self.image.close()

    def test_bind_updates_required_slots_and_preserves_private_defaults(self):
        fixture = BindingFixture()
        self.image.root_head.value = 9876
        self.assertEqual(enc_void(), self.image.bind(fixture.descriptor, fixture.host))
        self.assertEqual([101, 202, 13, 303], list(fixture.slots))
        self.assertEqual(C.addressof(fixture.host), fixture.attached.value)
        self.assertEqual(C.addressof(fixture.roots), self.image.root_head.value)
        self.assertEqual(9876, fixture.roots[0])

    def test_missing_required_symbol_is_transactional(self):
        fixture = BindingFixture(missing=True)
        self.assertEqual(0xBEEF, self.image.bind(fixture.descriptor, fixture.host))
        self.assertEqual([11, 12, 13, 14], list(fixture.slots))
        self.assertEqual(0, fixture.attached.value)
        self.assertEqual(0, self.image.root_head.value)

    def test_descriptor_contract_failures_do_not_publish_slots(self):
        for field, value in ((0, 0), (1, 2), (2, 1), (3, 124), (4, 457), (11, 1)):
            with self.subTest(field=field):
                fixture = BindingFixture()
                fixture.descriptor[field] = value
                self.assertEqual(0xBEEF, self.image.bind(fixture.descriptor, fixture.host))
                self.assertEqual([11, 12, 13, 14], list(fixture.slots))
                self.assertEqual(0, fixture.attached.value)

    def test_existing_private_runtime_is_not_rebound(self):
        fixture = BindingFixture()
        fixture.state.value = 2
        self.assertEqual(0xBEEF, self.image.bind(fixture.descriptor, fixture.host))
        self.assertEqual([11, 12, 13, 14], list(fixture.slots))

    def test_invalid_destination_is_rejected_before_any_write(self):
        fixture = BindingFixture()
        fixture.inputs[7] = 0
        self.assertEqual(0xBEEF, self.image.bind(fixture.descriptor, fixture.host))
        self.assertEqual([11, 12, 13, 14], list(fixture.slots))
        self.assertEqual(0, fixture.attached.value)

    def test_binding_is_idempotent_for_one_host_only(self):
        fixture = BindingFixture()
        self.assertEqual(enc_void(), self.image.bind(fixture.descriptor, fixture.host))
        self.assertEqual(enc_void(), self.image.bind(fixture.descriptor, fixture.host))
        self.assertEqual(0, fixture.roots[0])  # No accidental self-linked root list.
        other = (C.c_uint64 * len(fixture.host))(*fixture.host)
        self.assertEqual(0xBEEF, self.image.bind(fixture.descriptor, other))
        self.assertEqual(C.addressof(fixture.host), fixture.attached.value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
