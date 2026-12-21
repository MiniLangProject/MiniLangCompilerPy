"""Exercise shared-image relocation, loader imports, BSS and data protection."""

from __future__ import annotations

import ctypes
from pathlib import Path
import platform
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.elf import (DynamicImport, build_runtime_shared_elf64,
                     plan_shared_elf64, shared_dynamic_size)
from mlc.pe import build_base_relocations, build_exports


def writer_fixture():
    # value(): follow a relocated read-only pointer to writable data.
    # length(char*): tail-call strlen through a loader-populated import slot.
    text = bytearray(b'\x48\x8b\x05' + bytes(4) + b'\x48\x8b\x00\xc3\xff\x25' + bytes(4))
    exports = [('value', 0, 11), ('length', 11, 6)]
    imports = [DynamicImport('libc.so.6', 'strlen', 8)]
    rdata = bytes(8)
    data = struct.pack('<QQ', 123456789, 0)
    size = shared_dynamic_size('libwriter.so', exports, imports, 1)
    layout = plan_shared_elf64(len(text), len(rdata), len(data), size)
    struct.pack_into('<i', text, 3, layout.rdata_off - (layout.text_off + 7))
    struct.pack_into('<i', text, 13, layout.data_off + 8 - (layout.text_off + 17))
    relocations = [(layout.rdata_off, layout.data_off)]
    image = build_runtime_shared_elf64(bytes(text), rdata, data, 4096,
                                      'libwriter.so', exports, imports, relocations)
    return image, layout, exports


class SharedImageWriterTests(unittest.TestCase):
    def test_pe_relocation_page_grouping(self):
        expected = struct.pack('<IIHHIIHH', 0x1000, 12, 0xA000, 0xA008,
                               0x2000, 12, 0xA008, 0)
        self.assertEqual(build_base_relocations([0x2008, 0x1008, 0x1000, 0x1008]), expected)
        self.assertEqual(build_base_relocations([]), struct.pack('<IIHH', 0, 12, 0, 0))
        with self.assertRaises(ValueError):
            build_base_relocations([0x100000000])

    def test_relocations_cannot_modify_executable_code(self):
        with self.assertRaisesRegex(ValueError, 'initialized data'):
            build_runtime_shared_elf64(b'\xc3', bytes(8), bytes(8), 0,
                                      'bad.so', [('bad', 0, 1)], [], [(0x1000, 0x2000)])
        with self.assertRaisesRegex(ValueError, 'import slot'):
            build_runtime_shared_elf64(b'\xc3', b'', bytes(8), 0,
                                      'bad.so', [('bad', 0, 1)],
                                      [DynamicImport('libc.so.6', 'strlen', 8)], [])

    @unittest.skipUnless(sys.platform.startswith('linux') and platform.machine() == 'x86_64',
                         'requires the Linux x64 dynamic loader')
    def test_loader_rebases_independent_copies_and_protects_constants(self):
        image, layout, _ = writer_fixture()
        with tempfile.TemporaryDirectory() as directory:
            libraries = []
            bases = []
            for name in ('first.so', 'second.so'):
                path = Path(directory) / name
                path.write_bytes(image)
                library = ctypes.CDLL(str(path))
                libraries.append(library)
                library.value.restype = ctypes.c_int64
                self.assertEqual(library.value(), 123456789)
                library.length.argtypes = [ctypes.c_char_p]
                library.length.restype = ctypes.c_uint64
                self.assertEqual(library.length(b'MiniLang'), 8)
                base = ctypes.cast(library.value, ctypes.c_void_p).value - layout.text_off
                bases.append(base)
                pointer = ctypes.c_void_p.from_address(base + layout.rdata_off).value
                self.assertEqual(pointer, base + layout.data_off)
                for line in Path('/proc/self/maps').read_text().splitlines():
                    address_range, permissions, *_ = line.split()
                    begin, end = (int(value, 16) for value in address_range.split('-'))
                    if begin <= base + layout.rdata_off < end:
                        self.assertEqual(permissions[:3], 'r--')
                        break
                else:
                    self.fail('relocated constant data is missing from loader mappings')
            self.assertNotEqual(bases[0], bases[1])

    @unittest.skipUnless(sys.platform.startswith('linux') and platform.machine() == 'x86_64',
                         'requires the Linux x64 dynamic loader')
    def test_loader_initializer_and_zero_initialized_storage(self):
        # read(): load BSS; init(): add 37 to its loader-zeroed initial value.
        text = bytearray(b'\x8b\x05' + bytes(4) + b'\xc3\x83\x05' + bytes(4) + b'\x25\xc3')
        exports = [('read', 0, 7)]
        size = shared_dynamic_size('init.so', exports, [], 0, 7)
        layout = plan_shared_elf64(len(text), 0, 0, size)
        struct.pack_into('<i', text, 2, layout.bss_off - (layout.text_off + 6))
        struct.pack_into('<i', text, 9, layout.bss_off - (layout.text_off + 14))
        image = build_runtime_shared_elf64(bytes(text), b'', b'', 4,
                                          'init.so', exports, [], [], 7)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'init.so'
            path.write_bytes(image)
            library = ctypes.CDLL(str(path))
            library.read.restype = ctypes.c_uint32
            self.assertEqual(library.read(), 37)


if __name__ == '__main__':
    unittest.main()
