"""Bounds and codec checks for the built-in executable packer."""

import random
import struct
import tempfile
import unittest
from pathlib import Path

from mlc import native_packing as packing
from mlc import packing as cli
from mlc.elf import (build_runtime_shared_elf64, build_shared_elf64,
                     plan_shared_elf64, shared_dynamic_size)


def _program_headers(image):
    offset = struct.unpack_from('<Q', image, 32)[0]
    count = struct.unpack_from('<H', image, 56)[0]
    return [struct.unpack_from('<IIQQQQQQ', image, offset + index * 56)
            for index in range(count)]


def _dynamic_entries(image):
    for row in _program_headers(image):
        if row[0] != 2:
            continue
        return [struct.unpack_from('<qQ', image, row[2] + index * 16)
                for index in range(row[5] // 16)]
    raise AssertionError('missing PT_DYNAMIC')


def _shared_fixture(text_size=160000):
    text = b'\x55\x48\x89\xe5\x5d\xc3' * (text_size // 6)
    return text, build_shared_elf64(text, 'fixture.so', [('value', 0, len(text))])


class NativePackingCodecTests(unittest.TestCase):
    def test_lz4_roundtrip(self):
        random_bytes = random.Random(1764).randbytes(8192)
        for source in (b'', b'a', b'hello world', b'a' * 4096,
                       bytes(range(256)) * 4, random_bytes,
                       b'abc123' * 20000):
            encoded = packing.lz4_encode(source)
            self.assertEqual(packing.lz4_decode(encoded, len(source)), source)

    def test_lz4_corruption_and_bounds(self):
        for block, size in ((b'', 0), (b'\xf0', 0), (b'\x10', 1),
                            (b'\x00\x00\x00', 4), (b'\x00\x01\x00', 4),
                            (b'\x10a', 2)):
            with self.subTest(block=block, size=size):
                with self.assertRaises(packing.NativePackingError):
                    packing.lz4_decode(block, size)

    def test_reject_non_compiler_image(self):
        with self.assertRaises(packing.NativePackingError):
            packing.pack_image(b'MZ random bytes')
        with self.assertRaises(packing.NativePackingError):
            packing.unpack_image(b'MZ random bytes')


class NativePackingSharedObjectTests(unittest.TestCase):
    def test_shared_object_roundtrip_and_layout(self):
        text, image = _shared_fixture()
        packed = packing.pack_image(image)
        self.assertLess(len(packed), len(image))
        self.assertEqual(packing.unpack_image(packed), image)
        self.assertEqual(struct.unpack_from('<Q', packed, 40)[0], 0)  # No on-disk sections.
        self.assertEqual(struct.unpack_from('<HHH', packed, 58), (0, 0, 0))
        headers = _program_headers(packed)
        hole = [row for row in headers if row[0] == 1 and row[2] == 0x1000
                and row[3] == 0x1000]
        self.assertEqual([row[5] for row in hole], [0])
        stub = [row for row in headers if row[0] == 1 and row[1] == 5 and row[5]][0]
        self.assertEqual(stub[2] % 4096, 0)
        tags = dict(_dynamic_entries(packed))
        self.assertEqual(tags[12], stub[3])  # DT_INIT keeps the link-time address.
        dynamic = [row for row in headers if row[0] == 2][0]
        load = [row for row in headers if row[0] == 1
                and row[2] <= dynamic[2] < row[2] + row[5]][0]
        self.assertEqual(load[1] & 2, 2)  # The loader rewrites the copied table.
        markers = [row for row in headers if row[0] == 0
                   and row[2] == packing.SHARED_MARKER]
        self.assertEqual(len(markers), 1)
        self.assertGreater(markers[0][5], 0)

    def test_shared_object_rejects_unsupported_layouts(self):
        _, image = _shared_fixture()
        text = b'\x55\x48\x89\xe5\x5d\xc3' * 20000
        rdata = bytes(32)
        exports = [('value', 0, len(text))]
        layout = plan_shared_elf64(len(text), len(rdata), 0,
                                   shared_dynamic_size('fixture.so', exports, [], 1))
        relocated = build_runtime_shared_elf64(text, rdata, b'', 0, 'fixture.so',
                                               exports, [], [(layout.rdata_off, 0)])
        self.assertEqual(packing.unpack_image(packing.pack_image(relocated)), relocated)

        withdinit = build_runtime_shared_elf64(text, rdata, b'', 0, 'fixture.so',
                                              exports, [], [], init_offset=0)
        pie = bytearray(image)
        struct.pack_into('<I', pie, 64 + (len(_program_headers(image)) - 1) * 56, 3)
        textrel = bytearray(relocated)
        struct.pack_into('<Q', textrel, dict(_dynamic_entries(relocated))[7],
                         layout.text_off + 16)
        cases = {
            'pie': (bytes(pie), 'position-independent'),
            'dt_init': (withdinit, 'entry code'),
            'text relocation': (bytes(textrel), 'text relocations'),
            'truncated': (image[:2048], 'ELF64'),
        }
        for label, (candidate, message) in cases.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(packing.NativePackingError, message):
                    packing.pack_image(candidate)

    def test_shared_object_requires_savings(self):
        image = build_shared_elf64(b'\xc3', 'tiny.so', [('value', 0, 1)])
        with self.assertRaisesRegex(packing.NativePackingError, 'smaller'):
            packing.pack_image(image)

    def test_shared_object_cli_roundtrip(self):
        _, image = _shared_fixture()
        with tempfile.TemporaryDirectory() as folder:
            source, packed, restored = (Path(folder) / name
                                        for name in ('fixture.so', 'packed.so', 'restored.so'))
            source.write_bytes(image)
            cli.transform(source, packed, '', replace=True)
            self.assertLess(packed.stat().st_size, source.stat().st_size)
            cli.transform(packed, restored, '', unpack=True, replace=True)
            self.assertEqual(restored.read_bytes(), image)


if __name__ == '__main__':
    unittest.main()
