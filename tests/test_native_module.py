"""Portable module data must survive native loading and reject corrupt input."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import platform
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc.elf import build_shared_elf64
from mlc.errors import CompileError
from mlc.native_module import (FOOTER, MAGIC, append_module, crc32c, decode_data,
                               encode_data, import_candidates, read_module)
from mlc.pe import build_dll


class NativeModuleEnvelopeTests(unittest.TestCase):
    def test_wire_vectors_match_native_codec(self):
        value = [None, False, True, -(1 << 60), (1 << 60) - 1, "ä\x00", b"\x00\xff", []]
        wire = (struct.pack("<HI", 6, 8) + b"\x00\x00\x01\x00\x02\x00"
                + struct.pack("<HqHq", 3, -(1 << 60), 3, (1 << 60) - 1)
                + struct.pack("<HI", 4, 3) + b"\xc3\xa4\x00"
                + struct.pack("<HI", 5, 2) + b"\x00\xff" + struct.pack("<HI", 6, 0))
        self.assertEqual(encode_data(value), wire)
        self.assertEqual(decode_data(wire), value)
        self.assertEqual(crc32c(b"123456789"), 0xE3069283)

    def test_primitive_reader_rejects_malformed_trees(self):
        invalid = [b"", b"\x01", b"\xff\xff", b"\x00\x00\x00\x00",
                   struct.pack("<HI", 6, 0xFFFFFFFF),
                   struct.pack("<HI", 4, 2) + b"a",
                   struct.pack("<HI", 4, 1) + b"\xff",
                   struct.pack("<Hq", 3, 1 << 61),
                   struct.pack("<HI", 6, 1) * 130 + b"\x00\x00"]
        for wire in invalid:
            with self.subTest(wire=wire[:16]), self.assertRaises((ValueError, UnicodeError)):
                decode_data(wire)

    def test_target_specific_discovery(self):
        self.assertEqual(import_candidates("math.vectors", "windows-x64"), [os.path.join("math", "vectors.dll")])
        self.assertEqual(import_candidates("math.vectors", "linux-x64"),
                         [os.path.join("math", "vectors.so"), os.path.join("math", "libvectors.so")])
        self.assertEqual(import_candidates("math.vectors", "minux-x64"), [])

    def test_pe_and_elf_read_without_executing_the_images(self):
        metadata = ["MiniLang-module", 1, [["Counter", ["value", "add"]]]]
        # These exports deliberately trap if invoked; metadata inspection is I/O only.
        with tempfile.TemporaryDirectory() as directory:
            for target, name, build in (("linux-x64", "test.so", build_shared_elf64),
                                        ("windows-x64", "test.dll", build_dll)):
                image = build(b"\x0f\x0b", name, [("trap", 0, 2)])
                path = Path(directory) / name
                path.write_bytes(append_module(image, metadata))
                self.assertEqual(read_module(str(path), target=target), metadata)
                wrong = "windows-x64" if target == "linux-x64" else "linux-x64"
                with self.assertRaisesRegex(CompileError, "does not match"):
                    read_module(str(path), target=wrong)
                path.write_bytes(image)
                with self.assertRaisesRegex(CompileError, "no MiniLang module"):
                    read_module(str(path), target=target)

    def test_corruption_and_version_are_diagnosed(self):
        image = build_shared_elf64(b"\xc3", "corrupt.so", [("noop", 0, 1)])
        original = append_module(image, ["module", 1])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "corrupt.so"
            modified = bytearray(original)
            modified[-FOOTER.size - 1] ^= 0x80
            path.write_bytes(modified)
            with self.assertRaisesRegex(CompileError, "checksum"):
                read_module(str(path))
            modified = bytearray(original)
            struct.pack_into("<I", modified, len(modified) - FOOTER.size + 8, 999)
            path.write_bytes(modified)
            with self.assertRaisesRegex(CompileError, "format 999"):
                read_module(str(path))
            payload = b"\xff\xff"
            path.write_bytes(image + payload + FOOTER.pack(MAGIC, 1, len(payload),
                             zlib.crc32(payload), crc32c(payload)))
            with self.assertRaisesRegex(CompileError, "value tag"):
                read_module(str(path))

    @unittest.skipUnless(sys.platform.startswith("linux") and platform.machine() == "x86_64",
                         "requires the Linux x64 dynamic loader")
    def test_module_information_preserves_native_exports(self):
        image = build_shared_elf64(b"\xb8\x2a\x00\x00\x00\xc3", "value.so", [("value", 0, 6)])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "value.so"
            path.write_bytes(append_module(image, ["MiniLang-module", 1]))
            library = ctypes.CDLL(str(path))
            library.value.restype = ctypes.c_int
            self.assertEqual(library.value(), 42)
            self.assertEqual(read_module(str(path)), ["MiniLang-module", 1])


if __name__ == "__main__":
    unittest.main()
