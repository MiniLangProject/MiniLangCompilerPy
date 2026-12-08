"""Structural and relocation tests for the direct Mach-O ARM64 writer.

These tests run without an Apple SDK or any third-party Python packages.  They
decode the emitted loader programs independently, simulate an ASLR slide, and
verify every signed page.  A native macOS execution gate is still required.
Run with: python3 -m unittest discover -s tests -p test_macho.py
Set MLC_MACHO_PROBE to a built tests/macho_probe.ml executable for byte parity.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from mlc.macho import build_macho_arm64, plan_macho_arm64


def fixture() -> bytes:
    message = b"MiniLang ARM64\n"
    words = [0xA9BF7BFD, 0x910003FD, 0xD2800020, 0x90000001,
             0x91000021, 0xD2800002 | (len(message) << 5), 0x90000010,
             0xF9400210, 0xD63F0200, 0x52800540, 0xA8C17BFD, 0xD65F03C0,
             0x14000000, 0x94000000]
    text = struct.pack("<14I", *words)
    layout = plan_macho_arm64(len(text), len(message), 16, 3)
    data = struct.pack("<QQ", layout.rodata_va, layout.text_va + 4)
    patches = [(12, "adrp", layout.rodata_va), (16, "add_lo12", layout.rodata_va),
               (24, "adrp", layout.got_va), (28, "ldr64_lo12", layout.got_va),
               (48, "b26", layout.text_va), (52, "bl26", layout.text_va + 4)]
    return build_macho_arm64(text, message, data, 0, ["write", "exit", "_exit"],
                            patches, [8, 0])


def commands(image: bytes) -> list[tuple[int, int, bytes]]:
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack_from("<8I", image)
    assert (magic, cpu, subtype, kind, reserved) == (0xFEEDFACF, 0x0100000C, 0, 2, 0)
    assert flags & 0x200000 and flags & 4 and flags & 0x80
    at = 32
    result = []
    for _ in range(count):
        cmd, cmdsize = struct.unpack_from("<II", image, at)
        assert cmdsize >= 8 and cmdsize % 8 == 0
        assert at + cmdsize <= 32 + size
        result.append((cmd, at, image[at:at + cmdsize]))
        at += cmdsize
    assert at == size + 32
    return result


def read_uleb(blob: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = blob[at]
        at += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, at
        shift += 7
        assert shift < 64


def decode_exports(blob: bytes, at: int = 0, prefix: bytes = b"") -> dict[bytes, int]:
    size, at = read_uleb(blob, at)
    end = at + size
    output = {}
    if size:
        flags, current = read_uleb(blob, at)
        assert flags == 0
        value, current = read_uleb(blob, current)
        assert current == end
        output[prefix] = value
    count = blob[end]
    at = end + 1
    for _ in range(count):
        stop = blob.index(0, at)
        edge = blob[at:stop]
        child, at = read_uleb(blob, stop + 1)
        output.update(decode_exports(blob, child, prefix + edge))
    return output


def verify_signature(image: bytes) -> None:
    _, _, lc = next(x for x in commands(image) if x[0] == 0x1D)
    _, _, offset, size = struct.unpack("<4I", lc)
    assert offset + size == len(image)
    magic, actual_size, count, slot, directory_offset = struct.unpack_from(">5I", image, offset)
    assert (magic, count, slot, directory_offset) == (0xFADE0CC0, 1, 0, 20)
    assert actual_size <= size and not any(image[offset + actual_size:])
    start = offset + directory_offset
    values = struct.unpack_from(">9I4B4I4Q", image, start)
    cdmagic, cdsize, version, flags, hashes, ident, special, slots, limit = values[:9]
    assert cdmagic == 0xFADE0C02 and version == 0x20400 and flags == 0x20002
    assert values[9:13] == (32, 2, 0, 12)
    assert values[13:19] == (0, 0, 0, 0, 0, 0)
    assert values[20] == 1 and values[19] % 0x4000 == 0
    assert special == 0 and limit == offset and slots == (offset + 4095) // 4096
    assert directory_offset + cdsize == actual_size
    assert image[start + ident:image.index(0, start + ident)] == b"minilang.macos-arm64"
    assert hashes + slots * 32 == cdsize
    for page in range(slots):
        digest = hashlib.sha256(image[page * 4096:min(limit, (page + 1) * 4096)]).digest()
        assert image[start + hashes + page * 32:start + hashes + (page + 1) * 32] == digest


class MachOTests(unittest.TestCase):
    def test_header_and_permissions(self):
        image = fixture()
        segments = []
        for kind, at, command in commands(image):
            if kind != 0x19:
                continue
            (_, _, name, va, vmsize, offset, filesize, maximum, protection,
             nsects, flags) = struct.unpack_from("<II16sQQQQIIII", command)
            name = name.rstrip(b"\0")
            self.assertEqual(flags, 0)
            self.assertEqual(maximum, protection)
            self.assertEqual(va % 16384, 0)
            self.assertEqual(offset % 16384, 0)
            self.assertLessEqual(filesize, vmsize)
            self.assertLessEqual(offset + filesize, len(image))
            for i in range(nsects):
                section = struct.unpack_from("<16s16sQQIIIIIIII", command, 72 + 80 * i)
                section_va, section_size, section_off, align = section[2:6]
                self.assertGreaterEqual(section_va, va)
                self.assertLessEqual(section_va + section_size, va + vmsize)
                self.assertEqual(section_va, va + section_off - offset)
                self.assertEqual(section_off % (1 << align), 0)
            segments.append((name, va, vmsize, protection))
        self.assertEqual([x[0] for x in segments], [b"__PAGEZERO", b"__TEXT", b"__DATA", b"__LINKEDIT"])
        self.assertEqual([x[3] for x in segments], [0, 5, 3, 1])
        self.assertEqual(segments[0][1:3], (0, 0x100000000))
        for left, right in zip(segments, segments[1:]):
            self.assertLessEqual(left[1] + left[2], right[1])

    def test_eager_binding_and_data_aslr(self):
        image = fixture()
        layout = plan_macho_arm64(56, len(b"MiniLang ARM64\n"), 16, 3)
        _, _, lc = next(x for x in commands(image) if x[0] == 0x80000022)
        fields = struct.unpack("<12I", lc)
        self.assertEqual(fields[6:10], (0, 0, 0, 0))  # no weak/lazy bindings
        for offset_index in (2, 4, 10):
            self.assertEqual(fields[offset_index] % 8, 0)  # Apple's LINKEDIT validator
        rebase = image[fields[2]:fields[2] + fields[3]]
        self.assertEqual(rebase[0], 0x11)
        at = 1
        pointers = bytearray(image)
        slide = 0x3174000
        offsets = []
        while rebase[at] != 0:
            self.assertEqual(rebase[at], 0x22)
            offset, at = read_uleb(rebase, at + 1)
            self.assertEqual(rebase[at], 0x51)
            at += 1
            offsets.append(offset)
            ptr = struct.unpack_from("<Q", pointers, layout.data_offset + offset)[0]
            struct.pack_into("<Q", pointers, layout.data_offset + offset, ptr + slide)
        self.assertEqual(offsets, [0, 8])
        self.assertEqual(struct.unpack_from("<Q", pointers, layout.data_offset)[0], layout.rodata_va + slide)

        bind = image[fields[4]:fields[4] + fields[5]]
        self.assertEqual(bind[:2], b"\x11\x51")
        at = 2
        got = []
        while bind[at] != 0:
            self.assertEqual(bind[at], 0x40)
            stop = bind.index(0, at + 1)
            name = bind[at + 1:stop]
            self.assertEqual(bind[stop + 1], 0x72)
            offset, at = read_uleb(bind, stop + 2)
            self.assertEqual(bind[at], 0x90)
            at += 1
            got.append((name, layout.data_offset + offset))
        self.assertEqual(got, [(b"_write", layout.got_offset),
                               (b"_exit", layout.got_offset + 8),
                               (b"__exit", layout.got_offset + 16)])
        exported = decode_exports(image[fields[10]:fields[10] + fields[11]])
        self.assertEqual(exported, {b"_main": layout.text_offset, b"_mh_execute_header": 0})

    def test_patches_resolve_preferred_addresses(self):
        image = fixture()
        layout = plan_macho_arm64(56, len(b"MiniLang ARM64\n"), 16, 3)
        words = struct.unpack_from("<14I", image, layout.text_offset)
        def page_value(index):
            inst = words[index]
            imm = ((inst >> 29) & 3) | (((inst >> 5) & 0x7FFFF) << 2)
            if imm & 0x100000:
                imm -= 0x200000
            return ((layout.text_va + 4 * index) & ~4095) + imm * 4096
        self.assertEqual(page_value(3) + ((words[4] >> 10) & 4095), layout.rodata_va)
        self.assertEqual(page_value(6) + (((words[7] >> 10) & 4095) * 8), layout.got_va)
        for index, expected in ((12, layout.text_va), (13, layout.text_va + 4)):
            delta = words[index] & 0x3FFFFFF
            if delta & 0x2000000:
                delta -= 0x4000000
            self.assertEqual(layout.text_va + index * 4 + delta * 4, expected)

    def test_signature_covers_every_preceding_byte(self):
        image = fixture()
        verify_signature(image)
        for offset in (0x4000, 0x8000, 0xC000):
            damaged = bytearray(image)
            damaged[offset] ^= 1
            with self.assertRaises(AssertionError):
                verify_signature(bytes(damaged))

    def test_no_imports_and_large_sections(self):
        for rodata, data in ((b"", b""), (bytes(range(256)) * 65, bytes(33001))):
            image = build_macho_arm64(struct.pack("<2I", 0xD2800000, 0xD65F03C0), rodata, data, 0, [])
            verify_signature(image)
            dylibs = [c for kind, _, c in commands(image) if kind == 12]
            self.assertEqual(len(dylibs), 1)
            self.assertIn(b"/usr/lib/libSystem.B.dylib\0", dylibs[0])

    def test_invalid_inputs_are_rejected(self):
        ret = struct.pack("<I", 0xD65F03C0)
        invalid = [
            (b"", b"", b"", 0, []), (ret, b"", b"", 1, []),
            (ret, b"", b"", 4, []), (ret + b"x", b"", b"", 0, []),
            (ret, b"", b"", 0, ["exit", "exit"]),
            (ret, b"", b"", 0, ["x\0y"]),
            (ret, b"", b"", 0, [], [(0, "adrp", 0x100004000)]),
            (ret, b"", bytes(8), 0, [], [], [0]),
            (ret, b"", struct.pack("<Q", 0x100004000), 0, [], [], [0, 0]),
        ]
        for args in invalid:
            with self.subTest(args=args), self.assertRaises(ValueError):
                build_macho_arm64(*args)

    def test_deterministic(self):
        self.assertEqual(fixture(), fixture())
        image = fixture()
        uuids = [c[8:] for kind, _, c in commands(image) if kind == 0x1B]
        self.assertEqual(len(uuids), 1)
        self.assertEqual(uuids[0][6] >> 4, 8)
        self.assertEqual(uuids[0][8] >> 6, 2)
        other = build_macho_arm64(struct.pack("<2I", 0xD2800000, 0xD65F03C0), b"", b"", 0, [])
        self.assertNotEqual(uuids[0], next(c[8:] for kind, _, c in commands(other) if kind == 0x1B))

    @unittest.skipUnless(os.environ.get("MLC_MACHO_PROBE"), "native ML writer probe not selected")
    def test_native_ml_writer_parity(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture.macho"
            result = subprocess.run([os.environ["MLC_MACHO_PROBE"], str(path)],
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(path.read_bytes(), fixture())
            self.assertIn("[OK] Mach-O and SHA-256", result.stdout)


if __name__ == "__main__":
    unittest.main()
