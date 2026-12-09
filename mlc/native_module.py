"""Versioned, data-only MiniLang module information in native libraries.

The trailer is deliberately independent of PE/ELF virtual addresses. Reading
module information never loads a DLL, runs an initializer, or evaluates source.
The primitive wire encoding matches ``mlc.cache_codec`` in the native compiler;
its public schema and version are independent of disposable incremental caches.
"""

from __future__ import annotations

import struct
import zlib
import os
from pathlib import Path

from .errors import CompileError


MAGIC = b"MLNMIR01"
VERSION = 1
MAX_PAYLOAD = 64 * 1024 * 1024
MAX_DEPTH = 128
MAX_NODES = 2_000_000
FOOTER = struct.Struct("<8sIIII")
_CRC32C_TABLE = []
for _value in range(256):
    for _bit in range(8):
        _value = (_value >> 1) ^ (0x82F63B78 if _value & 1 else 0)
    _CRC32C_TABLE.append(_value)


def import_candidates(module: str, target: str) -> list[str]:
    """Return target-specific native filenames for an ordinary dotted import."""
    stem = module.replace(".", os.sep)
    if target == "windows-x64":
        return [stem + ".dll"]
    if target == "linux-x64":
        parent, name = os.path.split(stem)
        return [stem + ".so", os.path.join(parent, "lib" + name + ".so")]
    return []


def crc32c(data: bytes) -> int:
    """Castagnoli checksum, also available in MiniLang's standard library."""
    value = 0xFFFFFFFF
    for byte in data:
        value = _CRC32C_TABLE[(value ^ byte) & 255] ^ (value >> 8)
    return value ^ 0xFFFFFFFF


def encode_data(value) -> bytes:
    """Encode a bounded tree of portable primitive values, without Python code."""
    result = bytearray()
    remaining = MAX_NODES

    def write(item, depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > MAX_DEPTH:
            raise ValueError("MiniLang module data exceeds its nesting or node limit")
        if item is None:
            result.extend(b"\x00\x00")
        elif type(item) is bool:
            result.extend(b"\x02\x00" if item else b"\x01\x00")
        elif type(item) is int:
            if not -(1 << 60) <= item < (1 << 60):
                raise ValueError("MiniLang module integer is outside its signed 61-bit range")
            result.extend(struct.pack("<Hq", 3, item))
        elif isinstance(item, (str, bytes, bytearray)):
            raw = item.encode("utf-8") if isinstance(item, str) else bytes(item)
            if len(raw) > MAX_PAYLOAD:
                raise ValueError("MiniLang module string or bytes exceed the size limit")
            result.extend(struct.pack("<HI", 4 if isinstance(item, str) else 5, len(raw)))
            result.extend(raw)
        elif isinstance(item, (list, tuple)):
            if len(item) > remaining:
                raise ValueError("MiniLang module array exceeds the node limit")
            result.extend(struct.pack("<HI", 6, len(item)))
            for child in item:
                write(child, depth + 1)
        else:
            raise ValueError(f"Unsupported MiniLang module value: {type(item).__name__}")
        if len(result) > MAX_PAYLOAD:
            raise ValueError("MiniLang module data exceeds the 64 MiB size limit")

    write(value, 0)
    return bytes(result)


def decode_data(data: bytes):
    """Decode only primitives, rejecting truncation, surplus data and bad tags."""
    if len(data) > MAX_PAYLOAD:
        raise ValueError("MiniLang module data exceeds the 64 MiB size limit")
    position = 0
    remaining = MAX_NODES

    def take(count):
        nonlocal position
        if count < 0 or count > len(data) - position:
            raise ValueError("Truncated MiniLang module data")
        value = data[position:position + count]
        position += count
        return value

    def read(depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > MAX_DEPTH:
            raise ValueError("MiniLang module data exceeds its nesting or node limit")
        tag = struct.unpack("<H", take(2))[0]
        if tag == 0:
            return None
        if tag in (1, 2):
            return tag == 2
        if tag == 3:
            value = struct.unpack("<q", take(8))[0]
            if not -(1 << 60) <= value < (1 << 60):
                raise ValueError("MiniLang module integer is outside its signed 61-bit range")
            return value
        if tag in (4, 5):
            size = struct.unpack("<I", take(4))[0]
            value = take(size)
            return value.decode("utf-8", errors="strict") if tag == 4 else value
        if tag == 6:
            count = struct.unpack("<I", take(4))[0]
            if count > remaining or count > (len(data) - position) // 2:
                raise ValueError("Invalid MiniLang module array length")
            return [read(depth + 1) for _ in range(count)]
        raise ValueError(f"Unknown MiniLang module value tag {tag}")

    value = read(0)
    if position != len(data):
        raise ValueError("Trailing MiniLang module data")
    return value


def image_target(image: bytes) -> str:
    """Inspect an x64 shared image offline, without invoking the native loader."""
    if image[:4] == b"\x7fELF":
        if (len(image) < 64 or image[4:7] != b"\x02\x01\x01"
                or struct.unpack_from("<HHI", image, 16) != (3, 62, 1)):
            raise ValueError("MiniLang module requires an x86-64 ELF shared library")
        return "linux-x64"
    if image[:2] == b"MZ":
        if len(image) < 64:
            raise ValueError("Truncated MiniLang DLL header")
        pe_offset = struct.unpack_from("<I", image, 60)[0]
        if (pe_offset > len(image) - 26 or image[pe_offset:pe_offset + 4] != b"PE\x00\x00"
                or struct.unpack_from("<H", image, pe_offset + 4)[0] != 0x8664
                or not struct.unpack_from("<H", image, pe_offset + 22)[0] & 0x2000
                or struct.unpack_from("<H", image, pe_offset + 24)[0] != 0x20B):
            raise ValueError("MiniLang module requires an x86-64 Windows DLL")
        return "windows-x64"
    raise ValueError("MiniLang module is not a PE DLL or ELF shared library")


def append_module(image: bytes, metadata) -> bytes:
    """Append one checksummed, versioned module envelope to a native image."""
    image_target(image)
    payload = encode_data(metadata)
    return image + payload + FOOTER.pack(
        MAGIC, VERSION, len(payload), zlib.crc32(payload), crc32c(payload))


def read_module(path: str, *, target: str | None = None):
    """Read and validate a native image's MiniLang envelope using bounded I/O."""
    try:
        with Path(path).open("rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            if size < FOOTER.size:
                raise ValueError("Library has no MiniLang module information; use extern for foreign libraries")
            handle.seek(-FOOTER.size, 2)
            magic, version, length, crc, castagnoli = FOOTER.unpack(handle.read(FOOTER.size))
            if magic != MAGIC:
                raise ValueError("Library has no MiniLang module information; rebuild it with a compiler supporting native imports, or use extern")
            if version != VERSION:
                raise ValueError(f"Unsupported MiniLang module format {version}; this compiler supports {VERSION}")
            if length > MAX_PAYLOAD or length > size - FOOTER.size:
                raise ValueError("Invalid MiniLang module payload length")
            payload_start = size - FOOTER.size - length
            handle.seek(0)
            header = handle.read(min(payload_start, 4096))
            # PE's e_lfanew may legitimately place the signature beyond 4 KiB.
            if header[:2] == b"MZ" and len(header) >= 64:
                pe_offset = struct.unpack_from("<I", header, 60)[0]
                if pe_offset + 26 > len(header) and pe_offset + 26 <= min(payload_start, MAX_PAYLOAD):
                    handle.seek(0)
                    header = handle.read(pe_offset + 26)
            actual_target = image_target(header)
            if target and actual_target != target:
                raise ValueError(f"MiniLang library target {actual_target} does not match program target {target}")
            handle.seek(payload_start)
            payload = handle.read(length)
            if len(payload) != length or zlib.crc32(payload) != crc or crc32c(payload) != castagnoli:
                raise ValueError("MiniLang module checksum mismatch")
        return decode_data(payload)
    except (OSError, ValueError, UnicodeError, struct.error, RecursionError) as exc:
        raise CompileError(str(exc), filename=str(path)) from exc
