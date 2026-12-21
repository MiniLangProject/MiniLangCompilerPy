"""Portable, deterministic resource overlays for executable project outputs."""

import re
import struct
import zlib

from . import native_module

MAGIC = b"MLRES001"
FOOTER = struct.Struct("<8sIIII")
ENTRY = struct.Struct("<III")
MAX_COUNT = 4096
MAX_BYTES = 256 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9._/-]{1,255}")


def append_resources(path, resources):
    """Place resources immediately before native metadata, when present."""
    if not resources:
        return
    directory = bytearray()
    position = 0
    for name, data in resources:
        encoded = name.encode("ascii")
        directory.extend(ENTRY.pack(position, len(data), len(encoded)))
        directory.extend(encoded)
        position += len(data)
    footer = FOOTER.pack(MAGIC, 1, len(directory), position, zlib.crc32(directory))
    with open(path, "r+b") as output:
        end = output.seek(0, 2)
        metadata = b""
        if end >= native_module.FOOTER.size:
            output.seek(-native_module.FOOTER.size, 2)
            tail = output.read(native_module.FOOTER.size)
            magic, version, size, _, _ = native_module.FOOTER.unpack(tail)
            if magic == native_module.MAGIC:
                if version != native_module.VERSION or size > min(native_module.MAX_PAYLOAD, end - len(tail)):
                    raise OSError("Invalid native module footer in compiler output")
                output.seek(end - len(tail) - size)
                metadata = output.read(size) + tail
        start = end - len(metadata)
        output.seek(start)
        try:
            for _, data in resources:
                output.write(data)
            output.write(directory)
            output.write(footer)
            output.write(metadata)
            output.flush()
        except OSError:
            output.seek(start)
            output.write(metadata)
            output.truncate(end)
            raise
