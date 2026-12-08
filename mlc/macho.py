"""Deterministic, directly linked macOS ARM64 executables.

No external assembler, linker, SDK or signing process is used.  The runtime
imports unmangled C names from the OS-provided libSystem.B.dylib through eager
GOT bindings.  Read-only code uses PC-relative addressing; absolute pointers
in writable data must be listed in ``data_rebases`` so ASLR remains correct.

Format references (definitions, not implementation code):
https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h
https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h

The matching implementation is MiniLangCompilerML/mlc/macho.ml.  Changes to
layout, load-command order or signature metadata must retain byte parity.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import struct
from typing import Iterable, Sequence


IMAGE_BASE = 0x100000000
SEGMENT_ALIGNMENT = 0x4000
SIGNING_PAGE_SIZE = 0x1000
SIGNING_IDENTIFIER = b"minilang.macos-arm64\0"


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


@dataclass(frozen=True)
class MachOLayout:
    image_base: int
    text_offset: int
    text_va: int
    rodata_offset: int
    rodata_va: int
    text_segment_size: int
    data_offset: int
    data_va: int
    got_offset: int
    got_va: int
    data_segment_size: int
    linkedit_offset: int


def plan_macho_arm64(text_size: int, rodata_size: int, data_size: int,
                     import_count: int, image_base: int = IMAGE_BASE) -> MachOLayout:
    """Plan preferred VAs; import i is the pointer at ``got_va + 8*i``.

    The first 16 KiB of __TEXT holds the Mach header/load commands.  Segment
    alignment is 16 KiB, while ADRP always operates on architectural 4 KiB
    address pages.  These are intentionally independent quantities.
    """
    sizes = (text_size, rodata_size, data_size, import_count)
    if any(not isinstance(n, int) or n < 0 for n in sizes):
        raise ValueError("Mach-O sizes and import count must be nonnegative integers")
    if any(n > 0xFFFFFFFF for n in sizes):
        raise ValueError("Mach-O sizes and import count exceed the 32-bit file-offset range")
    text_offset = SEGMENT_ALIGNMENT
    rodata_offset = _align(text_offset + text_size, 8)
    data_offset = _align(rodata_offset + rodata_size, SEGMENT_ALIGNMENT)
    got_offset = _align(data_offset + data_size, 8)
    linkedit_offset = _align(max(got_offset + 8 * import_count, data_offset + 1),
                             SEGMENT_ALIGNMENT)
    if linkedit_offset >= 0x100000000:
        raise ValueError("Mach-O image exceeds the supported 32-bit file-offset range")
    if image_base not in (0, IMAGE_BASE):
        raise ValueError("unsupported Mach-O preferred image base")
    return MachOLayout(image_base, text_offset, image_base + text_offset,
                       rodata_offset, image_base + rodata_offset, data_offset,
                       data_offset, image_base + data_offset,
                       got_offset, image_base + got_offset,
                       linkedit_offset - data_offset, linkedit_offset)


def _uleb(value: int) -> bytes:
    if value < 0:
        raise ValueError("ULEB128 requires a nonnegative value")
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        output.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(output)


def _name(value: str) -> bytes:
    raw = value.encode("ascii")
    if len(raw) > 16 or b"\0" in raw:
        raise ValueError("Mach-O segment/section name must fit 16 bytes")
    return raw.ljust(16, b"\0")


def _section(name: str, segment: str, va: int, size: int, offset: int,
             alignment: int, flags: int = 0, reserved1: int = 0) -> bytes:
    return struct.pack("<16s16sQQIIIIIIII", _name(name), _name(segment),
                       va, size, offset, alignment, 0, 0, flags, reserved1, 0, 0)


def _segment(name: str, va: int, vmsize: int, offset: int, filesize: int,
             protection: int, sections: Sequence[bytes] = ()) -> bytes:
    payload = b"".join(sections)
    return struct.pack("<II16sQQQQIIII", 0x19, 72 + len(payload), _name(name),
                       va, vmsize, offset, filesize, protection, protection,
                       len(sections), 0) + payload


def _string_command(kind: int, value: str, dylib: bool = False) -> bytes:
    payload = value.encode("ascii") + b"\0"
    prefix_size = 24 if dylib else 12
    size = _align(prefix_size + len(payload), 8)
    result = struct.pack("<III", kind, size, prefix_size)
    if dylib:
        result += struct.pack("<III", 0, 0x10000, 0x10000)
    return (result + payload).ljust(size, b"\0")


def _exports(entry_va: int) -> bytes:
    """Two terminal leaves, with offsets encoded relative to the trie root."""
    names = (b"_main\0", b"_mh_execute_header\0")
    nodes = []
    for address in (entry_va - IMAGE_BASE, 0):
        terminal = _uleb(0) + _uleb(address)  # regular export, image-relative VA
        nodes.append(_uleb(len(terminal)) + terminal + b"\0")
    root_size = 2 + sum(len(n) + 1 for n in names)
    while True:
        offsets = (root_size, root_size + len(nodes[0]))
        root = b"\0\2" + b"".join(n + _uleb(o) for n, o in zip(names, offsets))
        if len(root) == root_size:
            return root + b"".join(nodes)
        root_size = len(root)


def _normalize_imports(imports: Iterable[str]) -> list[bytes]:
    result: list[bytes] = []
    seen: set[str] = set()
    for symbol in imports:
        if not isinstance(symbol, str) or not symbol or len(symbol) > 1024:
            raise ValueError("Mach-O imports must be nonempty C symbol names")
        if any(ord(ch) <= 32 or ord(ch) >= 127 for ch in symbol):
            raise ValueError("Mach-O import contains an invalid symbol character")
        if symbol in seen:
            raise ValueError(f"duplicate Mach-O import: {symbol}")
        seen.add(symbol)
        # Always add the Mach-O prefix: C '_exit' is the symbol '__exit'.
        result.append(b"_" + symbol.encode("ascii"))
    return result


def _patch_text(text: bytes, text_va: int,
                patches: Iterable[Sequence[object]]) -> bytes:
    output = bytearray(text)
    seen: set[int] = set()
    for patch in patches:
        if len(patch) != 3:
            raise ValueError("ARM64 patch must be (offset, kind, absolute_target_va)")
        offset, kind, target = patch
        if (not isinstance(offset, int) or offset < 0 or offset % 4 or
                offset + 4 > len(output) or offset in seen):
            raise ValueError("ARM64 patch offset is invalid, unaligned or repeated")
        if not isinstance(target, int) or not 0 <= target < (1 << 64):
            raise ValueError("ARM64 patch target must be an unsigned virtual address")
        seen.add(offset)
        instruction = struct.unpack_from("<I", output, offset)[0]
        if kind == "adrp":
            if instruction & 0x9F000000 != 0x90000000:
                raise ValueError("adrp patch does not reference an ADRP instruction")
            pages = (target >> 12) - ((text_va + offset) >> 12)
            if not -(1 << 20) <= pages < (1 << 20):
                raise ValueError("ARM64 ADRP target exceeds its signed 21-bit page range")
            encoded = pages & 0x1FFFFF
            instruction = ((instruction & 0x9F00001F) |
                           ((encoded & 3) << 29) | ((encoded >> 2) << 5))
        elif kind == "add_lo12":
            if instruction & 0xFFC00000 != 0x91000000:
                raise ValueError("add_lo12 patch requires an unshifted 64-bit ADD immediate")
            instruction = (instruction & 0xFFC003FF) | ((target & 0xFFF) << 10)
        elif kind == "ldr64_lo12":
            if instruction & 0xFFC00000 != 0xF9400000 or target % 8:
                raise ValueError("ldr64_lo12 requires a 64-bit LDR and an aligned target")
            instruction = (instruction & 0xFFC003FF) | (((target & 0xFFF) >> 3) << 10)
        elif kind in ("b26", "bl26"):
            opcode = 0x94000000 if kind == "bl26" else 0x14000000
            if instruction & 0xFC000000 != opcode:
                raise ValueError("ARM64 branch patch does not match its branch opcode")
            delta = target - (text_va + offset)
            if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
                raise ValueError("ARM64 branch target is unaligned or outside its range")
            instruction = opcode | ((delta >> 2) & 0x3FFFFFF)
        else:
            raise ValueError(f"unsupported ARM64 patch kind: {kind}")
        struct.pack_into("<I", output, offset, instruction)
    return bytes(output)


def _signature_size(code_limit: int) -> int:
    hash_offset = _align(88 + len(SIGNING_IDENTIFIER), 8)
    slots = (code_limit + SIGNING_PAGE_SIZE - 1) // SIGNING_PAGE_SIZE
    return _align(20 + hash_offset + slots * 32, 16)


def _signature(image: bytes | bytearray, executable_size: int, executable: bool = True) -> bytes:
    code_limit = len(image)
    hash_offset = _align(88 + len(SIGNING_IDENTIFIER), 8)
    slots = (code_limit + SIGNING_PAGE_SIZE - 1) // SIGNING_PAGE_SIZE
    cd_size = hash_offset + slots * 32
    directory = bytearray(struct.pack(
        ">9I4B4I4Q", 0xFADE0C02, cd_size, 0x20400, 0x20002,
        hash_offset, 88, 0, slots, code_limit, 32, 2, 0, 12,
        0, 0, 0, 0, 0, 0, executable_size, int(executable)))
    directory.extend(SIGNING_IDENTIFIER)
    directory.extend(bytes(hash_offset - len(directory)))
    view = memoryview(image)
    for offset in range(0, code_limit, SIGNING_PAGE_SIZE):
        directory.extend(hashlib.sha256(view[offset:offset + SIGNING_PAGE_SIZE]).digest())
    result = struct.pack(">5I", 0xFADE0CC0, 20 + cd_size, 1, 0, 20) + directory
    return result.ljust(_signature_size(code_limit), b"\0")


def build_macho_arm64(text: bytes, rodata: bytes, data: bytes, entry_offset: int,
                      imports: Iterable[str],
                      code_patches: Iterable[Sequence[object]] = (),
                      data_rebases: Iterable[int] = (), *,
                      debug_sections=None, dylib_name=None, native_exports=()) -> bytes:
    """Build an ad-hoc-signed ARM64 PIE with only a libSystem dependency.

    ``entry_offset`` is relative to text.  Its function follows Darwin's C main
    calling convention.  Imports are C names (``write``, ``exit``, ``_exit``),
    not prefixed Mach-O symbols.  Their order is also the GOT-slot order.

    Patches are ``(text_offset, kind, absolute_preferred_va)``; kinds are adrp,
    add_lo12, ldr64_lo12, b26 and bl26.  Data rebases are aligned offsets of
    existing absolute pointers in ``data``.  No text relocations are emitted.
    """
    text, rodata, data = bytes(text), bytes(rodata), bytes(data)
    if not text or len(text) % 4:
        raise ValueError("ARM64 text must contain a whole number of instructions")
    if not isinstance(entry_offset, int) or entry_offset % 4 or not 0 <= entry_offset < len(text):
        raise ValueError("Mach-O entry offset must identify an aligned text instruction")
    symbols = _normalize_imports(imports)
    is_dylib = dylib_name is not None
    layout = plan_macho_arm64(len(text), len(rodata), len(data), len(symbols),
                              0 if is_dylib else IMAGE_BASE)
    text = _patch_text(text, layout.text_va, code_patches)
    debug_offset = layout.linkedit_offset
    from .macho_extra import debug_payload, export_trie
    debug_data, debug_headers = debug_payload(debug_sections or {}, debug_offset, layout.image_base)
    if debug_headers:
        layout = replace(layout, linkedit_offset=_align(debug_offset + len(debug_data), SEGMENT_ALIGNMENT))
    data_segment_index = 1 if is_dylib else 2

    rebase = bytearray()
    rebases = list(data_rebases)
    if any(not isinstance(off, int) or off < 0 or off % 8 or off + 8 > len(data)
           for off in rebases):
        raise ValueError("Mach-O data rebase must name an aligned data pointer")
    if len(set(rebases)) != len(rebases):
        raise ValueError("duplicate Mach-O data rebase")
    if rebases:
        rebase.append(0x11)  # REBASE_OPCODE_SET_TYPE_IMM | POINTER
        for offset in sorted(rebases):
            target = struct.unpack_from("<Q", data, offset)[0]
            if not layout.image_base <= target < layout.image_base + layout.linkedit_offset:
                raise ValueError("Mach-O rebased pointer must point inside text or data")
            rebase.extend(bytes((0x20 | data_segment_index,)) + _uleb(offset) + b"\x51")
        rebase.append(0)

    bind = bytearray()
    if symbols:
        bind.extend(b"\x11\x51")  # libSystem ordinal 1, pointer bindings
        for index, name in enumerate(symbols):
            bind.extend(b"\x40" + name + bytes((0, 0x70 | data_segment_index)))
            bind.extend(_uleb(layout.got_offset - layout.data_offset + index * 8))
            bind.append(0x90)  # BIND_OPCODE_DO_BIND
        bind.append(0)

    definitions = [(b"_main", layout.text_va + entry_offset, 0),
                   (b"_mh_execute_header", IMAGE_BASE, 0x10)]
    if is_dylib:
        if not isinstance(dylib_name, str) or not dylib_name or "\0" in dylib_name:
            raise ValueError("Mach-O dylib install name must be nonempty")
        definitions = []
        seen = set()
        for name, offset, size in native_exports:
            encoded = _normalize_imports([name])[0]
            if name in seen or offset < 0 or offset % 4 or size <= 0 or offset + size > len(text):
                raise ValueError("invalid or duplicate Mach-O library export")
            seen.add(name)
            definitions.append((encoded, layout.text_va + offset, 0))
        if not definitions:
            raise ValueError("Mach-O library requires native exports")
    exports = (export_trie([(name, value - layout.image_base) for name, value, _ in definitions])
               if is_dylib else _exports(layout.text_va + entry_offset))
    definition_count = len(definitions)
    strings = bytearray(b"\0")
    nlists = bytearray()
    for name, value, desc in definitions:
        nlists.extend(struct.pack("<IBBHQ", len(strings), 0x0F, 1, desc, value))
        strings.extend(name + b"\0")
    for name in symbols:
        nlists.extend(struct.pack("<IBBHQ", len(strings), 1, 0, 0x100, 0))
        strings.extend(name + b"\0")

    # dyld validates pointer alignment for each LINKEDIT bytecode blob, even
    # though their bytecode encodings themselves have no alignment requirement.
    linkedit = bytearray(rebase)
    rebase_off = layout.linkedit_offset if rebase else 0
    linkedit.extend(bytes(_align(len(linkedit), 8) - len(linkedit)))
    bind_off = layout.linkedit_offset + len(linkedit) if bind else 0
    linkedit.extend(bind)
    linkedit.extend(bytes(_align(len(linkedit), 8) - len(linkedit)))
    export_off = layout.linkedit_offset + len(linkedit)
    linkedit.extend(exports)
    linkedit.extend(bytes(_align(len(linkedit), 8) - len(linkedit)))
    symoff = layout.linkedit_offset + len(linkedit)
    linkedit.extend(nlists)
    indirect_off = layout.linkedit_offset + len(linkedit) if symbols else 0
    for index in range(len(symbols)):
        linkedit.extend(struct.pack("<I", definition_count + index))
    stroff = layout.linkedit_offset + len(linkedit)
    linkedit.extend(strings)
    signature_off = _align(layout.linkedit_offset + len(linkedit), 16)
    linkedit.extend(bytes(signature_off - layout.linkedit_offset - len(linkedit)))
    signature_size = _signature_size(signature_off)
    file_size = signature_off + signature_size
    if file_size >= 0x100000000:
        raise ValueError("signed Mach-O image exceeds the 32-bit file-offset range")
    linkedit_size = file_size - layout.linkedit_offset

    commands = [
        _segment("__PAGEZERO", 0, IMAGE_BASE, 0, 0, 0),
        _segment("__TEXT", IMAGE_BASE, layout.text_segment_size, 0,
                 layout.text_segment_size, 5, (
                     _section("__text", "__TEXT", layout.text_va, len(text),
                              layout.text_offset, 2, 0x80000400),
                     _section("__const", "__TEXT", layout.rodata_va, len(rodata),
                              layout.rodata_offset, 3))),
        _segment("__DATA", layout.data_va, layout.data_segment_size,
                 layout.data_offset, layout.data_segment_size, 3, (
                     _section("__data", "__DATA", layout.data_va, len(data),
                              layout.data_offset, 3),
                     _section("__got", "__DATA", layout.got_va, len(symbols) * 8,
                              layout.got_offset, 3, 6))),
        _segment("__LINKEDIT", layout.image_base + layout.linkedit_offset,
                 _align(linkedit_size, SEGMENT_ALIGNMENT), layout.linkedit_offset,
                 linkedit_size, 1),
        struct.pack("<12I", 0x80000022, 48, rebase_off, len(rebase), bind_off,
                    len(bind), 0, 0, 0, 0, export_off, len(exports)),
        struct.pack("<6I", 2, 24, symoff, definition_count + len(symbols), stroff, len(strings)),
        struct.pack("<20I", 0x0B, 80, 0, 0, 0, definition_count, definition_count, len(symbols),
                    0, 0, 0, 0, 0, 0, indirect_off, len(symbols), 0, 0, 0, 0),
        _string_command(0x0E, "/usr/lib/dyld"),
        _string_command(0x0C, "/usr/lib/libSystem.B.dylib", dylib=True),
        # macOS 11 is the ARM64 ABI baseline. SDK zero records no SDK dependency.
        struct.pack("<6I", 0x32, 24, 1, 0x000B0000, 0, 0),
        struct.pack("<II16s", 0x1B, 24, bytes(16)),  # LC_UUID, filled before signing
        struct.pack("<IIQQ", 0x80000028, 24, layout.text_offset + entry_offset, 0),
        struct.pack("<4I", 0x1D, 16, signature_off, signature_size),
    ]
    # Preserve the original executable command order and byte parity when no
    # optional output is requested. Dylibs have neither PAGEZERO nor LC_MAIN.
    if is_dylib:
        commands[1] = _segment("__TEXT", layout.image_base, layout.text_segment_size, 0,
                              layout.text_segment_size, 5, (
            _section("__text", "__TEXT", layout.text_va, len(text), layout.text_offset, 2, 0x80000400),
            _section("__const", "__TEXT", layout.rodata_va, len(rodata), layout.rodata_offset, 3)))
        commands = [c for c in commands if struct.unpack_from("<I", c)[0] not in (0x0E, 0x80000028)]
        commands.pop(0)
        commands.insert(-1, _string_command(0x0D, dylib_name, dylib=True))
    if debug_headers:
        commands.insert(2 if is_dylib else 3, _segment("__DWARF", layout.image_base + debug_offset,
                                 layout.linkedit_offset - debug_offset, debug_offset,
                                 layout.linkedit_offset - debug_offset, 1, debug_headers))
    load_commands = b"".join(commands)
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6 if is_dylib else 2, len(commands),
                         len(load_commands), 0x8D if is_dylib else 0x0020008D, 0)
    if len(header) + len(load_commands) > layout.text_offset:
        raise ValueError("Mach-O load commands do not fit the reserved header page")
    image = bytearray(signature_off)
    image[:32] = header
    image[32:32 + len(load_commands)] = load_commands
    image[layout.text_offset:layout.text_offset + len(text)] = text
    image[layout.rodata_offset:layout.rodata_offset + len(rodata)] = rodata
    image[layout.data_offset:layout.data_offset + len(data)] = data
    image[debug_offset:debug_offset + len(debug_data)] = debug_data
    image[layout.linkedit_offset:signature_off] = linkedit
    # UUIDv8: SHA-256-derived content identity, with the UUID field zeroed in
    # the hash input. It is deterministic and covered by the final signature.
    uuid = bytearray(hashlib.sha256(image).digest()[:16])
    uuid[6] = (uuid[6] & 15) | 0x80
    uuid[8] = (uuid[8] & 63) | 0x80
    uuid_offset = 32
    for command in commands:
        if struct.unpack_from("<I", command)[0] == 0x1B:
            uuid_offset += 8
            break
        uuid_offset += len(command)
    image[uuid_offset:uuid_offset + 16] = uuid
    image.extend(_signature(image, layout.text_segment_size, not is_dylib))
    return bytes(image)
