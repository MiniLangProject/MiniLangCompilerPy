"""
PE32+ (Windows x64) writer utilities.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Dict, List, Tuple

from .tools import align_up, u16, u32, u64


def _version_block(key: str, kind: int, value: bytes = b'', children: tuple[bytes, ...] = ()) -> bytes:
    key_bytes = key.encode('utf-16le') + b'\0\0'
    body = bytearray(key_bytes + bytes(-(6 + len(key_bytes)) % 4) + value)
    for child in children:
        body += bytes(-(6 + len(body)) % 4) + child
    length = 6 + len(body)
    if length > 0xffff:
        raise ValueError('Windows version resource exceeds 65535 bytes')
    return struct.pack('<HHH', length, len(value) // 2 if kind else len(value), kind) + body


def _version_info(metadata: tuple[tuple[str, str], ...]) -> bytes:
    version = dict(metadata).get('FileVersion', '')
    parts = [0, 0, 0, 0]
    if version:
        if not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}', version):
            raise ValueError('metadata version must have one to four decimal components (0 to 65535 each)')
        components = [int(part) for part in version.split('.')]
        if any(part > 65535 for part in components):
            raise ValueError('metadata version must have one to four decimal components (0 to 65535 each)')
        parts[:len(components)] = components
        metadata += (('ProductVersion', version),)
    else:
        # Some Windows consumers require FileVersion to retain the string table.
        metadata += (('FileVersion', '0.0.0.0'),)
    major_minor = (parts[0] << 16) | parts[1]
    patch_build = (parts[2] << 16) | parts[3]
    fixed = struct.pack('<13I', 0xFEEF04BD, 0x10000, major_minor, patch_build,
                        major_minor, patch_build, 0x3f, 0, 0x40004, 1, 0, 0, 0)
    strings = tuple(_version_block(key, 1, value.encode('utf-16le') + b'\0\0')
                    for key, value in metadata)
    table = _version_block('000004B0', 1, children=strings)  # Neutral language, Unicode.
    translation = _version_block('Translation', 0, struct.pack('<HH', 0, 1200))
    return _version_block('VS_VERSION_INFO', 0, fixed, (
        _version_block('StringFileInfo', 1, children=(table,)),
        _version_block('VarFileInfo', 1, children=(translation,)),
    ))


_RESOURCE_DATA_ENTRY = 72
_RESOURCE_PAYLOAD = _RESOURCE_DATA_ENTRY + 16


@dataclass
class Section:
    """A PE section (header + raw bytes) used by :class:`PEBuilder`."""
    name: str
    data: bytearray
    characteristics: int
    virt_addr: int = 0
    virt_size: int = 0
    raw_addr: int = 0
    raw_size: int = 0


class PEBuilder:
    """Build a minimal PE32+ (Windows x64) executable image.

    This module intentionally keeps the PE writer small and self-contained. It is
    used by the MiniLang compiler to emit a runnable `.exe` with a handful of
    sections and (optionally) an import directory.

    Attributes are public for convenience; codegen is expected to set:
    - :attr:`entry_rva`   : RVA of the program entry point inside `.text`
    - :attr:`import_rva`  : RVA of the import directory (usually inside `.idata`)
    - :attr:`import_size` : size of the import directory data
    """

    def __init__(self) -> None:
        """Create a new builder with standard PE32+ defaults."""
        self.image_base = 0x140000000
        self.section_alignment = 0x1000
        self.file_alignment = 0x200
        self.sections: List[Section] = []
        self.entry_rva: int = 0
        self.import_rva: int = 0
        self.import_size: int = 0
        self.is_dll = False
        self.export_rva = self.export_size = 0
        self.reloc_rva = self.reloc_size = 0
        self.debug_rva = self.debug_size = 0
        # PE Optional Header Subsystem:
        #   2 = IMAGE_SUBSYSTEM_WINDOWS_GUI
        #   3 = IMAGE_SUBSYSTEM_WINDOWS_CUI
        self.subsystem: int = 3

    def add_section(self, name: str, data: bytes, characteristics: int) -> Section:
        """Add a section to the image and return its :class:`Section` record.

        Args:
            name: Section name (long names use the COFF string table).
            data: Raw section bytes.
            characteristics: PE section characteristics bitmask.
        """
        sec = Section(name=name, data=bytearray(data), characteristics=characteristics)
        self.sections.append(sec)
        return sec

    def add_version_resource(self, metadata: tuple[tuple[str, str], ...]) -> None:
        if not metadata:
            return
        info = _version_info(metadata)
        # Three single-entry directories: RT_VERSION, resource ID 1, neutral language.
        directory = b''.join(struct.pack('<IIHHHHII', 0, 0, 0, 0, 0, 1, key, offset)
                             for key, offset in ((16, 0x80000018), (1, 0x80000030), (0, _RESOURCE_DATA_ENTRY)))
        data_entry = struct.pack('<IIII', 0, len(info), 1200, 0)
        self.add_section('.rsrc', directory + data_entry + info, 0x40000040)

    def layout(self) -> None:
        """Assign RVAs / file offsets for all sections and compute header sizes."""
        dos_stub = 0x80
        pe_sig = 4
        coff = 20
        opt = 0xF0
        shdr = 40 * len(self.sections)
        headers_size = align_up(dos_stub + pe_sig + coff + opt + shdr, self.file_alignment)

        rva = align_up(headers_size, self.section_alignment)
        raw = headers_size

        for s in self.sections:
            s.virt_addr = rva
            # Allow callers to override virt_size (e.g. .bss / uninitialized data).
            if not s.virt_size:
                s.virt_size = len(s.data)
            s.raw_addr = raw
            s.raw_size = align_up(len(s.data), self.file_alignment)

            rva = align_up(rva + s.virt_size, self.section_alignment)
            raw += s.raw_size

    def build(self) -> bytes:
        """Build and return the final PE image bytes (ready to write to disk)."""
        self.layout()

        size_of_image = 0
        for s in self.sections:
            size_of_image = max(size_of_image, align_up(s.virt_addr + s.virt_size, self.section_alignment))

        # DOS header
        dos = bytearray()
        dos += b"MZ"
        dos += b"\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFF\x00\x00"
        dos += b"\xB8\x00\x00\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00"
        dos += b"\x00" * (0x3C - len(dos))
        dos += u32(0x80)  # e_lfanew
        dos += b"\x00" * (0x80 - len(dos))

        pe = bytearray()
        pe += b"PE\x00\x00"

        # COFF
        machine = 0x8664
        num_sections = len(self.sections)
        characteristics = 0x2022 if self.is_dll else 0x0022
        long_names = bytearray(b'\0\0\0\0')
        section_name_fields: dict[str, bytes] = {}
        for section in self.sections:
            encoded = section.name.encode('ascii')
            if len(encoded) <= 8:
                section_name_fields[section.name] = encoded.ljust(8, b'\0')
            else:
                offset = len(long_names)
                long_names += encoded + b'\0'
                field = f'/{offset}'.encode('ascii')
                if len(field) > 8:
                    raise ValueError('PE section string table offset exceeds 8 characters')
                section_name_fields[section.name] = field.ljust(8, b'\0')
        symbol_table_offset = (max((s.raw_addr + s.raw_size for s in self.sections), default=0)
                               if len(long_names) > 4 else 0)
        pe += struct.pack('<HHIIIHH', machine, num_sections, 0, symbol_table_offset, 0, 0xF0, characteristics)

        # Optional header (PE32+)
        magic = 0x20B
        major_linker = 14
        minor_linker = 0

        # Optional header size fields are defined by section characteristics.
        IMAGE_SCN_CNT_CODE = 0x00000020
        IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
        IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080

        size_code = 0
        size_init_data = 0
        size_uninit_data = 0
        for s in self.sections:
            vs = align_up(s.virt_size, self.section_alignment)
            if s.characteristics & IMAGE_SCN_CNT_CODE:
                size_code += vs
            if s.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA:
                size_init_data += vs
            if s.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
                size_uninit_data += vs

        addr_entry = self.entry_rva
        base_of_code = next((s.virt_addr for s in self.sections if s.name == '.text'), 0)

        image_base = self.image_base
        section_align = self.section_alignment
        file_align = self.file_alignment

        size_headers = align_up(0x80 + 4 + 20 + 0xF0 + 40 * len(self.sections), self.file_alignment)

        subsystem = int(getattr(self, "subsystem", 3) or 3)
        dll_chars = 0x0100 | 0x8000  # NX_COMPAT | TERMINAL_SERVER_AWARE
        if self.reloc_size:
            dll_chars |= 0x0040  # DYNAMIC_BASE

        opt = bytearray()
        opt += struct.pack('<HBB', magic, major_linker, minor_linker)
        opt += u32(size_code)
        opt += u32(size_init_data)
        opt += u32(size_uninit_data)
        opt += u32(addr_entry)
        opt += u32(base_of_code)
        opt += u64(image_base)
        opt += u32(section_align)
        opt += u32(file_align)
        opt += struct.pack('<HHHHHH', 6, 0, 0, 0, 6, 0)
        opt += u32(0)
        opt += u32(size_of_image)
        opt += u32(size_headers)
        opt += u32(0)
        opt += struct.pack('<HH', subsystem, dll_chars)
        opt += u64(0x100000)
        opt += u64(0x1000)
        opt += u64(0x100000)
        opt += u64(0x1000)
        opt += u32(0)
        opt += u32(16)

        # Data directories
        dirs = [(0, 0)] * 16
        dirs[0] = (self.export_rva, self.export_size)
        dirs[1] = (self.import_rva, self.import_size)
        resource = next((section for section in self.sections if section.name == '.rsrc'), None)
        if resource is not None:
            dirs[2] = (resource.virt_addr, len(resource.data))
            struct.pack_into('<I', resource.data, _RESOURCE_DATA_ENTRY, resource.virt_addr + _RESOURCE_PAYLOAD)
        dirs[5] = (self.reloc_rva, self.reloc_size)
        dirs[6] = (self.debug_rva, self.debug_size)
        for rva, sz in dirs:
            opt += u32(rva)
            opt += u32(sz)

        if len(opt) != 0xF0:
            raise RuntimeError(f"Optional header size mismatch: {len(opt)}")

        # Section headers
        sh = bytearray()
        for s in self.sections:
            nm = section_name_fields[s.name]
            sh += nm
            sh += u32(s.virt_size)
            sh += u32(s.virt_addr)
            sh += u32(s.raw_size)
            sh += u32(s.raw_addr)
            sh += u32(0)
            sh += u32(0)
            sh += u16(0)
            sh += u16(0)
            sh += u32(s.characteristics)

        image = bytearray()
        image += dos
        image += pe
        image += opt
        image += sh
        image = image.ljust(size_headers, b"\x00")

        for s in self.sections:
            blob = bytes(s.data).ljust(s.raw_size, b"\x00")
            if len(image) < s.raw_addr:
                image = image.ljust(s.raw_addr, b"\x00")
            if len(image) == s.raw_addr:
                image += blob
            else:
                image[s.raw_addr:s.raw_addr + len(blob)] = blob

        if symbol_table_offset:
            if len(image) < symbol_table_offset:
                image = image.ljust(symbol_table_offset, b'\0')
            struct.pack_into('<I', long_names, 0, len(long_names))
            image += long_names
        return bytes(image)


# ============================================================
# Import builder (.idata)
# ============================================================

KERNEL32 = 'kernel32.dll'
MSVCRT = 'msvcrt.dll'


def _exports(name: str, exports: list[tuple[str, int, int]], text_rva: int, base_rva: int) -> bytes:
    count = len(exports)
    funcs, names, ordinals = 40, 40 + 4 * count, 40 + 8 * count
    strings_off = 40 + 10 * count
    strings = bytearray(name.encode('ascii') + b'\0')
    func_table, name_table, ordinal_table = bytearray(), bytearray(), bytearray()
    for ordinal, (symbol, offset, _) in enumerate(sorted(exports)):
        func_table += u32(text_rva + offset)
        name_table += u32(base_rva + strings_off + len(strings))
        ordinal_table += u16(ordinal)
        strings += symbol.encode('ascii') + b'\0'
    directory = struct.pack('<IIHHIIIIIII', 0, 0, 0, 0, base_rva + strings_off, 1,
                            count, count, base_rva + funcs, base_rva + names, base_rva + ordinals)
    return directory + func_table + name_table + ordinal_table + strings


def build_exports(name: str, exports: list[tuple[str, int, int]], text_rva: int, base_rva: int) -> bytes:
    """Serialize the public exports of a full-runtime DLL."""
    return _exports(name, exports, text_rva, base_rva)


def build_base_relocations(relocations: list[int]) -> bytes:
    """Group absolute 64-bit pointer RVAs into PE loader relocation blocks.

    Code uses RIP-relative addressing; only pointers stored in data need
    IMAGE_REL_BASED_DIR64 fixups. Each block is padded to a DWORD boundary.
    """
    addresses = sorted(set(int(value) for value in relocations))
    if not addresses:
        return struct.pack('<IIHH', 0, 12, 0, 0)
    blocks = bytearray()
    index = 0
    while index < len(addresses):
        page = addresses[index] & ~0xFFF
        entries = bytearray()
        while index < len(addresses) and addresses[index] & ~0xFFF == page:
            address = addresses[index]
            if address < 0 or address > 0xFFFFFFF8:
                raise ValueError('PE base relocation lies outside the image RVA range')
            entries += u16(0xA000 | (address - page))
            index += 1
        if len(entries) % 4:
            entries += u16(0)  # IMAGE_REL_BASED_ABSOLUTE padding.
        blocks += struct.pack('<II', page, 8 + len(entries)) + entries
    return bytes(blocks)


def build_dll(text: bytes, name: str, exports: list[tuple[str, int, int]]) -> bytes:
    """Build a relocatable PE DLL containing only position-independent leaf functions."""
    pe = PEBuilder()
    pe.is_dll = True
    pe.image_base = 0x180000000
    code = pe.add_section('.text', text, 0x60000020)
    edata = pe.add_section('.edata', _exports(name, exports, 0, 0), 0x40000040)
    # An ABSOLUTE-only relocation block allows rebasing without fixing up any addresses.
    reloc = pe.add_section('.reloc', struct.pack('<IIHH', 0, 12, 0, 0), 0x42000040)
    pe.layout()
    edata.data[:] = _exports(name, exports, code.virt_addr, edata.virt_addr)
    reloc.data[:4] = u32(code.virt_addr)
    pe.export_rva, pe.export_size = edata.virt_addr, len(edata.data)
    pe.reloc_rva, pe.reloc_size = reloc.virt_addr, len(reloc.data)
    return pe.build()


def build_idata(imports: Dict[str, List[str]], base_rva: int) -> Tuple[bytes, int, int, Dict[Tuple[str, str], int]]:
    """Build a minimal `.idata` import section.

    The result contains:
    - Import directory table (IMAGE_IMPORT_DESCRIPTOR + null terminator)
    - Import Lookup Tables (ILT)
    - Import Address Tables (IAT)
    - DLL name strings
    - Hint/Name entries for imported functions

    Args:
        imports: Mapping of DLL name -> list of imported function names.
        base_rva: RVA where the `.idata` section will be placed in the image.

    Returns:
        A tuple ``(idata_bytes, import_dir_rva, idata_total_size, iat_symbol_rva)`` where:
        - ``idata_bytes``: complete `.idata` blob
        - ``import_dir_rva``: RVA of the import directory table
        - ``idata_total_size``: total blob size in bytes
        - ``iat_symbol_rva``: mapping ``(dll, func) -> RVA`` of the function's IAT slot
    """
    dlls = list(imports.keys())
    buf = bytearray()

    desc_count = len(dlls)
    desc_off = 0
    buf += b"\x00" * (20 * (desc_count + 1))

    def cur_rva() -> int:
        return base_rva + len(buf)

    ilt_rva: Dict[str, int] = {}
    iat_rva: Dict[str, int] = {}
    dll_name_rva: Dict[str, int] = {}
    hn_rva: Dict[Tuple[str, str], int] = {}
    iat_symbol_rva: Dict[Tuple[str, str], int] = {}

    # ILT
    for dll in dlls:
        ilt_rva[dll] = cur_rva()
        funcs = imports[dll]
        buf += b"\x00" * (8 * (len(funcs) + 1))

    # IAT
    for dll in dlls:
        iat_rva[dll] = cur_rva()
        funcs = imports[dll]
        base_iat = cur_rva()
        for i, f in enumerate(funcs):
            iat_symbol_rva[(dll, f)] = base_iat + i * 8
        buf += b"\x00" * (8 * (len(funcs) + 1))

    # DLL names
    for dll in dlls:
        dll_name_rva[dll] = cur_rva()
        buf += dll.encode('ascii') + b"\x00"

    # Hint/Name
    for dll in dlls:
        for f in imports[dll]:
            hn_rva[(dll, f)] = cur_rva()
            buf += u16(0) + f.encode('ascii') + b"\x00"
            if len(buf) % 2:
                buf += b"\x00"

    # Patch ILT/IAT entries
    for dll in dlls:
        funcs = imports[dll]
        ilt_start = ilt_rva[dll] - base_rva
        iat_start = iat_rva[dll] - base_rva
        for i, f in enumerate(funcs):
            entry = hn_rva[(dll, f)]
            buf[ilt_start + i * 8: ilt_start + i * 8 + 8] = u64(entry)
            buf[iat_start + i * 8: iat_start + i * 8 + 8] = u64(entry)

    # Import descriptors
    for idx, dll in enumerate(dlls):
        d_off = desc_off + idx * 20
        orig_first_thunk = ilt_rva[dll]
        name_rva = dll_name_rva[dll]
        first_thunk = iat_rva[dll]
        buf[d_off:d_off + 20] = struct.pack('<IIIII', orig_first_thunk, 0, 0, name_rva, first_thunk)

    import_dir_rva = base_rva + desc_off
    # import_dir_size = 20 * (desc_count + 1)

    return bytes(buf), import_dir_rva, len(buf), iat_symbol_rva
