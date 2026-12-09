"""Deterministic fixed-address ELF64 writer for Linux and MinUX x86-64.

Images without native imports stay completely static.  When MiniLang source
declares Linux ``extern`` functions, the writer adds the smallest useful
``PT_INTERP``/``PT_DYNAMIC`` payload and loader relocations for the compiler's
IAT-compatible function-pointer slots.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from .targets import elf_image_base, elf_interpreter
from .tools import u32
from typing import Iterable, Sequence


def _align(value: int, alignment: int) -> int:
    return (int(value) + alignment - 1) & -alignment


@dataclass(frozen=True)
class ELFLayout:
    """File offsets and image-relative virtual addresses for compiler sections."""

    base: int
    text_off: int
    rdata_off: int
    data_off: int
    dynamic_off: int
    bss_off: int


def plan_elf64(text_size: int, rdata_size: int, data_size: int, dynamic_size: int = 0, *, target: str = 'linux-x64') -> ELFLayout:
    """Return the stable page-aligned layout used by :func:`build_elf64`."""
    text_off = 0x1000
    rdata_off = _align(text_off + int(text_size), 0x1000)
    data_off = _align(rdata_off + int(rdata_size), 0x1000)
    dynamic_off = _align(data_off + int(data_size), 8)
    bss_off = _align(dynamic_off + int(dynamic_size), 16)
    return ELFLayout(elf_image_base(target), text_off, rdata_off, data_off, dynamic_off, bss_off)


@dataclass(frozen=True)
class DynamicImport:
    """One ELF symbol and the offset of its writable function-pointer slot."""

    library: str
    symbol: str
    slot_offset: int


@dataclass(frozen=True)
class _DynamicBlob:
    data: bytes
    interp_offset: int
    interp_size: int
    table_offset: int
    table_size: int


def _normalize_imports(imports: Iterable[DynamicImport | Sequence[object]]) -> list[DynamicImport]:
    """Normalize, validate and deterministically de-duplicate loader imports."""
    result: list[DynamicImport] = []
    seen: set[tuple[str, str, int]] = set()
    for raw in imports:
        if isinstance(raw, DynamicImport):
            item = raw
        else:
            item = DynamicImport(str(raw[0]), str(raw[1]), int(raw[2]))
        library = item.library.strip()
        symbol = item.symbol.strip()
        slot = int(item.slot_offset)
        if not library or not symbol or slot < 0:
            raise ValueError('invalid ELF dynamic import')
        key = (library, symbol, slot)
        if key not in seen:
            seen.add(key)
            result.append(DynamicImport(*key))
    return result


def _sysv_hash(symbol_count: int) -> bytes:
    # A one-bucket SysV hash table is compact and valid for any symbol count.
    chains = [0, *range(2, symbol_count + 1), 0] if symbol_count else [0]
    return struct.pack('<III', 1, symbol_count + 1, int(symbol_count > 0)) + b''.join(map(u32, chains))


def _program_header(kind: int, flags: int, off: int, addr: int, filesz: int, memsz: int, alignment: int) -> bytes:
    return struct.pack('<IIQQQQQQ', kind, flags, off, addr, addr, filesz, memsz, alignment)


def _dynamic_blob(imports: list[DynamicImport], *, image_base: int, data_off: int,
                  blob_off: int, target: str = 'linux-x64', runpath: str | None = None) -> _DynamicBlob:
    """Build dynamic strings, symbols, relocations and the ``DT_*`` table."""
    interp = elf_interpreter(target)
    blob = bytearray(interp)

    def align_blob(alignment: int) -> None:
        blob.extend(b'\x00' * (_align(len(blob), alignment) - len(blob)))

    libraries: list[str] = []
    symbols: list[str] = []
    for item in imports:
        if item.library not in libraries:
            libraries.append(item.library)
        if item.symbol not in symbols:
            symbols.append(item.symbol)

    align_blob(8)
    dynstr_off = len(blob)
    dynstr = bytearray(b'\x00')
    string_offsets: dict[str, int] = {}
    for value in libraries + symbols + ([runpath] if runpath else []):
        if value in string_offsets:
            continue
        string_offsets[value] = len(dynstr)
        dynstr += value.encode('utf-8') + b'\x00'
    blob += dynstr

    align_blob(8)
    dynsym_off = len(blob)
    blob += b'\x00' * 24
    symbol_indices: dict[str, int] = {}
    for index, symbol in enumerate(symbols, start=1):
        symbol_indices[symbol] = index
        blob += struct.pack('<IBBHQQ', string_offsets[symbol], 0x12, 0, 0, 0, 0)

    align_blob(8)
    hash_off = len(blob)
    blob += _sysv_hash(len(symbols))

    align_blob(8)
    rela_off = len(blob)
    for item in imports:
        relocation_offset = image_base + data_off + item.slot_offset
        relocation_info = (symbol_indices[item.symbol] << 32) | 6  # R_X86_64_GLOB_DAT
        blob += struct.pack('<QQq', relocation_offset, relocation_info, 0)
    rela_size = len(imports) * 24

    align_blob(8)
    table_off = len(blob)
    blob_addr = image_base + blob_off
    entries: list[tuple[int, int]] = []
    entries.extend((1, string_offsets[library]) for library in libraries)  # DT_NEEDED
    if runpath:
        entries.append((29, string_offsets[runpath]))  # DT_RUNPATH
    entries.extend((
        (4, blob_addr + hash_off),       # DT_HASH
        (5, blob_addr + dynstr_off),     # DT_STRTAB
        (6, blob_addr + dynsym_off),     # DT_SYMTAB
        (10, len(dynstr)),               # DT_STRSZ
        (11, 24),                        # DT_SYMENT
        (7, blob_addr + rela_off),       # DT_RELA
        (8, rela_size),                  # DT_RELASZ
        (9, 24),                         # DT_RELAENT
        (0, 0),                          # DT_NULL
    ))
    for tag, value in entries:
        blob += struct.pack('<qQ', tag, value)
    return _DynamicBlob(bytes(blob), 0, len(interp), table_off, len(entries) * 16)


def dynamic_size(imports: Iterable[DynamicImport | Sequence[object]], *, target: str = 'linux-x64', runpath: str | None = None) -> int:
    """Return the loader-metadata size needed by an import set."""
    normalized = _normalize_imports(imports)
    if not normalized:
        return 0
    return len(_dynamic_blob(normalized, image_base=0, data_off=0, blob_off=0, target=target, runpath=runpath).data)


def build_elf64(text: bytes, rdata: bytes, data: bytes, bss_size: int, *, entry_offset: int = 0,
                imports: Iterable[DynamicImport | Sequence[object]] = (), target: str = 'linux-x64',
                debug_sections: dict[str, bytes] | None = None,
                debug_functions: Sequence[tuple[str, int, int]] = (), runpath: str | None = None) -> bytes:
    """Build a static or minimally dynamic ET_EXEC image."""
    normalized_imports = _normalize_imports(imports)
    dyn_size = dynamic_size(normalized_imports, target=target, runpath=runpath)
    layout = plan_elf64(len(text), len(rdata), len(data), dyn_size, target=target)
    dynamic_info = (_dynamic_blob(normalized_imports, image_base=layout.base, data_off=layout.data_off,
                                  blob_off=layout.dynamic_off, target=target, runpath=runpath) if normalized_imports else None)
    dynamic = dynamic_info.data if dynamic_info is not None else b''
    phnum = 6 if normalized_imports else 4
    header_size = 64 + phnum * 56
    if header_size > layout.text_off:
        raise ValueError('ELF headers overlap .text')

    ident = b'\x7fELF' + bytes((2, 1, 1, 0)) + b'\x00' * 8
    ehdr = ident + struct.pack(
        '<HHIQQQIHHHHHH',
        2, 62, 1, layout.base + layout.text_off + int(entry_offset),
        64, 0, 0, 64, 56, phnum, 0, 0, 0,
    )

    def ph(kind: int, flags: int, off: int, filesz: int, memsz: int, alignment: int = 0x1000) -> bytes:
        return _program_header(kind, flags, off, layout.base + off, filesz, memsz, alignment)

    headers = bytearray(ehdr)
    if dynamic_info is not None:
        headers += ph(3, 4, layout.dynamic_off + dynamic_info.interp_offset,
                      dynamic_info.interp_size, dynamic_info.interp_size, 1)
    headers += ph(1, 4, 0, layout.text_off, layout.text_off)
    headers += ph(1, 5, layout.text_off, len(text), len(text))
    headers += ph(1, 4, layout.rdata_off, len(rdata), len(rdata))
    data_filesz = layout.bss_off - layout.data_off
    headers += ph(1, 6, layout.data_off, data_filesz, data_filesz + int(bss_size))
    if dynamic_info is not None:
        headers += ph(2, 6, layout.dynamic_off + dynamic_info.table_offset,
                      dynamic_info.table_size, dynamic_info.table_size, 8)

    out = headers
    out += b'\x00' * (layout.text_off - len(out))
    out += text
    out += b'\x00' * (layout.rdata_off - len(out))
    out += rdata
    out += b'\x00' * (layout.data_off - len(out))
    out += data
    out += b'\x00' * (layout.dynamic_off - len(out))
    out += dynamic
    out += b'\x00' * (layout.bss_off - len(out))
    if debug_sections:
        # Debug sections are non-allocatable and live after all PT_LOAD data.
        # The normal image deliberately has no section table; only debug builds
        # add one, preserving byte-for-byte release output.
        names = ['', '.text', '.rdata', '.data', '.bss']
        if dynamic_info is not None:
            names.append('.dynamic')
        names += ['.debug_abbrev', '.debug_info', '.debug_line', '.debug_frame',
                  '.symtab', '.strtab', '.shstrtab']
        indices = {name: index for index, name in enumerate(names)}
        sh_names = bytearray(b'\0')
        name_offsets = {'': 0}
        for name in names[1:]:
            name_offsets[name] = len(sh_names)
            sh_names += name.encode('ascii') + b'\0'
        symbols = bytearray(24)
        strings = bytearray(b'\0')
        for name, start, size in debug_functions:
            name_off = len(strings)
            strings += str(name).encode('utf-8') + b'\0'
            symbols += struct.pack('<IBBHQQ', name_off, 0x12, 0, 1,
                                   layout.base + layout.text_off + int(start), int(size))
        payloads = {**debug_sections, '.symtab': bytes(symbols),
                    '.strtab': bytes(strings), '.shstrtab': bytes(sh_names)}
        offsets: dict[str, int] = {}
        for name in ('.debug_abbrev', '.debug_info', '.debug_line', '.debug_frame',
                     '.symtab', '.strtab', '.shstrtab'):
            alignment = 8 if name == '.symtab' else 1
            out += b'\0' * (_align(len(out), alignment) - len(out))
            offsets[name] = len(out)
            out += payloads[name]
        out += b'\0' * (_align(len(out), 8) - len(out))
        shoff = len(out)

        def sh(name: str, kind: int, flags: int, address: int, offset: int,
               size: int, link: int = 0, info: int = 0, alignment: int = 1,
               entsize: int = 0) -> bytes:
            return struct.pack('<IIQQQQIIQQ', name_offsets[name], kind, flags,
                               address, offset, size, link, info, alignment, entsize)

        out += bytes(64)
        out += sh('.text', 1, 6, layout.base + layout.text_off, layout.text_off, len(text))
        out += sh('.rdata', 1, 2, layout.base + layout.rdata_off, layout.rdata_off, len(rdata))
        out += sh('.data', 1, 3, layout.base + layout.data_off, layout.data_off, len(data))
        out += sh('.bss', 8, 3, layout.base + layout.bss_off, layout.bss_off, bss_size)
        if dynamic_info is not None:
            dynamic_table_off = layout.dynamic_off + dynamic_info.table_offset
            out += sh('.dynamic', 6, 3, layout.base + dynamic_table_off,
                      dynamic_table_off, dynamic_info.table_size, alignment=8, entsize=16)
        for name in ('.debug_abbrev', '.debug_info', '.debug_line', '.debug_frame'):
            out += sh(name, 1, 0, 0, offsets[name], len(payloads[name]))
        out += sh('.symtab', 2, 0, 0, offsets['.symtab'], len(symbols),
                  link=indices['.strtab'], info=1, alignment=8, entsize=24)
        out += sh('.strtab', 3, 0, 0, offsets['.strtab'], len(strings))
        out += sh('.shstrtab', 3, 0, 0, offsets['.shstrtab'], len(sh_names))
        struct.pack_into('<Q', out, 40, shoff)
        struct.pack_into('<HHH', out, 58, 64, len(names), indices['.shstrtab'])
    return bytes(out)


def build_shared_elf64(text: bytes, name: str, exports: list[tuple[str, int, int]]) -> bytes:
    """Build a dependency-free SysV ELF64 shared object for Linux and MinUX."""
    page = 0x1000
    text_off = page
    strings_off = _align(text_off + len(text), page)
    strings = bytearray(b'\0' + name.encode('ascii') + b'\0')
    symbols = bytearray(24)
    for symbol, offset, size in exports:
        symbols += struct.pack('<IBBHQQ', len(strings), 0x12, 0, 1, text_off + offset, size)
        strings += symbol.encode('ascii') + b'\0'
    symbols_off = _align(strings_off + len(strings), 8)
    hash_table = _sysv_hash(len(exports))
    hash_off = symbols_off + len(symbols)
    dynamic_off = _align(hash_off + len(hash_table), page)
    tags = [(4, hash_off), (5, strings_off), (6, symbols_off), (10, len(strings)),
            (11, 24), (14, 1), (0, 0)]  # HASH, STRTAB, SYMTAB, STRSZ, SYMENT, SONAME, NULL
    dynamic = b''.join(struct.pack('<QQ', *entry) for entry in tags)

    section_names = b'\0.text\0.dynstr\0.dynsym\0.hash\0.dynamic\0.shstrtab\0'
    section_names_off = dynamic_off + len(dynamic)
    sections_off = _align(section_names_off + len(section_names), 8)

    def section(label: bytes, kind: int, flags: int, off: int, size: int, align: int,
                link: int = 0, info: int = 0, entsize: int = 0) -> bytes:
        return struct.pack('<IIQQQQIIQQ', section_names.index(label + b'\0'), kind, flags,
                           off if flags else 0, off, size, link, info, align, entsize)

    sections = (bytes(64) + section(b'.text', 1, 6, text_off, len(text), 1)
                + section(b'.dynstr', 3, 2, strings_off, len(strings), 1)
                + section(b'.dynsym', 11, 2, symbols_off, len(symbols), 8, 2, 1, 24)
                + section(b'.hash', 5, 2, hash_off, len(hash_table), 4, 3, 0, 4)
                + section(b'.dynamic', 6, 3, dynamic_off, len(dynamic), 8, 2, 0, 16)
                + section(b'.shstrtab', 3, 0, section_names_off, len(section_names), 1))
    segments = [
        (1, 4, 0, page, page), (1, 5, text_off, len(text), page),
        (1, 4, strings_off, hash_off + len(hash_table) - strings_off, page),
        (1, 6, dynamic_off, len(dynamic), page), (2, 6, dynamic_off, len(dynamic), 8),
        (0x6474E551, 6, 0, 0, 16),  # PT_GNU_STACK
    ]
    ident = b'\x7fELF' + bytes((2, 1, 1)) + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH', 3, 62, 1, 0, 64, sections_off, 0,
                                 64, 56, len(segments), 64, 7, 6)
    header += b''.join(_program_header(kind, flags, off, off, size, size, alignment)
                       for kind, flags, off, size, alignment in segments)
    image = bytearray(sections_off + len(sections))
    for offset, content in ((0, header), (text_off, text), (strings_off, strings),
                            (symbols_off, symbols), (hash_off, hash_table), (dynamic_off, dynamic),
                            (section_names_off, section_names), (sections_off, sections)):
        image[offset:offset + len(content)] = content
    return bytes(image)


@dataclass(frozen=True)
class _SharedDynamicBlob:
    data: bytes
    table_offset: int
    table_size: int
    strings_offset: int
    strings_size: int
    symbols_offset: int
    symbols_size: int
    hash_offset: int
    hash_size: int
    rela_offset: int
    rela_size: int


def plan_shared_elf64(text_size: int, rdata_size: int, data_size: int,
                      dynamic_size: int) -> ELFLayout:
    """Plan a load-address-independent image using the normal section offsets."""
    normal = plan_elf64(text_size, rdata_size, data_size, dynamic_size)
    return ELFLayout(0, normal.text_off, normal.rdata_off, normal.data_off,
                     normal.dynamic_off, normal.bss_off)


def _shared_dynamic_blob(name: str, exports: Sequence[tuple[str, int, int]],
                         imports: list[DynamicImport], relative_relocations: Sequence[Sequence[int]],
                         text_off: int, data_off: int, blob_off: int,
                         init_offset: int, runpath: str | None = None) -> _SharedDynamicBlob:
    """Serialize exports, dependencies and loader-applied data-pointer fixups."""
    libraries = list(dict.fromkeys(item.library for item in imports))
    imported_symbols = list(dict.fromkeys(item.symbol for item in imports))
    strings = bytearray(b'\0')
    offsets: dict[str, int] = {}
    for value in [name, *libraries, *(item[0] for item in exports), *imported_symbols, *([runpath] if runpath else [])]:
        if value not in offsets:
            if '\0' in value:
                raise ValueError('ELF names cannot contain NUL')
            offsets[value] = len(strings)
            strings += value.encode('utf-8') + b'\0'
    blob = bytearray(strings)
    blob += b'\0' * (_align(len(blob), 8) - len(blob))
    symbols_off = len(blob)
    blob += bytes(24)
    for symbol, offset, size in exports:
        blob += struct.pack('<IBBHQQ', offsets[symbol], 0x12, 0, 1,
                            text_off + int(offset), int(size))
    import_indices: dict[str, int] = {}
    for index, symbol in enumerate(imported_symbols, len(exports) + 1):
        import_indices[symbol] = index
        blob += struct.pack('<IBBHQQ', offsets[symbol], 0x12, 0, 0, 0, 0)
    symbols_size = len(blob) - symbols_off
    hash_off = len(blob)
    hash_table = _sysv_hash(len(exports) + len(imported_symbols))
    blob += hash_table
    blob += b'\0' * (_align(len(blob), 8) - len(blob))
    rela_off = len(blob)
    for offset, addend in relative_relocations:
        blob += struct.pack('<QQq', int(offset), 8, int(addend))  # R_X86_64_RELATIVE.
    for item in imports:
        blob += struct.pack('<QQq', data_off + item.slot_offset,
                            (import_indices[item.symbol] << 32) | 6, 0)
    rela_size = len(blob) - rela_off
    table_off = len(blob)
    tags = [(1, offsets[library]) for library in libraries]
    if runpath:
        tags.append((29, offsets[runpath]))
    tags += [(4, blob_off + hash_off), (5, blob_off), (6, blob_off + symbols_off),
             (10, len(strings)), (11, 24), (14, offsets[name]),
             (7, blob_off + rela_off), (8, rela_size), (9, 24)]
    if relative_relocations:
        tags.append((0x6FFFFFF9, len(relative_relocations)))  # DT_RELACOUNT.
    if init_offset >= 0:
        tags.append((12, text_off + init_offset))  # DT_INIT, native no-argument ABI.
    tags.append((0, 0))
    for tag, value in tags:
        blob += struct.pack('<QQ', tag, value)
    return _SharedDynamicBlob(bytes(blob), table_off, len(tags) * 16, 0,
                              len(strings), symbols_off, symbols_size,
                              hash_off, len(hash_table), rela_off, rela_size)


def shared_dynamic_size(name: str, exports: Sequence[tuple[str, int, int]],
                         imports: Iterable[DynamicImport | Sequence[object]],
                         relative_count: int, init_offset: int = -1, runpath: str | None = None) -> int:
    """Measure metadata before code/data labels have their final RVAs."""
    if relative_count < 0:
        raise ValueError('negative ELF relative relocation count')
    base_size = len(_shared_dynamic_blob(name, exports, _normalize_imports(imports),
                                        (), 0, 0, 0, init_offset, runpath).data)
    return base_size + relative_count * 24 + (16 if relative_count else 0)


def build_runtime_shared_elf64(text: bytes, rdata: bytes, data: bytes, bss_size: int,
                               name: str, exports: Sequence[tuple[str, int, int]],
                               imports: Iterable[DynamicImport | Sequence[object]],
                               relative_relocations: Sequence[Sequence[int]],
                               init_offset: int = -1, runpath: str | None = None) -> bytes:
    """Build a relocatable shared object containing the normal MiniLang runtime.

    Executable code remains RX throughout loading. Constant data is writable
    while the dynamic loader applies its relative pointer relocations, then
    PT_GNU_RELRO restores its read-only protection. No text relocations or
    interpreter/process entry point are required.
    """
    imports = _normalize_imports(imports)
    dyn_size = shared_dynamic_size(name, exports, imports, len(relative_relocations), init_offset, runpath)
    layout = plan_shared_elf64(len(text), len(rdata), len(data), dyn_size)
    dynamic = _shared_dynamic_blob(name, exports, imports, relative_relocations,
                                   layout.text_off, layout.data_off, layout.dynamic_off, init_offset, runpath)
    for offset, _addend in relative_relocations:
        if not (layout.rdata_off <= offset <= layout.rdata_off + len(rdata) - 8
                or layout.data_off <= offset <= layout.data_off + len(data) - 8):
            raise ValueError('ELF relative relocation must reference an initialized data pointer')
    for item in imports:
        if item.slot_offset > len(data) - 8:
            raise ValueError('ELF import slot lies outside initialized data')
    for _symbol, offset, size in exports:
        if offset < 0 or size < 0 or offset + size > len(text):
            raise ValueError('ELF export lies outside executable text')
    if init_offset >= len(text):
        raise ValueError('ELF initializer lies outside executable text')

    segments = [
        (1, 4, 0, layout.text_off, layout.text_off, 0x1000),
        (1, 5, layout.text_off, len(text), len(text), 0x1000),
    ]
    if rdata:
        segments.append((1, 6, layout.rdata_off, len(rdata), len(rdata), 0x1000))
    data_filesz = layout.bss_off - layout.data_off
    segments += [(1, 6, layout.data_off, data_filesz, data_filesz + bss_size, 0x1000),
                 (2, 6, layout.dynamic_off + dynamic.table_offset,
                  dynamic.table_size, dynamic.table_size, 8),
                 (0x6474E551, 6, 0, 0, 0, 16)]  # PT_GNU_STACK, non-executable.
    if rdata:
        relro_size = layout.data_off - layout.rdata_off
        segments.append((0x6474E552, 4, layout.rdata_off, relro_size, relro_size, 1))

    names = ['', '.text', '.rdata', '.data', '.bss', '.dynstr', '.dynsym',
             '.hash', '.rela.dyn', '.dynamic', '.shstrtab']
    name_offsets: dict[str, int] = {}
    section_names = bytearray()
    for value in names:
        name_offsets[value] = len(section_names)
        section_names += value.encode('ascii') + b'\0'
    section_names_off = layout.bss_off
    sections_off = _align(section_names_off + len(section_names), 8)

    def sh(label: str, kind: int, flags: int, off: int, size: int, alignment: int,
           link: int = 0, info: int = 0, entsize: int = 0) -> bytes:
        return struct.pack('<IIQQQQIIQQ', name_offsets[label], kind, flags,
                           off if flags & 2 else 0, off, size, link, info, alignment, entsize)

    sections = bytes(64)
    sections += sh('.text', 1, 6, layout.text_off, len(text), 16)
    sections += sh('.rdata', 1, 2, layout.rdata_off, len(rdata), 8)
    sections += sh('.data', 1, 3, layout.data_off, len(data), 8)
    sections += sh('.bss', 8, 3, layout.bss_off, bss_size, 16)
    sections += sh('.dynstr', 3, 2, layout.dynamic_off, dynamic.strings_size, 1)
    sections += sh('.dynsym', 11, 2, layout.dynamic_off + dynamic.symbols_offset,
                   dynamic.symbols_size, 8, 5, 1, 24)
    sections += sh('.hash', 5, 2, layout.dynamic_off + dynamic.hash_offset,
                   dynamic.hash_size, 4, 6, 0, 4)
    sections += sh('.rela.dyn', 4, 2, layout.dynamic_off + dynamic.rela_offset,
                   dynamic.rela_size, 8, 6, 0, 24)
    sections += sh('.dynamic', 6, 3, layout.dynamic_off + dynamic.table_offset,
                   dynamic.table_size, 8, 5, 0, 16)
    sections += sh('.shstrtab', 3, 0, section_names_off, len(section_names), 1)

    ident = b'\x7fELF' + bytes((2, 1, 1)) + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH', 3, 62, 1, 0, 64, sections_off,
                                 0, 64, 56, len(segments), 64, len(names), len(names) - 1)
    header += b''.join(_program_header(kind, flags, off, off, filesz, memsz, alignment)
                       for kind, flags, off, filesz, memsz, alignment in segments)
    if len(header) > layout.text_off:
        raise ValueError('ELF headers overlap .text')
    image = bytearray(sections_off + len(sections))
    for offset, content in ((0, header), (layout.text_off, text), (layout.rdata_off, rdata),
                            (layout.data_off, data), (layout.dynamic_off, dynamic.data),
                            (section_names_off, section_names), (sections_off, sections)):
        image[offset:offset + len(content)] = content
    return bytes(image)
