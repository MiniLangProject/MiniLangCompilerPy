"""Build a native Windows PDB from final MiniLang code and source locations.

MSVC's linker turns a small COFF/CodeView companion object into the PDB.  The
companion image is never executed; its .text bytes and offsets are checked
against the real PE image before its PDB signature is attached to that image.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .debug_info import collect_debug_records


def find_msvc_linker() -> str | None:
    """Find Microsoft's x64 linker without requiring a developer shell."""
    vswhere = Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')) / \
        'Microsoft Visual Studio/Installer/vswhere.exe'
    if vswhere.is_file():
        result = subprocess.run([str(vswhere), '-latest', '-products', '*',
                                 '-property', 'installationPath'],
                                capture_output=True, text=True, check=False)
        if result.returncode == 0:
            root = Path(result.stdout.strip())
            matches = sorted(root.glob('VC/Tools/MSVC/*/bin/Hostx64/x64/link.exe'), reverse=True)
            if matches:
                return str(matches[0])
    candidate = shutil.which('link.exe')
    return candidate if candidate and Path(candidate).name.lower() == 'link.exe' else None


def _record(kind: int, payload: bytes) -> bytes:
    body = bytearray(struct.pack('<H', kind) + payload)
    body += bytes((-len(body) - 2) % 4)
    if len(body) > 0xffff:
        raise ValueError('CodeView symbol record is too large')
    return struct.pack('<H', len(body)) + body


def _codeview(asm: Any) -> tuple[bytes, list[tuple[int, int, int]],
                                  list[tuple[str, int]]]:
    rows, functions = collect_debug_records(asm)
    files = list(dict.fromkeys([row[1] for row in rows] + [fn[3] for fn in functions]))
    file_ids = {name: index * 8 for index, name in enumerate(files)}
    data = bytearray(struct.pack('<I', 4))  # CV_SIGNATURE_C13
    relocations: list[tuple[int, int, int]] = []

    def subsection(kind: int, payload: bytes,
                   fields: tuple[tuple[int, int, int], ...] = ()) -> None:
        base = len(data) + 8
        data.extend(struct.pack('<II', kind, len(payload)))
        data.extend(payload)
        data.extend(bytes((-len(data)) % 4))
        relocations.extend((base + off, symbol, reloc) for off, symbol, reloc in fields)

    objname = _record(0x1101, struct.pack('<I', 0) + b'minilang-debug.obj\0')
    compile3 = _record(0x113c, struct.pack('<IH', 0, 0xd0) + bytes(16) + b'MiniLang\0')
    subsection(0xf1, objname + compile3)  # DEBUG_S_SYMBOLS

    symbols = [('mlstart', 0)]
    for name, start, end, filename, decl_line, _prologue, _frame in functions:
        symbol_id = len(symbols)
        symbols.append((name, start))
        size = end - start
        proc_payload = struct.pack('<IIIIIII', 0, 0, 0, size, 0, size, 0)
        proc_payload += struct.pack('<IHB', 0, 0, 0) + name.encode('utf-8') + b'\0'
        proc = _record(0x1110, proc_payload)  # S_GPROC32, type T_NOTYPE
        subsection(0xf1, proc + _record(0x0006, b''),
                   ((32, symbol_id, 0x000b), (36, symbol_id, 0x000a)))

        function_rows = [(off - start, file, line) for off, file, line, _col, _fn in rows
                         if start <= off < end]
        if not function_rows:
            function_rows = [(0, filename, decl_line)]
        by_file: dict[str, list[tuple[int, int]]] = {}
        for offset, file, line in function_rows:
            by_file.setdefault(file, []).append((offset, line))
        line_data = bytearray(struct.pack('<IHHI', 0, 0, 0, size))
        for file, file_rows in by_file.items():
            line_data += struct.pack('<III', file_ids[file], len(file_rows),
                                     12 + len(file_rows) * 8)
            for offset, line in file_rows:
                line_data += struct.pack('<II', offset,
                                         0x80000000 | (line & 0x00ffffff))
        subsection(0xf2, bytes(line_data),
                   ((0, symbol_id, 0x000b), (4, symbol_id, 0x000a)))

    checksums = bytearray()
    strings = bytearray(b'\0')
    for file in files:
        checksums += struct.pack('<IBBxx', len(strings), 0, 0)
        strings += file.replace('/', '\\').encode('utf-8') + b'\0'
    subsection(0xf4, bytes(checksums))  # DEBUG_S_FILECHKSMS
    subsection(0xf3, bytes(strings))  # DEBUG_S_STRINGTABLE
    return bytes(data), relocations, symbols


def _coff_object(text: bytes, codeview: bytes,
                 relocations: list[tuple[int, int, int]],
                 symbols: list[tuple[str, int]]) -> bytes:
    if len(relocations) > 0xffff:
        raise ValueError('too many CodeView relocations for one COFF object')
    headers = 20 + 2 * 40
    text_at = headers
    cv_at = (text_at + len(text) + 3) & ~3
    reloc_at = (cv_at + len(codeview) + 3) & ~3
    sym_at = reloc_at + len(relocations) * 10
    strings = bytearray(b'\0\0\0\0')
    symbol_bytes = bytearray()
    for name, offset in symbols:
        encoded = name.encode('utf-8')
        if len(encoded) <= 8:
            field = encoded.ljust(8, b'\0')
        else:
            field = struct.pack('<II', 0, len(strings))
            strings += encoded + b'\0'
        symbol_bytes += struct.pack('<8sIhHBB', field, int(offset), 1, 0, 2, 0)
    struct.pack_into('<I', strings, 0, len(strings))
    out = bytearray(struct.pack('<HHIIIHH', 0x8664, 2, 0, sym_at,
                                len(symbols), 0, 0))
    out += struct.pack('<8sIIIIIIHHI', b'.text\0\0\0', 0, 0, len(text),
                       text_at, 0, 0, 0, 0, 0x60000020)
    out += struct.pack('<8sIIIIIIHHI', b'.debug$S', 0, 0, len(codeview),
                       cv_at, reloc_at, 0, len(relocations), 0, 0x42000040)
    out += text
    out += bytes(cv_at - len(out)) + codeview
    out += bytes(reloc_at - len(out))
    for offset, symbol, kind in relocations:
        out += struct.pack('<IIH', offset, symbol, kind)
    out += symbol_bytes + strings
    return bytes(out)


def _pe_sections(image: bytes) -> tuple[int, list[tuple[bytes, int, int, int]]]:
    pe_offset = struct.unpack_from('<I', image, 0x3c)[0]
    if image[pe_offset:pe_offset + 4] != b'PE\0\0':
        raise ValueError('PDB companion link did not produce PE')
    section_count = struct.unpack_from('<H', image, pe_offset + 6)[0]
    opt_size = struct.unpack_from('<H', image, pe_offset + 20)[0]
    sections = []
    for index in range(section_count):
        at = pe_offset + 24 + opt_size + index * 40
        name = image[at:at + 8].rstrip(b'\0')
        size, rva, raw_size, raw_at = struct.unpack_from('<IIII', image, at + 8)
        sections.append((name, rva, max(size, raw_size), raw_at))
    return pe_offset + 24, sections


def _companion_rsds(image: bytes, text: bytes, expected_text_rva: int) -> bytes:
    opt_offset, sections = _pe_sections(image)
    text_section = next((sec for sec in sections if sec[0] == b'.text'), None)
    if text_section is None or text_section[1] != expected_text_rva:
        raise ValueError('PDB companion text RVA differs from MiniLang PE')
    if image[text_section[3]:text_section[3] + len(text)] != text:
        raise ValueError('PDB companion text bytes differ from MiniLang PE')

    debug_rva, debug_size = struct.unpack_from('<II', image, opt_offset + 112 + 6 * 8)
    for name, rva, size, raw_at in sections:
        if rva <= debug_rva < rva + size:
            directory_at = raw_at + debug_rva - rva
            break
    else:
        raise ValueError('PDB companion has no debug directory')
    for index in range(debug_size // 28):
        at = directory_at + index * 28
        kind, data_size, data_at = struct.unpack_from('<III', image, at + 12)
        data_at = struct.unpack_from('<I', image, at + 24)[0]
        if kind == 2 and image[data_at:data_at + 4] == b'RSDS':
            return image[data_at:data_at + data_size]
    raise ValueError('PDB companion has no CodeView signature')


def build_pdb_companion(asm: Any, text: bytes, output_exe: str,
                        text_rva: int, reference_path: str | None = None) -> bytes:
    """Write output PDB and return matching RSDS bytes for the real PE."""
    linker = find_msvc_linker()
    if linker is None:
        raise RuntimeError('MSVC link.exe is required for --pdb')
    pdb_path = os.path.splitext(output_exe)[0] + '.pdb'
    codeview, relocations, symbols = _codeview(asm)
    obj = _coff_object(text, codeview, relocations, symbols)
    with tempfile.TemporaryDirectory(prefix='mlc_pdb_') as temp:
        obj_path = Path(temp) / 'companion.obj'
        exe_path = Path(temp) / 'companion.exe'
        obj_path.write_bytes(obj)
        command = [linker, '/NOLOGO', '/NODEFAULTLIB', '/DEBUG:FULL',
                   '/INCREMENTAL:NO', '/OPT:NOREF', '/OPT:NOICF', '/FIXED',
                   '/DYNAMICBASE:NO', '/BASE:0x140000000', '/ENTRY:mlstart',
                   '/SUBSYSTEM:CONSOLE', '/MACHINE:X64',
                   f'/OUT:{exe_path}', f'/PDB:{Path(pdb_path).resolve()}', str(obj_path)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f'PDB link failed: {result.stdout} {result.stderr}'.strip())
        rsds = _companion_rsds(exe_path.read_bytes(), text, text_rva)
    path = os.path.abspath(reference_path or pdb_path)
    return rsds[:24] + path.encode('utf-8') + b'\0'
