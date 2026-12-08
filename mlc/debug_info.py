"""Minimal DWARF v2 source locations for native MiniLang debug builds.

The records are deliberately derived from final assembler labels.  A source
location recorded before local branch relaxation would otherwise drift away
from the instruction to which it belongs.
"""

from __future__ import annotations

import os
import struct
from typing import Any


def _uleb(value: int) -> bytes:
    value = int(value)
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _sleb(value: int) -> bytes:
    value = int(value)
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        more = not ((value == 0 and not (byte & 0x40)) or
                    (value == -1 and (byte & 0x40)))
        out.append(byte | (0x80 if more else 0))
        if not more:
            return bytes(out)


def _string(value: str) -> bytes:
    return str(value).encode('utf-8') + b'\0'


def _unit(payload: bytes) -> bytes:
    return struct.pack('<I', len(payload)) + payload


def collect_debug_records(asm: Any) -> tuple[list[tuple[int, str, int, int, str]],
                                             list[tuple[str, int, int, str, int, int, int]]]:
    """Return final text offsets and source backed function ranges."""
    rows = []
    for label, filename, line, column, function in asm.debug_locations:
        offset = asm.labels.get(label)
        if offset is not None and 0 <= offset < len(asm.buf) and line > 0:
            rows.append((int(offset), str(filename).replace('\\', '/'),
                         int(line), int(column), str(function)))
    rows.sort(key=lambda row: row[0])
    # A zero length instruction span can acquire several locations.  The first
    # one describes the source expression that caused the emitted instruction.
    unique = []
    for row in rows:
        if not unique or row[0] != unique[-1][0]:
            unique.append(row)

    functions = []
    for first, last, name, filename, line, prologue, frame_size in asm.debug_functions:
        start, end, prologue_end = (asm.labels.get(first), asm.labels.get(last),
                                    asm.labels.get(prologue))
        if (start is not None and end is not None and prologue_end is not None
                and end > start and line > 0):
            functions.append((name, int(start), int(end),
                              filename.replace('\\', '/'), line,
                              int(prologue_end), int(frame_size)))
    return unique, functions


def build_dwarf(asm: Any, text_address: int) -> tuple[dict[str, bytes],
                                                       list[tuple[str, int, int]]]:
    """Build line and function DIEs from final code offsets."""
    rows, functions = collect_debug_records(asm)
    if not rows:
        return {}, []
    files = list(dict.fromkeys([row[1] for row in rows] + [fn[3] for fn in functions]))
    file_ids = {name: index + 1 for index, name in enumerate(files)}

    # DWARF 2 line program: one monotonically increasing address sequence.
    line_header = bytearray((1, 1, 251, 14, 10))  # min_inst, default_stmt, -5, range, opcode_base
    line_header += bytes((0, 1, 1, 1, 1, 0, 0, 0, 1))
    line_header += b'\0'  # no include directories
    for filename in files:
        line_header += _string(filename) + b'\0\0\0'  # dir index, mtime, length
    line_header += b'\0'
    program = bytearray(b'\0\x09\x02' + struct.pack('<Q', text_address + rows[0][0]))
    address, line, file_id = rows[0][0], 1, 1
    for offset, filename, row_line, _column, _function in rows:
        if offset > address:
            program += b'\x02' + _uleb(offset - address)  # DW_LNS_advance_pc
            address = offset
        next_file = file_ids[filename]
        if next_file != file_id:
            program += b'\x04' + _uleb(next_file)  # DW_LNS_set_file
            file_id = next_file
        if row_line != line:
            program += b'\x03' + _sleb(row_line - line)  # DW_LNS_advance_line
            line = row_line
        program += b'\x01'  # DW_LNS_copy
    sequence_end = max((end for _name, _start, end, _file, _line, _prologue, _frame in functions),
                       default=len(asm.buf))
    sequence_end = max(sequence_end, address + 1)
    if sequence_end > address:
        program += b'\x02' + _uleb(sequence_end - address)
    program += b'\0\x01\x01'  # DW_LNE_end_sequence
    line_payload = struct.pack('<H', 2) + struct.pack('<I', len(line_header)) + line_header + program

    # One compilation unit with one subprogram DIE per emitted user function.
    # Attribute/form pairs: name/string, comp_dir/string, stmt_list/data4,
    # low_pc/addr, high_pc/addr, language/data2.
    abbrev = bytearray(b'\x01\x11\x01')
    abbrev += bytes((0x03, 0x08, 0x1b, 0x08, 0x10, 0x06,
                     0x11, 0x01, 0x12, 0x01, 0x13, 0x05, 0, 0))
    # subprogram: name/string, decl_file/data2, decl_line/data4,
    # low_pc/addr, high_pc/addr, external/flag.
    abbrev += bytes((0x02, 0x2e, 0x00, 0x03, 0x08, 0x3a, 0x05,
                     0x3b, 0x06, 0x11, 0x01, 0x12, 0x01, 0x3f, 0x0c, 0, 0, 0))
    info = bytearray(struct.pack('<HIB', 2, 0, 8))
    info += b'\x01' + _string(os.path.basename(files[0])) + _string(os.path.dirname(files[0]))
    info += struct.pack('<IQQH', 0, text_address + rows[0][0],
                        text_address + sequence_end, 0x0002)  # DW_LANG_C
    for name, start, end, filename, decl_line, _prologue, _frame in functions:
        info += b'\x02' + _string(name)
        info += struct.pack('<HIQQB', file_ids[filename], decl_line,
                            text_address + start, text_address + end, 1)
    info += b'\0'
    sections = {
        '.debug_abbrev': bytes(abbrev),
        '.debug_info': _unit(bytes(info)),
        '.debug_line': _unit(bytes(line_payload)),
    }
    # DWARF CFI for the Win64-style MiniLang function prologue: five saved
    # registers and one fixed-size local frame.  This makes source backtraces
    # reliable even though the generated functions do not use RBP frames.
    cie_body = bytearray(struct.pack('<I', 0xffffffff) + b'\x01\0')
    arm64 = getattr(asm, 'arch', '') == 'arm64'
    cie_body += _uleb(1) + _sleb(-8) + bytes((30 if arm64 else 16,))
    cie_body += (b'\x0c\x04\x08\x9e\x01\x14\x04\x00' if arm64
                 else b'\x0c\x07\x08\x90\x01')
    # ARM uses the private logical stack x4. Recover the caller's x4 as CFA;
    # the saved continuation is at CFA-8 and is exposed as return register x30.
    cie_body += b'\0' * ((-len(cie_body) - 4) % 4)
    cie = bytearray(_unit(bytes(cie_body)))
    frames = bytearray(cie)
    for _name, start, end, _file, _line, prologue_end, frame_size in functions:
        if frame_size < 0:  # Entry has no ordinary call frame or return address.
            continue
        instructions = b'\x04' + struct.pack('<I', prologue_end - start)
        instructions += b'\x0e' + _uleb(frame_size + 48)  # CFA after five pushes
        if arm64:
            for reg, slot in ((3, 2), (12, 3), (13, 4), (14, 5), (15, 6)):
                instructions += bytes((0x80 | reg, slot))
        fde_body = struct.pack('<IQQ', 0, text_address + start, end - start) + instructions
        fde_body += b'\0' * ((-len(fde_body) - 4) % 4)
        frames += _unit(fde_body)
    sections['.debug_frame'] = bytes(frames)
    return sections, [(name, start, end - start) for name, start, end, _, _, _, _ in functions]
