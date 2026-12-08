"""Portable ARM64 MLO fragments and their native Mach-O linker.

The container is the established MiniLang MLO1/version-2 format. Architecture
is explicit in the object kind; ARM64 fixups retain their native kind and
signed addend. No linked executable is embedded and no host linker is used.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import bisect
import re
import struct
from types import SimpleNamespace

from .arm64 import Fixup
from .arm64_compat import Arm64Compat
from .data import RDataBuilder, DataBuilder, BssBuilder
from . import darwin_runtime


TARGET_PREFIX = 'macos-arm64:'
IMPORT_RECORD = 'macos-arm64:libSystem'
RELOCATIONS = frozenset(('jump', 'branch26', 'branch19', 'adr21',
                         'page21', 'pageoff12', 'pageoff_load8'))


@dataclass
class Object:
    kind: str
    module_file: str = ''
    entry_label: str = ''
    text: bytes = b''
    rdata: bytes = b''
    data: bytes = b''
    bss_size: int = 0
    asm_labels: dict[str, int] = field(default_factory=dict)
    asm_patches: list[tuple[int, str | int, str]] = field(default_factory=list)
    rdata_labels: dict[str, int] = field(default_factory=dict)
    rdata_patches: list[tuple[int, str | int, str]] = field(default_factory=list)
    data_labels: dict[str, int] = field(default_factory=dict)
    data_patches: list[tuple[int, str | int, str]] = field(default_factory=list)
    bss_labels: dict[str, int] = field(default_factory=dict)
    imports: list[tuple[str, list[str]]] = field(default_factory=list)


def relocation_kind(kind, addend=0):
    if kind not in RELOCATIONS or not isinstance(addend, int) or not -(1 << 60) <= addend < (1 << 60):
        raise ValueError('invalid ARM64 MLO relocation kind or addend')
    return f'arm64:{kind}:{addend}'


def parse_relocation(kind):
    match = re.fullmatch(r'arm64:([a-z0-9_]+):(-?(?:0|[1-9][0-9]*))', kind)
    if not match or match[1] not in RELOCATIONS:
        raise ValueError(f'unknown ARM64 MLO relocation: {kind}')
    addend = int(match[2])
    if not -(1 << 60) <= addend < (1 << 60):
        raise ValueError('ARM64 MLO relocation addend out of range')
    return match[1], addend


def encode_object(obj):
    """Encode a real relocatable object, interoperable with the ML compiler."""
    parts = []

    def u32(value):
        if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError('MLO integer outside unsigned 32-bit range')
        parts.append(struct.pack('<I', value))

    def blob(value):
        raw = bytes(value)
        u32(len(raw))
        parts.append(raw)

    def string(value):
        blob(value.encode('utf-8'))

    def labels(values):
        u32(len(values))
        for name, offset in values.items():
            string(name)
            u32(offset)

    def patches(values):
        u32(len(values))
        for offset, target, kind in values:
            u32(offset)
            u32(1 if isinstance(target, int) else 0)
            if isinstance(target, int):
                u32(target)
            else:
                string(target)
            string(kind)

    string('MLO1')
    u32(2)
    string(obj.kind)
    string(obj.module_file)
    string(obj.entry_label)
    for data in (obj.text, obj.rdata, obj.data):
        blob(data)
    u32(obj.bss_size)
    for group, fixups in ((obj.asm_labels, obj.asm_patches),
                           (obj.rdata_labels, obj.rdata_patches),
                           (obj.data_labels, obj.data_patches)):
        labels(group)
        patches(fixups)
    labels(obj.bss_labels)
    u32(len(obj.imports))
    for library, names in obj.imports:
        string(library)
        u32(len(names))
        for name in names:
            string(name)
    return b''.join(parts)


def decode_object(raw):
    """Read bounded MLO fields, rejecting truncated or ambiguous metadata."""
    raw = memoryview(raw)
    cursor = 0

    def u32():
        nonlocal cursor
        if cursor + 4 > len(raw):
            raise ValueError('truncated MiniLang object')
        result = struct.unpack_from('<I', raw, cursor)[0]
        cursor += 4
        return result

    def blob():
        nonlocal cursor
        count = u32()
        if count > len(raw) - cursor:
            raise ValueError('truncated MiniLang object section or string')
        result = bytes(raw[cursor:cursor + count])
        cursor += count
        return result

    def string():
        return blob().decode('utf-8')

    def count(minimum):
        result = u32()
        if result > (len(raw) - cursor) // minimum:
            raise ValueError('invalid MiniLang object record count')
        return result

    def labels():
        result = {}
        for _ in range(count(8)):
            name, offset = string(), u32()
            if not name or name in result:
                raise ValueError('empty or duplicate MiniLang object label')
            result[name] = offset
        return result

    def patches():
        result = []
        for _ in range(count(12)):
            offset, tag = u32(), u32()
            if tag not in (0, 1):
                raise ValueError('invalid MiniLang object patch target tag')
            target = string() if tag == 0 else u32()
            result.append((offset, target, string()))
        return result

    if string() != 'MLO1' or u32() != 2:
        raise ValueError('unsupported MiniLang object magic or version')
    result = Object(string(), string(), string(), blob(), blob(), blob(), u32())
    result.asm_labels, result.asm_patches = labels(), patches()
    result.rdata_labels, result.rdata_patches = labels(), patches()
    result.data_labels, result.data_patches = labels(), patches()
    result.bss_labels = labels()
    for _ in range(count(8)):
        library = string()
        names = [string() for _ in range(count(4))]
        result.imports.append((library, names))
    if cursor != len(raw):
        raise ValueError('trailing bytes in MiniLang object')
    return result


def from_codegen(cg):
    """Split unlinked code at function boundaries into canonical MLO objects.

    Python retains its existing whole-program code generation. Its emitted
    objects have separate function text and full unresolved relocations; the
    self-hosted compiler emits the same format while streaming function batches.
    """
    asm = cg.asm
    if getattr(asm, 'arch', None) != 'arm64':
        raise ValueError('ARM64 MLO emission requires the macOS ARM64 target')
    labels = asm.labels
    function_starts = sorted(set(offset for name, offset in labels.items()
                                 if name.startswith('fn_user_')))
    boundaries = {0, len(asm.buf)}
    # Batches are independent text fragments, as on the self-hosted compiler.
    boundaries.update(function_starts[::8])
    if function_starts:
        tail = [offset for name, offset in labels.items()
                if offset > function_starts[-1] and name.startswith('fn_')
                and not name.startswith(('fn_user_', 'fn_ret_', 'fn_defer_'))]
        if tail:
            boundaries.add(min(tail))
    else:
        tail = [offset for name, offset in labels.items() if name.startswith('fn_') and offset > 0]
        if tail:
            boundaries.add(min(tail))
    cuts = sorted(boundaries)
    result = []
    for index, (first, last) in enumerate(zip(cuts, cuts[1:])):
        kind = 'entry' if index == 0 else 'support' if index == len(cuts) - 2 else 'module'
        result.append(Object(TARGET_PREFIX + kind, str(getattr(cg, 'filename', '')),
                             '_start' if index == 0 else '', bytes(asm.buf[first:last]),
                             imports=[(IMPORT_RECORD, list(darwin_runtime.IMPORTS))]))
    if not result:
        raise ValueError('cannot emit an empty ARM64 object stream')
    for name, offset in labels.items():
        index = min(bisect.bisect_right(cuts, offset) - 1, len(result) - 1)
        result[index].asm_labels[name] = offset - cuts[index]
    for patch in asm.patches:
        index = bisect.bisect_right(cuts, patch.offset) - 1
        result[index].asm_patches.append((patch.offset - cuts[index], patch.label,
                                         relocation_kind(patch.kind, patch.addend)))
    # These are genuine data sections, not a Mach-O payload. Keeping the
    # canonical data stream in the entry object preserves existing alignments.
    entry = result[0]
    entry.rdata, entry.data, entry.bss_size = bytes(cg.rdata.data), bytes(cg.data.data), cg.bss.size
    entry.rdata_labels = {name: value[0] for name, value in cg.rdata.labels.items()}
    entry.data_labels, entry.bss_labels = dict(cg.data.labels), dict(cg.bss.labels)
    entry.rdata_patches, entry.data_patches = list(cg.rdata.patches), list(cg.data.patches)
    return result


def link_objects(objects):
    """Resolve independently serialized sections into a signed native image.

    The returned lightweight state supports macos_output.write_diagnostics.
    Every object is validated before any output path is touched by the caller.
    """
    objects = list(objects)
    if not objects:
        raise ValueError('no macOS MiniLang objects to link')
    state = SimpleNamespace(asm=Arm64Compat(), rdata=RDataBuilder(), data=DataBuilder(),
                            bss=BssBuilder(), debug_info=False)
    known = set()
    entry_count = 0
    all_patches = []

    def add_label(destination, name, offset, size, base, ranged=False):
        if not isinstance(name, str) or not name or name in known or name.startswith('__darwin_got_'):
            raise ValueError(f'duplicate or invalid macOS object symbol: {name}')
        if not isinstance(offset, int) or not 0 <= offset <= size:
            raise ValueError(f'macOS object symbol outside section: {name}')
        known.add(name)
        destination[name] = (base + offset, 0) if ranged else base + offset

    for index, obj in enumerate(objects):
        if obj.kind not in tuple(TARGET_PREFIX + name for name in ('entry', 'module', 'support')):
            raise ValueError('macOS linker requires macos-arm64 MLO objects')
        metadata = [names for library, names in obj.imports if library == IMPORT_RECORD]
        if len(metadata) != 1 or tuple(metadata[0]) != darwin_runtime.IMPORTS:
            raise ValueError('macOS MLO runtime import ABI does not match this compiler')
        if len(obj.text) % 4 or not isinstance(obj.bss_size, int) or obj.bss_size < 0:
            raise ValueError('invalid macOS object section size or text alignment')
        if obj.entry_label:
            if obj.entry_label != '_start' or '_start' not in obj.asm_labels:
                raise ValueError('invalid macOS object entry point')
            entry_count += 1
        offsets = (len(state.asm.buf), len(state.rdata.data), len(state.data.data), state.bss.size)
        sizes = (len(obj.text), len(obj.rdata), len(obj.data), obj.bss_size)
        for source, destination, base, size, ranged in (
            (obj.asm_labels, state.asm.labels, offsets[0], sizes[0], False),
            (obj.rdata_labels, state.rdata.labels, offsets[1], sizes[1], True),
            (obj.data_labels, state.data.labels, offsets[2], sizes[2], False),
            (obj.bss_labels, state.bss.labels, offsets[3], sizes[3], False)):
            for name, offset in source.items():
                add_label(destination, name, offset, size, base, ranged)
        state.asm.buf.extend(obj.text)
        state.rdata.data.extend(obj.rdata)
        state.data.data.extend(obj.data)
        state.bss.size += obj.bss_size

        def target_name(target):
            if isinstance(target, int):
                if not 0 <= target <= len(obj.text):
                    raise ValueError('local macOS relocation target outside object text')
                name = f'__mlo_local_{index}_{target}'
                if name not in state.asm.labels:
                    add_label(state.asm.labels, name, target, len(obj.text), offsets[0])
                return name
            if not isinstance(target, str) or not target:
                raise ValueError('invalid macOS MLO relocation target')
            return target

        occupied = set()
        for offset, target, encoded_kind in obj.asm_patches:
            kind, addend = parse_relocation(encoded_kind)
            width = 12 if kind == 'jump' else 4
            if not isinstance(offset, int) or offset < 0 or offset % 4 or offset + width > len(obj.text):
                raise ValueError('ARM64 MLO relocation outside text or misaligned')
            span = set(range(offset, offset + width, 4))
            if occupied & span:
                raise ValueError('overlapping ARM64 MLO relocation sites')
            occupied.update(span)
            name = target_name(target)
            state.asm.patches.append(Fixup(offsets[0] + offset, kind, name, addend))
            all_patches.append(name)
        for patches, destination, section_offset, size in (
            (obj.rdata_patches, state.rdata.patches, offsets[1], sizes[1]),
            (obj.data_patches, state.data.patches, offsets[2], sizes[2])):
            occupied = set()
            for offset, target, kind in patches:
                if kind != 'abs64' or not isinstance(offset, int) or offset < 0 or offset % 8 or offset + 8 > size:
                    raise ValueError('invalid macOS MLO absolute data relocation')
                if offset in occupied:
                    raise ValueError('duplicate macOS MLO data relocation site')
                occupied.add(offset)
                name = target_name(target)
                destination.append((section_offset + offset, name, kind))
                all_patches.append(name)
    if entry_count != 1:
        raise ValueError('macOS MLO link requires exactly one entry object')
    imports = {'__darwin_got_' + name for name in darwin_runtime.IMPORTS}
    for target in all_patches:
        if target not in known and target not in imports:
            raise ValueError(f'unresolved macOS MLO symbol: {target}')
    return darwin_runtime.build_image(state), state
