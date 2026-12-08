"""Portable macOS output packaging and readable native-code diagnostics."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import tempfile


def publish_image(image, output):
    """Publish a completed signed image, preserving an earlier output on error."""
    executable = bundle_executable(output)
    parent = os.path.dirname(os.path.abspath(executable))
    descriptor, staging = tempfile.mkstemp(prefix='.mlc-macos-', dir=parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(image)
        if os.name != 'nt':
            mode = stat.S_IMODE(os.stat(executable).st_mode) if os.path.exists(executable) else 0o600
            os.chmod(staging, mode | ((mode & 0o444) >> 2))
        os.replace(staging, executable)
    finally:
        if os.path.exists(staging):
            os.unlink(staging)
    return executable


def object_directory(output):
    path = Path(output)
    stem = re.sub(r'[^A-Za-z0-9_.-]', '_', path.stem) or 'module'
    return path.parent / 'tmp' / stem


def write_objects(objects, output):
    from .darwin_objects import encode_object
    directory = object_directory(output)
    directory.mkdir(parents=True, exist_ok=True)
    for previous in directory.glob('*.mlo'):
        previous.unlink()
    paths = []
    for index, record in enumerate(objects):
        path = directory / (f'{index:06d}_fragment.mlo')
        path.write_bytes(encode_object(record))
        paths.append(path)
    return paths


def read_objects(directory):
    from .darwin_objects import decode_object
    def rank(path):
        prefix = path.name.split('_', 1)[0]
        return (int(prefix) if prefix.isdecimal() else 2147483647, path.name)
    paths = sorted(Path(directory).glob('*.mlo'), key=rank)
    if not paths:
        raise ValueError(f'no .mlo files found in object directory: {directory}')
    return [decode_object(path.read_bytes()) for path in paths]


def bundle_executable(output):
    path = Path(output)
    if path.suffix.lower() != '.app':
        return str(path)
    name = path.stem
    if not name or any(ord(c) < 32 for c in name):
        raise ValueError('macOS app name must be nonempty and contain no control characters')
    identifier = 'org.minilang.' + ''.join(chr(c) if 65 <= c <= 90 or 97 <= c <= 122 or 48 <= c <= 57 or c in (45, 46) else '-' for c in name.encode('utf-8'))
    contents = path / 'Contents'
    for directory in (path, contents, contents / 'MacOS', contents / 'Resources'):
        if directory.is_symlink():
            raise ValueError('app output directories must not be symbolic links')
        directory.mkdir(exist_ok=True)
    def xml(value):
        return value.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;').replace("'", '&apos;')
    pairs = [('CFBundleDevelopmentRegion', 'en'), ('CFBundleExecutable', name),
             ('CFBundleIdentifier', identifier), ('CFBundleInfoDictionaryVersion', '6.0'),
             ('CFBundleName', name), ('CFBundlePackageType', 'APPL'),
             ('CFBundleShortVersionString', '1.0'), ('CFBundleVersion', '1'),
             ('LSMinimumSystemVersion', '11.0'), ('NSPrincipalClass', 'NSApplication')]
    text = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n'
    for key, value in pairs:
        text += '<key>' + key + '</key><string>' + xml(value) + '</string>\n'
    text += '<key>NSHighResolutionCapable</key><true/>\n</dict></plist>\n'
    (contents / 'Info.plist').write_text(text, encoding='utf-8', newline='\n')
    (contents / 'PkgInfo').write_bytes(b'APPL????')
    return str(contents / 'MacOS' / name)


def write_diagnostics(cg, output, *, listing=None, labels=None,
                      show_addr=True, show_bytes=True, show_text=True, dump_data=False):
    layout, symbols = cg._darwin_layout, cg._darwin_symbols
    if labels:
        with open(labels, 'w', encoding='utf-8', newline='\n') as stream:
            stream.write(f'[section] __text raw={len(cg._darwin_text)}\n')
            stream.write(f'[section] __data raw={len(cg._darwin_data)}\n')
            for name, value in sorted(symbols.items(), key=lambda item: (item[1], item[0])):
                stream.write(f'[label] {name} {value}\n')
    if not listing:
        return
    with open(listing, 'w', encoding='utf-8', newline='\n') as stream:
        stream.write('; MiniLang native ARM64 Mach-O listing; .inst words are final relocated A64 instructions\n')
        at_labels = {}
        for name, offset in cg.asm.labels.items():
            at_labels.setdefault(offset, []).append(name)
        for offset in range(0, len(cg._darwin_text), 4):
            if show_text:
                for name in at_labels.get(offset, ()):
                    stream.write(name + ':\n')
            word = int.from_bytes(cg._darwin_text[offset:offset+4], 'little')
            columns = []
            if show_addr:
                columns.append(f'{layout.text_va + offset:016x}')
            if show_bytes:
                columns.append(cg._darwin_text[offset:offset+4].hex())
            if show_text:
                columns.append(f'.inst 0x{word:08x}')
            stream.write('  '.join(columns) + '\n')
        if dump_data:
            stream.write('; section __data\n')
            for offset in range(0, len(cg._darwin_data), 16):
                stream.write(f'{layout.data_va + offset:016x}  {cg._darwin_data[offset:offset+16].hex()}\n')
