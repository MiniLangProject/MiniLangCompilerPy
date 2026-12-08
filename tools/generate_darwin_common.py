#!/usr/bin/env python3
"""Regenerate the self-hosted Darwin common runtime as native macro operations.

Run from either directory with the two compiler checkouts next to one another:
  python3 tools/generate_darwin_common.py --check
  python3 tools/generate_darwin_common.py --ml-root /path/to/MiniLangCompilerML

This is a development generator, not a build/runtime dependency. It records
the shared runtime emitter's operations and preserves complete opcode macros;
it never embeds an executable x64 runtime blob in the ARM64 output.
"""
from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mlc import linux_runtime
from mlc.asm import Asm
from mlc.data import DataBuilder, RDataBuilder


class Recorder:
    def __init__(self):
        self.operations = []
        self.labels = {}

    def __getattr__(self, name):
        def record(*args, **kwargs):
            if name == 'mark':
                self.labels[args[0]] = 0
            signature = inspect.signature(getattr(Asm, name))
            bound = signature.bind(None, *args, **kwargs)
            bound.apply_defaults()
            self.operations.append((name, list(bound.arguments.values())[1:]))
        return record


class Context:
    target = 'macos-arm64'

    def __init__(self):
        self.extern_sigs = {}
        self.asm = Recorder()
        self.data = DataBuilder()
        self.rdata = RDataBuilder()


def literal(value):
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, bytes):
        return 'fromHex(' + json.dumps(value.hex()) + ')'
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if value is None:
        return 'void'
    return str(value)


def generate(ml_root):
    cg = Context()
    linux_runtime.emit_linux_runtime(cg)
    lines = ['''//! Shared managed-runtime operations lowered directly to A64.
// Generated from MiniLangCompilerPy/mlc/linux_runtime.py at development time.
// This source contains macro-assembler calls, never executable x64 blobs.
package mlc.darwin_common
import mlc.asm as a
import mlc.data as d
import mlc.linux_runtime as common

function emit_runtime(state)
''']
    # Each common slot is a native wrapper with an ordinary absolute data fixup.
    # Dynamic source externs are prepared separately using their full signatures.
    for name, offset in cg.data.labels.items():
        lines += [
            '  if d.data_has_label(state.data, ' + literal(name) + ') == false then',
            '    state.data = d.data_pad_align(state.data, 8)',
            '    offset = state.data.used',
            '    state.data = d.data_add_u64(state.data, ' + literal(name) + ', 0)',
        ]
        for at, target, kind in cg.data.patches:
            if at == offset:
                if kind != 'abs64':
                    raise ValueError(f'unsupported common runtime data relocation: {kind}')
                lines.append('    state.data = d.data_add_abs64_patch(state.data, offset, ' + literal(target) + ')')
        lines.append('  end if')
    lines += ['  prepared = common.prepare_dynamic_imports(state)', '  state = prepared.state']
    assembler = (ml_root / 'mlc/asm.ml').read_text(encoding='utf-8')
    available = set(re.findall(r'^function (\w+)\(', assembler, re.M))
    for name, args in cg.asm.operations:
        if name not in available:
            raise ValueError(f'macro operation missing in the self-hosted assembler: {name}')
        values = ', ' + ', '.join(literal(value) for value in args) if args else ''
        lines.append('  state.asm = a.' + name + '(state.asm' + values + ')')
    lines += ['  return state', 'end function', '']
    return '\n'.join(lines), len(cg.asm.operations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ml-root', type=Path, default=ROOT.parent / 'MiniLangCompilerML')
    parser.add_argument('--check', action='store_true', help='fail if the checked-in source differs; write nothing')
    args = parser.parse_args()
    ml_root = args.ml_root.resolve()
    source, operations = generate(ml_root)
    output = ml_root / 'mlc/darwin_common.ml'
    if args.check:
        if not output.is_file() or output.read_text(encoding='utf-8') != source:
            print(f'OUT OF DATE: {output}', file=sys.stderr)
            return 1
        print(f'PASS: {operations} common runtime operations match')
    else:
        output.write_text(source, encoding='utf-8')
        print(f'Generated {operations} runtime operations in {output}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
