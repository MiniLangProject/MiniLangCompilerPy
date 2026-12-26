"""Real ARM64 MLO sections, cross-compiler linking and emitted-code execution.

These gates use a test-only ARM64 CPU model. Native dyld and Apple hardware
acceptance remain separate. Object inputs contain unresolved code/data fixups.
"""
from __future__ import annotations

import copy
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from mlc.arm64 import Arm64
from mlc.compiler import compile_to_exe
from mlc.darwin_objects import Object, decode_object, encode_object, link_objects, relocation_kind, parse_relocation
from mlc.darwin_runtime import IMPORTS
from mlc.macos_output import object_directory, read_objects
from macos_emulator import run_macho


def native_objects():
    """Independent two-fragment C-ABI program with code/data/addend references."""
    entry, function = Arm64(), Arm64()
    entry.mark('_start')
    entry.bl('sum')
    entry.load_address(16, '__darwin_got_exit')
    entry.blr(16)
    function.mark('sum')
    function.address(0, 'table', 8)
    function.ldr(0, 0)
    function.address(1, 'pointer')
    function.ldr(1, 1)
    function.ldr(1, 1, 8)
    function.add_reg(0, 0, 1)
    function.address(2, 'zero')
    function.ldr(2, 2)
    function.add_reg(0, 0, 2)
    function.ret()
    result = []
    for kind, asm in (('entry', entry), ('module', function)):
        obj = Object('macos-arm64:' + kind, 'independent-probe',
                     '_start' if kind == 'entry' else '', bytes(asm.buf),
                     asm_labels=dict(asm.labels),
                     asm_patches=[(p.offset, p.label, relocation_kind(p.kind, p.addend)) for p in asm.patches],
                     imports=[('macos-arm64:libSystem', list(IMPORTS))])
        result.append(obj)
    result[0].rdata = struct.pack('<QQ', 10, 41)
    result[0].rdata_labels = {'table': 0}
    result[1].data = bytes(8)
    result[1].data_labels = {'pointer': 0}
    result[1].data_patches = [(0, 'table', 'abs64')]
    result[1].bss_size = 8
    result[1].bss_labels = {'zero': 0}
    return result


class ObjectFormatTests(unittest.TestCase):
    def test_signed_addend_boundaries(self):
        for value in (0, 8, -8, -(1 << 60), (1 << 60) - 1):
            self.assertEqual(parse_relocation(relocation_kind('page21', value)), ('page21', value))
        for invalid in ('arm64:page21:1152921504606846976', 'arm64:page21:-1152921504606846977',
                        'arm64:page21:00', 'arm64:page21:+8', 'arm64:missing:0'):
            with self.subTest(kind=invalid), self.assertRaises(ValueError):
                parse_relocation(invalid)

    def test_roundtrip_preserves_native_addends_and_sections(self):
        objects = native_objects()
        copies = [decode_object(encode_object(obj)) for obj in objects]
        self.assertEqual(copies, objects)
        self.assertTrue(any(kind == 'arm64:page21:8' for _, _, kind in copies[1].asm_patches))
        self.assertEqual(copies[1].data_patches, [(0, 'table', 'abs64')])
        self.assertEqual(link_objects(copies)[0], link_objects(objects)[0])

    def test_decoder_rejects_truncation_trailing_data_and_bad_tags(self):
        raw = encode_object(native_objects()[0])
        for damaged in (raw[:3], raw[:-1], raw + b'garbage', raw[:4] + b'NOPE' + raw[8:]):
            with self.subTest(length=len(damaged)), self.assertRaises((ValueError, UnicodeError)):
                decode_object(damaged)
        patch = raw.index(struct.pack('<III', 0, 0, 3) + b'sum')
        damaged = raw[:patch + 4] + struct.pack('<I', 2) + raw[patch + 8:]
        with self.assertRaisesRegex(ValueError, 'target tag'):
            decode_object(damaged)

    def test_linker_rejects_foreign_missing_and_malformed_relocations(self):
        variants = []
        foreign = native_objects()
        foreign[1].kind = 'module'
        variants.append(foreign)
        unknown = native_objects()
        unknown[0].asm_patches[0] = (0, 'missing', 'arm64:branch26:0')
        variants.append(unknown)
        bad = native_objects()
        bad[0].asm_patches[0] = (2, 'sum', 'arm64:branch26:0')
        variants.append(bad)
        bad_kind = native_objects()
        bad_kind[0].asm_patches[0] = (0, 'sum', 'rel32')
        variants.append(bad_kind)
        overlap = native_objects()
        overlap[0].asm_patches = [(0, 'sum', 'arm64:jump:0'), (4, 'sum', 'arm64:page21:0')]
        variants.append(overlap)
        bad_data = native_objects()
        bad_data[1].data_patches = [(8, 'table', 'abs64')]
        variants.append(bad_data)
        imports = native_objects()
        imports[1].imports[0][1].pop()
        variants.append(imports)
        duplicate = native_objects()
        duplicate[1].asm_labels['table'] = 0
        variants.append(duplicate)
        for index, objects in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                link_objects(objects)


PROGRAM = '\n'.join(f'function f{i}(n) return n + {i} end function' for i in range(12)) + '''
struct Node
  next
  data
end struct
function makeCounter(start)
  value = start
  function add(delta)
    value = value + delta
    return value
  end function
  return add
end function
function callback(value)
  gc_collect()
  return value * 2
end function
function main(args)
  funcs = [f0,f1,f2,f3,f4,f5,f6,f7,f8,f9,f10,f11]
  total = 0
  for each f in funcs
    total = total + f(3)
  end for
  print total
  next = makeCounter(39)
  text = "Grüße " + next(3)
  node = Node(void, [text, bytes(text), 2.5])
  node.next = node
  gc_collect()
  print node.next.data[0]
  print decode(node.data[1])
  print node.data[2]
  print next(1)
  cb = nativeCallback(callback,"c:i32->i32")
  print nativeCall(cb,"c:i32->i32",9)
  print "MLO [OK]"
  return 0
end function
'''
EXPECTED = '102\nGrüße 42\nGrüße 42\n2.5\n43\n18\nMLO [OK]\n'.encode()


@unittest.skipUnless(importlib.util.find_spec('unicorn'), 'requires optional test-only Unicorn')
class ObjectExecutionTests(unittest.TestCase):
    def ml_compiler(self):
        return os.environ.get('MINILANG_MACOS_ML_COMPILER')

    def invoke(self, command, expected=0, timeout=180):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=timeout)
        self.assertEqual(result.returncode, expected, (result.stdout + result.stderr).decode())
        return (result.stdout + result.stderr).decode()

    def test_native_addends_cross_fragment_code_and_rebased_data(self):
        objects = native_objects()
        image, _ = link_objects(objects)
        self.assertEqual(run_macho(image, slide=0x74000000), (b'', 82))
        alternate = self.ml_compiler()
        if alternate:
            with tempfile.TemporaryDirectory(prefix='mlc_native_mlo_') as temporary:
                path = Path(temporary)
                directory = path / 'objects'
                directory.mkdir()
                for index, obj in enumerate(objects):
                    (directory / f'{index}_fragment.mlo').write_bytes(encode_object(obj))
                output = path / 'native.macho'
                self.invoke([alternate, 'missing-source.ml', str(output), '--target', 'macos-arm64', '--link-obj-dir', str(directory)])
                self.assertEqual(output.read_bytes(), image)

    def check_managed(self, concurrent):
        with tempfile.TemporaryDirectory(prefix='mlc_managed_mlo_') as temporary:
            directory = Path(temporary)
            source = directory / 'probe.ml'
            source.write_text(PROGRAM, encoding='utf-8')
            config = {'reserve_bytes':32 * 1024 * 1024, 'commit_bytes':1024 * 1024,
                      'gc_bytes_limit':1024 * 1024, 'gc_concurrent':concurrent}
            outputs = []
            normal = directory / 'py_mono.macho'
            pipeline = directory / 'py_objects.macho'
            compile_to_exe(str(source), str(normal), target='macos-arm64', heap_config=config)
            compile_to_exe(str(source), str(pipeline), target='macos-arm64', heap_config=config, object_pipeline=True)
            self.assertEqual(pipeline.read_bytes(), normal.read_bytes())
            outputs.append(('python', pipeline))
            alternate = self.ml_compiler()
            if alternate:
                normal = directory / 'ml_mono.macho'
                pipeline = directory / 'ml_objects.macho'
                flags = ['--target', 'macos-arm64', '--heap-reserve', '32m', '--heap-commit', '1m', '--gc-limit', '1m']
                if concurrent:
                    flags.append('--gc-concurrent')
                self.invoke([alternate, str(source), str(normal), '--no-object-pipeline', *flags])
                self.invoke([alternate, str(source), str(pipeline), '--object-pipeline', *flags])
                self.assertEqual(pipeline.read_bytes(), normal.read_bytes())
                outputs.append(('selfhost', pipeline))
            for producer, output in outputs:
                with self.subTest(producer=producer, concurrent=concurrent):
                    objects = read_objects(object_directory(output))
                    self.assertGreaterEqual(len(objects), 3)
                    self.assertGreater(sum(len(obj.asm_patches) for obj in objects), 30)
                    relinked, _ = link_objects(objects)
                    self.assertEqual(relinked, output.read_bytes())
                    self.assertEqual(run_macho(relinked, instruction_limit=50_000_000, thread_quantum=257), (EXPECTED, 0))
                    if alternate:
                        cross = directory / (producer + '_cross.macho')
                        self.invoke([alternate, 'source-does-not-exist.ml', str(cross), '--target', 'macos-arm64',
                                     '--link-obj-dir', str(object_directory(output))])
                        self.assertEqual(cross.read_bytes(), relinked)

    def test_managed_objects_closures_gc_and_indirect_ffi(self):
        self.check_managed(False)

    def test_concurrent_gc_survives_fragment_boundaries(self):
        self.check_managed(True)

    def test_large_import_graph_and_empty_pruned_fragments(self):
        # A complete TLS import graph contains wholly pruned function batches.
        # MiniLang's inclusive for-loop counts backwards for 0..-1, so a native
        # label_count=0 must be handled without indexing an empty label array.
        # This graph also crosses the object emitter's explicit GC stride.
        from test_macos_network_tls import PROBE_SOURCE, NetworkModel
        with tempfile.TemporaryDirectory(prefix='mlc_large_mlo_') as temporary:
            directory = Path(temporary)
            source = directory / 'probe.ml'
            source.write_text(PROBE_SOURCE, encoding='utf-8')
            config = {'reserve_bytes':32 * 1024 * 1024, 'commit_bytes':65536,
                      'grow_min_bytes':16384, 'gc_bytes_limit':131072}
            outputs = []
            mono, objects = directory / 'py_mono', directory / 'py_objects'
            compile_to_exe(str(source), str(mono), target='macos-arm64', include_dirs=[str(ROOT)], heap_config=config)
            compile_to_exe(str(source), str(objects), target='macos-arm64', include_dirs=[str(ROOT)],
                           heap_config=config, object_pipeline=True)
            self.assertEqual(objects.read_bytes(), mono.read_bytes())
            outputs.append(('python', objects))
            alternate = self.ml_compiler()
            if alternate:
                mono, objects = directory / 'ml_mono', directory / 'ml_objects'
                flags = ['--target', 'macos-arm64', '-I', str(ROOT), '--heap-reserve', '32m',
                         '--heap-commit', '64k', '--heap-grow', '16k', '--gc-limit', '128k']
                self.invoke([alternate, str(source), str(mono), '--no-object-pipeline', *flags], timeout=300)
                self.invoke([alternate, str(source), str(objects), '--object-pipeline', *flags], timeout=300)
                self.assertEqual(objects.read_bytes(), mono.read_bytes())
                fragments = read_objects(object_directory(objects))
                self.assertGreater(len(fragments), 32)
                self.assertTrue(any(not obj.text and not obj.asm_labels for obj in fragments),
                                'fixture must contain a truly empty pruned text fragment')
                outputs.append(('selfhost', objects))
            for producer, output in outputs:
                relinked, _ = link_objects(read_objects(object_directory(output)))
                self.assertEqual(relinked, output.read_bytes())
                if alternate:
                    cross = directory / (producer + '_cross')
                    self.invoke([alternate, 'missing-source.ml', str(cross), '--target', 'macos-arm64',
                                 '--link-obj-dir', str(object_directory(output))], timeout=300)
                    self.assertEqual(cross.read_bytes(), relinked)
                for case, expected in (('success', b'5\nreply\n0\ntrue\ntrue\ntrue\n'),
                                       ('receive-timeout', b'true\ntrue\n'),
                                       ('listener', b'43210\ntrue\n5\nreply\ntrue\n')):
                    with self.subTest(producer=producer, case=case):
                        model = NetworkModel(case)
                        result = run_macho(relinked, instruction_limit=50_000_000,
                                           native_libraries=model.libraries(), argv=('network-test', case))
                        self.assertEqual(result, (expected, 0))
                        self.assertEqual(model.copy_calls, model.dispose_calls)
                        self.assertFalse(model.pending)
                        self.assertTrue(all(block['refs'] == 0 for block in model.blocks.values()))
                        self.assertTrue(all(item['refs'] == 0 for item in model.objects.values()
                                            if item['kind'] != 'error'))

    def test_cli_emit_only_and_reject_bad_link_without_overwriting(self):
        compilers = [('python', [sys.executable, str(ROOT / 'mlc_win64.py')])]
        if self.ml_compiler():
            compilers.append(('selfhost', [self.ml_compiler()]))
        for name, compiler in compilers:
            with self.subTest(compiler=name), tempfile.TemporaryDirectory(prefix='mlc_mlo_fail_') as temporary:
                directory = Path(temporary)
                source, output = directory / 'probe.ml', directory / 'program.macho'
                source.write_text('print "emit only"\n', encoding='utf-8')
                output.write_bytes(b'old executable')
                self.invoke([*compiler, str(source), str(output), '--target', 'macos-arm64', '--object-emit-only'])
                self.assertEqual(output.read_bytes(), b'old executable')
                self.assertGreaterEqual(len(list(object_directory(output).glob('*.mlo'))), 2)
                bad_dir = directory / 'bad'
                bad_dir.mkdir()
                objects = native_objects()
                objects[0].asm_patches = [(0, 'sum', 'arm64:jump:0'), (4, 'sum', 'arm64:page21:0')]
                for index, obj in enumerate(objects):
                    (bad_dir / f'{index}_bad.mlo').write_bytes(encode_object(obj))
                message = self.invoke([*compiler, 'missing.ml', str(output), '--target', 'macos-arm64',
                                       '--link-obj-dir', str(bad_dir)], expected=2)
                self.assertIn('overlapping', message.lower())
                self.assertEqual(output.read_bytes(), b'old executable')
                objects[0].asm_patches = [(0, 'sum', 'arm64:branch26:-1152921504606846976')]
                (bad_dir / '0_bad.mlo').write_bytes(encode_object(objects[0]))
                message = self.invoke([*compiler, 'missing.ml', str(output), '--target', 'macos-arm64',
                                       '--link-obj-dir', str(bad_dir)], expected=2)
                # The signed-61-bit minimum is a valid addend; only its final
                # negative target address is rejected by the native encoder.
                self.assertIn('nonnegative', message.lower())
                self.assertEqual(output.read_bytes(), b'old executable')
                objects[0].kind = 'entry'
                (bad_dir / '0_bad.mlo').write_bytes(encode_object(objects[0]))
                message = self.invoke([*compiler, 'missing.ml', str(output), '--target', 'macos-arm64',
                                       '--link-obj-dir', str(bad_dir)], expected=2)
                self.assertIn('macos-arm64 MLO objects', message)
                self.assertEqual(output.read_bytes(), b'old executable')


if __name__ == '__main__':
    unittest.main()
