"""Independent Mach-O tooling gates: exported C ABI, DWARF, bundles and caches.

Unicorn is test-only. Real Apple loader/signing/debugger acceptance remains a
separate native gate; these tests never report a native Mac execution.
"""
from __future__ import annotations
import hashlib
import importlib.util
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from mlc.macho import build_macho_arm64
from macos_emulator import run_macho
from test_macho import decode_exports, read_uleb


def commands(image):
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack_from('<8I', image)
    assert (magic, cpu, subtype, reserved) == (0xFEEDFACF, 0x0100000C, 0, 0)
    cursor = 32
    result = []
    for _ in range(count):
        command, length = struct.unpack_from('<II', image, cursor)
        assert length >= 8 and length % 8 == 0 and cursor + length <= 32 + size
        result.append((command, image[cursor:cursor + length]))
        cursor += length
    assert cursor == 32 + size
    return kind, result


def sections(image):
    found = {}
    for cmd, data in commands(image)[1]:
        if cmd != 0x19:
            continue
        for index in range(struct.unpack_from('<I', data, 64)[0]):
            at = 72 + 80 * index
            name, segment, address, length, offset = struct.unpack_from('<16s16sQQI', data, at)
            found[name.rstrip(b'\0').decode()] = (address, offset, image[offset:offset+length])
    return found


def exports(image):
    command = next(data for cmd, data in commands(image)[1] if cmd == 0x80000022)
    offset, count = struct.unpack_from('<II', command, 40)
    return decode_exports(image[offset:offset+count])


def check_signature(image, is_program):
    command = next(data for cmd, data in commands(image)[1] if cmd == 0x1D)
    offset, size = struct.unpack_from('<II', command, 8)
    assert offset + size == len(image)
    magic, actual, count, slot, directory_offset = struct.unpack_from('>5I', image, offset)
    assert (magic, count, slot) == (0xFADE0CC0, 1, 0)
    directory = offset + directory_offset
    cdmagic, cdsize, version, flags, hashes, identifier, special, slots, limit = struct.unpack_from('>9I', image, directory)
    assert cdmagic == 0xFADE0C02 and special == 0 and limit == offset
    assert image[directory+36:directory+40] == bytes((32,2,0,12))
    assert struct.unpack_from('>Q', image, directory+80)[0] == int(is_program)
    for index in range(slots):
        assert image[directory+hashes+index*32:directory+hashes+(index+1)*32] == hashlib.sha256(image[index*4096:min((index+1)*4096,limit)]).digest()


PROGRAM = '''function helper(x)
  y = [x, bytes("retained")]
  gc_collect()
  return y[0] * 2 + 1
end function
function main(args)
  print helper(21)
  return 0
end function
'''
LIBRARY = '''function add(left as i64, right as i64) returns i64
  return left + right
end function
function weighted(a as i64, b as i64, c as i64, d as i64, e as i64, f as i64) returns i64
  return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6
end function
function negative(value as i64) returns i64
  return -value
end function
'''


class ToolingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='minilang-macos-tooling-')
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.compilers = [('python', [sys.executable, str(ROOT/'mlc_win64.py')])]
        if os.environ.get('MINILANG_MACOS_ML_COMPILER'):
            self.compilers.append(('self-hosted',[os.environ['MINILANG_MACOS_ML_COMPILER']]))

    def compile(self, compiler, source, output, *options):
        result = subprocess.run(compiler+[str(source),str(output),'--target','macos-arm64','-I',str(ROOT),*options],
                                capture_output=True, timeout=180, cwd=ROOT)
        self.assertEqual(result.returncode, 0, (result.stdout+result.stderr).decode())
        return result.stdout.decode()

    def test_many_export_trie_and_library_signature(self):
        image = build_macho_arm64(bytes.fromhex('c0035fd6'), b'', b'', 0, [],
                                  dylib_name='@rpath/many.dylib',
                                  native_exports=[('symbol'+str(i),0,4) for i in range(300)])
        self.assertEqual(commands(image)[0],6)
        self.assertEqual(exports(image),{('_symbol'+str(i)).encode():16384 for i in range(300)})
        self.assertNotIn(0x80000028, [cmd for cmd,_ in commands(image)[1]])
        self.assertNotIn(0x0E,[cmd for cmd,_ in commands(image)[1]])
        check_signature(image,False)

    def test_library_debug_request_preserves_existing_output(self):
        source = self.directory/'library.ml'
        source.write_text(LIBRARY)
        for name, compiler in self.compilers:
            with self.subTest(compiler=name):
                output = self.directory/(name+'.dylib')
                output.write_bytes(b'previous output')
                result = subprocess.run(compiler+[str(source),str(output),'--target','macos-arm64',
                                                 '--emit','library','--debug-info'],
                                        capture_output=True, timeout=180, cwd=ROOT)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b'--debug-info',result.stdout+result.stderr)
                self.assertEqual(output.read_bytes(),b'previous output')

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'optional test-only Unicorn')
    def test_dylib_exports_execute_as_c_functions(self):
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, arm64_const as r
        source = self.directory/'library.ml'; source.write_text(LIBRARY)
        all_images = []
        for name, compiler in self.compilers:
            with self.subTest(compiler=name):
                output = self.directory/'same.dylib'
                self.compile(compiler,source,output,'--emit','library')
                image = output.read_bytes(); all_images.append(image)
                check_signature(image,False)
                exported = exports(image)
                self.assertEqual(set(exported),{b'_add',b'_weighted',b'_negative'})
                address,offset,text = sections(image)['__text']
                uc = Uc(UC_ARCH_ARM64,UC_MODE_ARM)
                base=0x100000;stack=0x300000;stop=0x400000
                uc.mem_map(base,0x10000);uc.mem_write(base+address,text)
                uc.mem_map(stack,0x10000);uc.mem_map(stop,4096)
                cases=[(b'_add',(0xFFFFFFFFFFFFFFF6,7),-3),
                       (b'_weighted',(1,2,3,4,5,6),91),
                       (b'_negative',(0x8000000000000000,),0x8000000000000000)]
                for symbol,args,wanted in cases:
                    preserved={reg:0x50000000+reg for reg in range(18,30)}
                    for reg,value in preserved.items():uc.reg_write(getattr(r,'UC_ARM64_REG_X'+str(reg)),value)
                    for reg,value in enumerate(args):uc.reg_write(getattr(r,'UC_ARM64_REG_X'+str(reg)),value)
                    uc.reg_write(r.UC_ARM64_REG_SP,stack+0x8000);uc.reg_write(r.UC_ARM64_REG_LR,stop)
                    uc.emu_start(base+exported[symbol],stop,count=200)
                    self.assertEqual(uc.reg_read(r.UC_ARM64_REG_PC),stop)
                    self.assertEqual(uc.reg_read(r.UC_ARM64_REG_X0),wanted&((1<<64)-1))
                    self.assertEqual(uc.reg_read(r.UC_ARM64_REG_SP),stack+0x8000)
                    for reg,value in preserved.items():self.assertEqual(uc.reg_read(getattr(r,'UC_ARM64_REG_X'+str(reg))),value)
        self.assertTrue(all(image==all_images[0] for image in all_images),'C library output must match both compilers byte-for-byte')

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'optional test-only Unicorn')
    def test_debug_listing_labels_and_bundle(self):
        source=self.directory/'program.ml';source.write_text(PROGRAM)
        for name,compiler in self.compilers:
            with self.subTest(compiler=name):
                output=self.directory/(name+'.app')
                listing=self.directory/(name+'.asm');labels=self.directory/(name+'.labels')
                self.compile(compiler,source,output,'--subsystem','gui','--debug-info','--asm','--asm-out',str(listing),'--asm-data','--dump-labels',str(labels))
                plist=plistlib.loads((output/'Contents/Info.plist').read_bytes())
                self.assertEqual(plist['CFBundleExecutable'],name)
                self.assertEqual(plist['CFBundlePackageType'],'APPL')
                binary=output/'Contents/MacOS'/plist['CFBundleExecutable']
                self.assertTrue(os.access(binary,os.X_OK))
                image=binary.read_bytes();check_signature(image,True)
                blocks=sections(image)
                for key in ('__debug_line','__debug_info','__debug_abbrev','__debug_frame'):
                    self.assertIn(key,blocks);self.assertGreater(len(blocks[key][2]),10)
                self.assertIn(b'helper',blocks['__debug_info'][2])
                frame=blocks['__debug_frame'][2]
                self.assertEqual(struct.unpack_from('<I',frame,4)[0],0xFFFFFFFF)
                self.assertEqual(frame[8:16],bytes((1,0,1,0x78,30,0x0C,4,8)))
                self.assertIn('[label] fn_user_helper ',labels.read_text())
                text=blocks['__text'][2]; lines=listing.read_text().splitlines()
                encoded=[line for line in lines if '.inst 0x' in line and not line.startswith(';')]
                self.assertEqual(len(encoded),len(text)//4)
                self.assertEqual(int(encoded[0].split('.inst 0x')[1],16),struct.unpack_from('<I',text)[0])
                self.assertEqual(run_macho(image,instruction_limit=12_000_000),(b'43\n',0))

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'optional test-only Unicorn')
    def test_native_function_cache_replay_invalidation_and_corruption(self):
        source=self.directory/'cached.ml';source.write_text(PROGRAM)
        for name,compiler in self.compilers:
            with self.subTest(compiler=name):
                cache=self.directory/(name+'-cache'); images=[]
                for phase in ('clean','cold','warm'):
                    output=self.directory/(name+'-'+phase)
                    flags=[] if phase=='clean' else ['--incremental-cache',str(cache)]
                    log=self.compile(compiler,source,output,*flags);images.append(output.read_bytes())
                    if phase=='warm':
                        match=re.search(r'\[incremental\] reused=(\d+) compiled=(\d+) invalid=(\d+)',log)
                        self.assertIsNotNone(match,log)
                        self.assertGreater(int(match[1]),0,log)
                        self.assertEqual(int(match[2]),0,log)
                self.assertEqual(images[0],images[1]);self.assertEqual(images[0],images[2])
                for fragment in cache.rglob('*.mfc'):fragment.write_bytes(b'corrupted cache entry')
                output=self.directory/(name+'-repair')
                self.compile(compiler,source,output,'--incremental-cache',str(cache))
                self.assertEqual(output.read_bytes(),images[0])
                source.write_text(PROGRAM.replace('y[0] * 2 + 1','y[0] * 2 + 7'))
                changed=self.directory/(name+'-changed');clean=self.directory/(name+'-changed-clean')
                self.compile(compiler,source,changed,'--incremental-cache',str(cache))
                self.compile(compiler,source,clean)
                self.assertEqual(changed.read_bytes(),clean.read_bytes())
                self.assertNotEqual(changed.read_bytes(),images[0])
                self.assertEqual(run_macho(changed.read_bytes(),instruction_limit=12_000_000),(b'49\n',0))
                source.write_text(PROGRAM)


if __name__=='__main__':unittest.main()
