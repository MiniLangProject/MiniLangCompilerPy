"""Verify Windows PE rebasing, lossless packing, resource lookup and DLL calls.

Run with --compiler PATH (repeat for whole-file comparisons).
"""
from pathlib import Path
import argparse
import os
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, fail=False):
    result = subprocess.run(cmd, capture_output=True, timeout=180)
    assert result.returncode == (2 if fail else 0), (cmd, result.returncode,
                                                      result.stdout[-1500:], result.stderr)
    return result.stdout.strip()


def check_relocations(image):
    header = struct.unpack_from("<I", image, 60)[0]
    opt = header + 24
    assert struct.unpack_from("<H", image, opt + 70)[0] & 0x40
    rva, size = struct.unpack_from("<II", image, opt + 152)
    sections = {}
    for i in range(struct.unpack_from("<H", image, header + 6)[0]):
        name, length, start, _, raw = struct.unpack_from("<8sIIII", image, opt + 240 + 40*i)
        sections[name.rstrip(b"\0")] = (start, length, raw)
    start, length, raw = sections[b".reloc"]
    assert (start, length) == (rva, size)
    end = raw + size
    seen = set()
    while raw < end:
        page, count = struct.unpack_from("<II", image, raw)
        assert page % 4096 == 0 and count >= 8 and count % 4 == 0 and raw + count <= end
        for (entry,) in struct.iter_unpack("<H", image[raw+8:raw+count]):
            if not entry:
                continue
            assert entry >> 12 == 10
            site = page + (entry & 4095)
            assert site not in seen
            seen.add(site)
            assert any(a <= site and site+8 <= a+n
                       for a, n, _ in (sections[b".rdata"], sections[b".data"]))
        raw += count
    assert seen and raw == end


def exercise(compiler, work, objects):
    cmd = [sys.executable, compiler] if compiler.suffix == ".py" else [compiler]
    mode = "--object-pipeline" if objects else "--no-object-pipeline"
    probe = work / "probe.ml"
    probe.write_text('extern function GetCurrentProcessId() from "kernel32.dll" returns u32\n'
                     'function answer()\n return 42\nend function\ncallback = answer\n'
                     'if GetCurrentProcessId() > 0 then print callback() end if\n')
    plain = work / "probe.exe"
    run(*cmd, probe, plain, mode, "--no-incremental")
    check_relocations(plain.read_bytes())
    if os.name == "nt":
        assert run(plain) == b"42"
    results = [plain.read_bytes()]
    (work / "icon").write_bytes(b"\x00\xff\x01")
    (work / "plugin.ml").write_text("package plugin\nfunction plusOne(n as int) returns int\n"
                                   " return n + 1\nend function\n")
    (work / "host.ml2").write_text('''import plugin as plugin;
import std.reflect.resources as res;
import std.reflect.discovery as discovery;
dynamic main(dynamic args) {
    if (len(discovery.inspectLibrary(args[0]).resources) != 1) { return 1; }
    if (hex(res.readBytes(args[0], "icon")) != "00ff01") { return 2; }
    if (hex(res.readBytes("", "icon")) != "00ff01") { return 3; }
    print(plugin.plusOne(41));
    return 0;
}
''')
    for src, name, flags in [("plugin.ml", "plugin.dll", ["--emit", "library"]),
                             ("host.ml2", "host.exe", [mode])]:
        manifest = work / (src + ".toml")
        manifest.write_text(f'[project]\nentry = "{src}"\noutput = "{name}"\n'
                            'target = "windows-x64"\nincremental = false\n'
                            '[resources]\nicon = "icon"\n')
        args = [*cmd, "--project", manifest, "-I", ROOT, *flags]
        out = work / name
        run(*args)
        original = out.read_bytes()
        run(*args, "--pack")
        packed = out.read_bytes()
        assert len(packed) < len(original)
        check_relocations(packed)
        assert packed[-24:-16] == (b"MLNMIR01" if name.endswith(".dll") else b"MLRES001")
        restored = work / (name + ".restored")
        run(*cmd, "--unpack-exe", out, restored)
        assert restored.read_bytes() == original
        restored.unlink()
        run(*cmd, "--pack-exe", out, restored, fail=True)
        assert not restored.exists()
        broken = work / (name + ".broken")
        damaged = bytearray(packed)
        damaged[damaged.rindex(b"MLRES001")-1] ^= 1
        broken.write_bytes(damaged)
        run(*cmd, "--unpack-exe", broken, restored, fail=True)
        assert not restored.exists()
        results.append(packed)
        if name.endswith(".dll") and os.name == "nt":
            # A damaged DLL must fail to load without exiting its host.
            opt = struct.unpack_from("<I", packed, 60)[0] + 24
            block = packed.index(b".packed\0", opt + 240, 1024)
            offset = struct.unpack_from("<I", packed, block + 20)[0]
            damaged = bytearray(packed)
            damaged[offset] ^= 1
            invalid = work / "invalid.dll"
            invalid.write_bytes(damaged)
            code = ("import ctypes, sys\ntry: ctypes.WinDLL(sys.argv[1])\n"
                    "except OSError as exc: assert exc.winerror == 1114\n"
                    "else: raise AssertionError('loaded corrupt DLL')")
            run(sys.executable, "-c", code, invalid)
        if name.endswith(".dll"):
            (work / src).unlink()  # Host must import the packed DLL.
    if os.name == "nt":
        assert run(work / "host.exe", work / "plugin.dll") == b"42"
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, action="append", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        reference = None
        for compiler in args.compiler:
            for objects in ([False] if compiler.suffix == ".py" else [False, True]):
                images = exercise(compiler.resolve(), Path(folder), objects)
                if reference is not None:
                    assert images == reference, "PE bytes differ across compilers or pipelines"
                reference = images
                print("OK", compiler, "objects" if objects else "direct", flush=True)
