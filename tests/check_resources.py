"""Cross-check project resources in native executables and libraries."""

import argparse
import os
from pathlib import Path
import struct
import tempfile
import zlib

from check_ml2 import checked, command_for, runtime

ROOT = Path(__file__).resolve().parents[1]
APP = """
import std.reflect.resources as res;
import std.reflect.discovery as discovery;
dynamic main(dynamic args) {
    dynamic names = res.list();
    if (len(names) != 2 || names[0].name != "empty" || names[1].name != "text.message") { return 1; }
    if (len(res.readBytes("", "empty")) != 0 || typeof(try(res.readBytes("", "absent"))) != "error") { return 2; }
    dynamic plugin = discovery.inspectLibrary(args[0]);
    if (len(plugin.resources) != 1 || plugin.resources[0].name != "image.icon" || plugin.resources[0].size != 3) { return 3; }
    if (hex(res.readBytes(args[0], "image.icon")) != "00ff01" || typeof(try(res.readText(args[0], "image.icon"))) != "error") { return 4; }
    if (typeof(try(res.list(args[1]))) != "error") { return 5; }
    dynamic large = res.list(args[2]);
    if (len(large) != 4096 || large[0].name != "resource0000" || large[2048].name != "resource2048"
        || large[4095].name != "resource4095" || large[4095].size != 1
        || hex(res.readBytes(args[2], "resource4095")) != "ff") { return 6; }
    if (typeof(try(res.list(args[3]))) != "error") { return 7; }
    if (len(res.list(args[4])) != 0) { return 8; }
    print(res.readText("", "text.message"));
    return 0;
}
""".lstrip()


def write_resource_fixture(path, count):
    """Write a data-only resource overlay with one byte per entry."""
    directory = bytearray()
    for index in range(count):
        name = f"resource{index:04}".encode("ascii")
        directory.extend(struct.pack("<III", index, 1, len(name)))
        directory.extend(name)
    footer = struct.pack("<8sIIII", b"MLRES001", 1, len(directory), count, zlib.crc32(directory))
    path.write_bytes(bytes(index % 256 for index in range(count)) + directory + footer)


def exercise(compiler, target, folder, object_pipeline):
    windows = target == "windows-x64"
    library = folder / ("plugin.dll" if windows else "plugin.so")
    app = folder / ("app.exe" if windows else "app")
    command = command_for(compiler)
    (folder / "main.ml2").write_text(APP, encoding="utf-8")
    (folder / "plugin.ml").write_text(
        "package plugin\nfunction plusOne(n as int) returns int\n return n + 1\nend function\n",
        encoding="utf-8",
    )
    (folder / "icon.bin").write_bytes(b"\x00\xff\x01")
    (folder / "empty.dat").write_bytes(b"")
    message = folder / "message.txt"
    message.write_bytes("Grüße".encode())

    def build(entry, output, resource_table, options=(), object_mode=False):
        manifest = folder / f"{entry}.toml"
        manifest.write_text(
            f'[project]\nentry = "{entry}"\noutput = "{output.name}"\ntarget = "{target}"\n'
            f'object_pipeline = {str(object_mode).lower()}\n'
            '[resources]\n' + resource_table + '\n'
            + ('[metadata]\nname = "Resource test"\nversion = "1.2.3"\n' if entry == "main.ml2" else ''),
            encoding="utf-8",
        )
        return checked(command + ["--project", str(manifest), "-I", str(ROOT), *options],
                       f"{compiler.name}: {target} {entry}", cwd=folder)

    # Strip the resource table for a second DLL build, and check that native
    # metadata at EOF stays identical, even as the embedded icon bytes change.
    icon_resources = '"image.icon" = "icon.bin"'
    build("plugin.ml", library, icon_resources, ["--emit", "library"])
    library_initial = library.read_bytes()
    (folder / "icon.bin").write_bytes(b"\x00\xff\x02")
    build("plugin.ml", library, icon_resources, ["--emit", "library"])
    changed = library.read_bytes()
    metadata_size = int.from_bytes(changed[-12:-8], "little") + 24
    assert changed != library_initial and changed[-metadata_size:] == library_initial[-metadata_size:]
    library.write_bytes(library_initial)
    text_resources = '"text.message" = "message.txt" # UTF-8\n"empty" = "empty.dat"'
    build("main.ml2", app, text_resources, object_mode=object_pipeline)
    first = app.read_bytes()
    cache_hit = build("main.ml2", app, text_resources, object_mode=object_pipeline)
    assert b"cache hit" in cache_hit.lower(), cache_hit
    assert app.read_bytes() == first

    broken = folder / ("broken.dll" if windows else "broken.so")
    corrupt = bytearray(library_initial)
    corrupt[-metadata_size - 1] ^= 0x80  # Resource directory checksum.
    broken.write_bytes(corrupt)
    large = folder / "large.resources"
    overflow = folder / "overflow.resources"
    write_resource_fixture(large, 4096)
    write_resource_fixture(overflow, 4097)
    runner = runtime(target, app)

    def verify(expected):
        if not runner:
            return
        paths = [str(item) for item in (library, broken, large, overflow, folder / "empty.dat")]
        if len(runner) > 1:
            paths = ["Z:" + path.replace("/", "\\") for path in paths]
        assert checked(runner + paths, f"{target} resources", cwd=folder).strip() == expected.encode()

    verify("Grüße")
    before = message.stat()
    message.write_bytes("Größe".encode())
    os.utime(message, ns=(before.st_atime_ns, before.st_mtime_ns))
    build("main.ml2", app, text_resources, object_mode=object_pipeline)
    assert app.read_bytes() != first
    verify("Größe")
    if windows:
        original = app.read_bytes()
        assert "VS_VERSION_INFO".encode("utf-16le") in original
        build("main.ml2", app, text_resources, ["--pack"], object_mode=object_pipeline)
        assert "VS_VERSION_INFO".encode("utf-16le") in app.read_bytes()
        verify("Größe")
        unpacked = folder / "unpacked.exe"
        checked(command + ["--unpack-exe", str(app), str(unpacked)], f"{compiler.name}: unpack resources", cwd=folder)
        assert unpacked.read_bytes() == original
        unpacked.unlink()
    print(f"[OK] {compiler.name} {target} resources ({'executed' if runner else 'built'})", flush=True)
    return library_initial, first


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, action="append", required=True)
    parser.add_argument("--target", choices=("linux-x64", "windows-x64"), action="append")
    parser.add_argument("--object-pipeline", action="store_true")
    args = parser.parse_args()
    for target in args.target or ("linux-x64", "windows-x64"):
        with tempfile.TemporaryDirectory(prefix="minilang-resource-test-") as work:
            folder = Path(work)
            images = []
            for compiler in args.compiler:
                # The image names and source paths are identical for byte comparison.
                images.append(exercise(compiler.resolve(), target, folder, args.object_pipeline))
            assert all(pair == images[0] for pair in images), f"{target}: compiler image bytes differ"


if __name__ == "__main__":
    main()
