#!/usr/bin/env python3
"""Verify loading, borrowing and unmapping a library built after its host."""

import argparse
from pathlib import Path
import tempfile

from check_ml2 import checked, command_for, runtime


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "native_image"


def exercise(compilers, target, folder):
    flags = ["-I", str(ROOT), "--target", target]
    suffix = "dll" if target == "windows-x64" else "so"
    runners = []
    for index, compiler in enumerate(compilers):
        host = folder / f"host-{index}.exe"
        checked(command_for(compiler) + [str(FIXTURES / "host.ml"), str(host), *flags],
                f"{compiler.name} {target} host", cwd=folder)
        executor = runtime(target, host)
        if executor:
            runners.append(executor)

    for index, compiler in enumerate(compilers):
        catalog = folder / f"catalog-{index}"
        catalog.mkdir()
        plugin = catalog / f"plugin.{suffix}"
        plugin_path = str(plugin)
        catalog_path = str(catalog)
        if runners and len(runners[0]) > 1:
            plugin_path = "Z:" + plugin_path.replace("/", "\\")
            catalog_path = "Z:" + catalog_path.replace("/", "\\")
        for executor in runners:
            checked(executor + [plugin_path, "absent"], "missing plugin", cwd=folder)
        checked(command_for(compiler) + [str(FIXTURES / "plugin.ml"), str(plugin),
                                         *flags, "--emit", "library"],
                f"{compiler.name} {target} library", cwd=folder)
        broken = bytearray(plugin.read_bytes())
        broken[-1] ^= 1
        (catalog / f"broken.{suffix}").write_bytes(broken)
        for executor in runners:
            result = checked(executor + [plugin_path, "present", catalog_path],
                             "native image lifecycle", cwd=folder)
            assert result.strip() == b"native image lifetime OK", result
    print(f"[OK] {target} built host and library for {len(compilers)} compiler(s), "
          f"{len(runners) * len(compilers)} runtime combinations", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, action="append", required=True)
    parser.add_argument("--target", choices=("linux-x64", "windows-x64"), action="append")
    args = parser.parse_args()
    compilers = [path.resolve() for path in args.compiler]
    for target in args.target or ("linux-x64", "windows-x64"):
        with tempfile.TemporaryDirectory(prefix="minilang-image-") as directory:
            exercise(compilers, target, Path(directory))


if __name__ == "__main__":
    main()
