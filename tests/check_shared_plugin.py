#!/usr/bin/env python3
"""Exercise a shared managed plugin built after its host executable."""

import argparse
from pathlib import Path
import tempfile

from check_ml2 import checked, command_for, runtime


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "shared_plugin"


def exercise(compiler, provider, target, folder):
    extension = "dll" if target == "windows-x64" else "so"
    flags = ["-I", str(ROOT), "--target", target]

    def build(name, destination, library=False, extra="", suffix=".ml"):
        source = destination / (name + suffix)
        source.write_text((FIXTURES / source.name).read_text(encoding="utf-8").replace(
            "contract.so", f"contract.{extension}") + extra, encoding="utf-8")
        output = source.with_suffix(f".{extension}" if library else ".exe")
        options = ["--emit", "library"] if library else []
        builder = provider if library else compiler
        checked(command_for(builder) + [str(source), str(output), *flags, *options],
                f"{builder.name} {target} {name}", cwd=destination)
        return output

    build("contract", folder, True)
    host = build("host", folder)
    runner = runtime(target, host)

    def target_path(path):
        value = str(path)
        return "Z:" + value.replace("/", "\\") if len(runner) > 1 else value

    def invoke(path, mode, *extra_paths):
        args = [target_path(path), mode, *(target_path(p) for p in extra_paths)]
        return checked(runner + args, f"shared plugin {mode}", cwd=folder).strip()

    if runner:
        missing = invoke(folder / f"plugin.{extension}", "missing")
        assert missing, missing

    plugin = build("plugin", folder, True)
    if runner:
        assert invoke(plugin, "success") == b"shared managed plugin OK"

    class_plugin = build("class_plugin", folder, True)
    second_plugin = build("second_plugin", folder, True)
    if runner:
        assert invoke(class_plugin, "classes", second_plugin) == b"plugin classes OK"

    modern_plugin = build("class_plugin_modern", folder, True, suffix=".ml2")
    if runner:
        assert invoke(modern_plugin, "classes", second_plugin) == b"plugin classes OK"

    collision = build("collision", folder, True)
    if runner:
        rejected = invoke(collision, "host type collision")
        assert rejected.startswith(b"Plugin class collides with a compiled host type"), rejected

    mismatch = folder / "mismatch"
    mismatch.mkdir()
    build("contract", mismatch, True, "\nfunction incompatibleAbi()\n  return true\nend function\n")
    wrong = build("plugin", mismatch, True)
    if runner:
        rejected = invoke(wrong, "mismatched ABI")
        assert rejected.startswith(b"Shared plugin dependency is missing or incompatible"), rejected

    unknown = folder / "unknown"
    unknown.mkdir()
    (unknown / f"contract.{extension}").write_bytes((folder / f"contract.{extension}").read_bytes())
    wrong = build("plugin", unknown, True, "\nenum Unsupported\n  Member\nend enum\n")
    if runner:
        rejected = invoke(wrong, "unknown type")
        assert rejected.startswith(b"Shared plugin declarations require ordinary classes"), rejected
    print(f"[OK] {provider.name} -> {compiler.name} {target} shared plugin "
          f"({'executed' if runner else 'built'})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, action="append", required=True)
    parser.add_argument("--provider", type=Path, action="append")
    parser.add_argument("--target", choices=("linux-x64", "windows-x64"), action="append")
    args = parser.parse_args()
    for compiler in args.compiler:
        for provider in args.provider or [compiler]:
            for target in args.target or ("linux-x64", "windows-x64"):
                with tempfile.TemporaryDirectory(prefix="minilang-shared-plugin-") as directory:
                    exercise(compiler.resolve(), provider.resolve(), target, Path(directory))


if __name__ == "__main__":
    main()
