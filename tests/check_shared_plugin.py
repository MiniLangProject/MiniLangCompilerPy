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

    def build(name, destination, library=False, extra=""):
        source = destination / (name + ".ml")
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

    def invoke(path, mode):
        argument = str(path)
        if len(runner) > 1:
            argument = "Z:" + argument.replace("/", "\\")
        return checked(runner + [argument, mode], f"shared plugin {mode}", cwd=folder).strip()

    if runner:
        missing = invoke(folder / f"plugin.{extension}", "missing")
        assert missing, missing

    plugin = build("plugin", folder, True)
    if runner:
        assert invoke(plugin, "success") == b"shared managed plugin OK"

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
    wrong = build("plugin", unknown, True, "\nclass NewType\nend class\n")
    if runner:
        rejected = invoke(wrong, "unknown type")
        assert rejected.startswith(b"Shared plugin may only use types"), rejected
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
