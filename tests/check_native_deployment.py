#!/usr/bin/env python3
"""Verify initialization order and dependency ABI diagnostics without mapping libraries."""

import argparse
from pathlib import Path
import tempfile

from check_ml2 import checked, command_for, runtime


ROOT = Path(__file__).resolve().parents[1]
SOURCE = {
    "leaf": "package deployment.leaf; int count() { return 1; }",
    "middle": 'package deployment.middle; import "leaf.{ext}" as leaf; int count() { return leaf.count(); }',
    "entry": 'package deployment.entry; import "middle.{ext}" as middle; int count() { return middle.count(); }',
    "replacement": "package deployment.leaf; int count(int n) { return n; }",
}


def exercise(compiler, target, folder):
    extension = "dll" if target == "windows-x64" else "so"
    command = command_for(compiler)
    stage = folder / "stage"
    stage.mkdir()
    flags = ["-I", str(ROOT), "-I", str(stage), "--target", target]
    host = folder / "check.exe"
    fixture = ROOT / "tests" / "native_image" / "deployment.ml2"
    checked(command + [str(fixture), str(host), *flags], "deployment test host", cwd=folder)
    for name, program in SOURCE.items():
        source = stage / f"{name}.ml2"
        source.write_text(program.replace("{ext}", extension),
                          encoding="utf-8")
        output = stage / f"{name}.{extension}"
        checked(command + [str(source), str(output), *flags, "--emit", "library"],
                f"deployment fixture {name}", cwd=stage)

    runner = runtime(target, host)
    if not runner:
        print(f"[OK] {compiler.name} {target} deployment images built (runtime unavailable)")
        return

    plugins = folder / "plugins"
    plugins.mkdir()
    for name in ("entry", "middle"):
        (stage / f"{name}.{extension}").rename(plugins / f"{name}.{extension}")
    plugin = str(plugins / f"entry.{extension}")
    search = str(stage)
    if len(runner) > 1:
        plugin = "Z:" + plugin.replace("/", "\\")
        search = "Z:" + search.replace("/", "\\")
    run = runner + [plugin, search]
    expected = [b"p:deployment.leaf", b"p:deployment.middle", b"p:deployment.entry"]
    plan = checked(run, "dependency-first deployment plan", cwd=folder)
    assert plan.splitlines() == expected, plan

    shadow = plugins / f"leaf.{extension}"
    shadow.write_bytes((stage / f"replacement.{extension}").read_bytes())
    conflict = checked(run, "reject shadowing ABI mismatch", cwd=folder)
    assert conflict.startswith(b"Incompatible MiniLang dependency "), conflict
    shadow.unlink()
    (stage / f"leaf.{extension}").unlink()
    missing = checked(run, "reject missing transitive dependency", cwd=folder)
    assert missing.startswith(b"Missing MiniLang dependency "), missing
    print(f"[OK] {compiler.name} {target} deployment order, ABI mismatch, missing dependency")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, action="append", required=True)
    parser.add_argument("--target", choices=("linux-x64", "windows-x64"), action="append")
    args = parser.parse_args()
    for compiler in args.compiler:
        for target in args.target or ("linux-x64", "windows-x64"):
            with tempfile.TemporaryDirectory(prefix="minilang-deployment-") as directory:
                exercise(compiler.resolve(), target, Path(directory))


if __name__ == "__main__":
    main()
