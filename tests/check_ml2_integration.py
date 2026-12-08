"""Exercise Modern dispatch, mixed module graphs, diagnostics and build caches.

Run with --native PATH to cover the rebuilt native compiler's monolithic and
object pipelines. All generated sources, images and caches stay in a temporary
directory; the checked-in fixtures are never modified.
"""
from __future__ import annotations

import argparse
import ctypes
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


REPO = Path(__file__).resolve().parents[1]


def frontend_checks(pyrepo: Path, work: Path) -> None:
    sys.path.insert(0, str(pyrepo))
    from mlc import frontend, minilang_parser as classic, modern_lexer
    from mlc.errors import CompileError, MultiCompileError
    from mlc.compiler import load_modules_recursive
    from mlc.project import _collect_project_files

    classic.set_compile_target("linux-x64")
    classic.set_compile_defines({})
    original = "dynamic main(dynamic args) {\r\n dynamic x = 5-1;\r\n dynamic y = ;\r\n dynamic z = ;\r\n}\r\n"
    broken = work / "broken.ml2"
    broken.write_bytes(original.encode("utf-8"))
    source, _, errors = frontend.parse_program_keepgoing(classic, str(broken))
    assert source == original and len(errors) == 2, (source, errors)
    assert [error.pos for error in errors] == [original.index(";", original.index("y =")),
                                               original.index(";", original.index("z ="))]
    assert all(error.source == original and error.filename == str(broken) for error in errors)
    try:
        load_modules_recursive(classic, str(broken), keep_going=True, max_errors=2)
    except MultiCompileError as failure:
        assert len(failure.diags) == 2 and all(diag.source == original for diag in failure.diags)
    else:
        raise AssertionError("keep-going did not report both Modern errors")

    discovered = _collect_project_files([work], work / "cache", [])
    assert work / "main.ml2" in discovered and work / "bridge.ml" in discovered

    # Cache replay must retain escaped names, operator provenance and end spans.
    large = work / "large.ml2"
    large.write_text("/*" + " " * 65536 + "*/\r\n" +
                     "dynamic main(dynamic args) { dynamic @new = 4; print(@new-1); "
                     "for (int ci = 0; ci < 3; ci++) { @new += ci; } "
                     "print(!false && true || false); print(null == null); }", encoding="utf-8")
    previous_cache = getattr(classic, "_incremental_cache_dir", None)
    previous_ids = getattr(classic, "_incremental_source_ids", None)
    classic._incremental_cache_dir = str(work / "tokens")
    classic._incremental_source_ids = {}
    original_tokenize = modern_lexer.tokenize
    try:
        _, cold = frontend.parse_program(classic, str(large))
        def forbid_lexing(code):
            raise AssertionError("warm Modern token cache was not reused")
        forbid_lexing.__module__ = original_tokenize.__module__
        modern_lexer.tokenize = forbid_lexing
        _, warm = frontend.parse_program(classic, str(large))
        assert cold == warm
        modern_lexer.tokenize = original_tokenize
        entries = list((work / "tokens").rglob("*.mtok"))
        assert entries, "Modern token cache did not publish an entry"
        for entry in entries:
            entry.write_bytes(b"corrupt token cache")
        assert frontend.parse_program(classic, str(large))[1] == cold
        try:
            frontend.parse_program(classic, str(large), syntax="classic")
        except Exception as error:
            assert type(error).__name__ == "ParseError"
        else:
            raise AssertionError("Modern cached tokens crossed into forced Classic parsing")
    finally:
        modern_lexer.tokenize = original_tokenize
        classic._incremental_cache_dir = previous_cache
        classic._incremental_source_ids = previous_ids

    # The same cache upgrade must preserve warm Classic token replay.
    legacy_large = work / "large.ml"
    legacy_large.write_text("//" + " " * 65536 + "\nfunction main(args)\n print 42\nend function\n", encoding="utf-8")
    original_classic_tokenize = classic.tokenize
    classic._incremental_cache_dir = str(work / "tokens-classic")
    try:
        _, cold = frontend.parse_program(classic, str(legacy_large))
        def forbid_classic_lexing(code):
            raise AssertionError("warm Classic token cache was not reused")
        forbid_classic_lexing.__module__ = original_classic_tokenize.__module__
        classic.tokenize = forbid_classic_lexing
        assert frontend.parse_program(classic, str(legacy_large))[1] == cold
    finally:
        classic.tokenize = original_classic_tokenize
        classic._incremental_cache_dir = previous_cache

    # The implicitly loaded async runtime is a logical module as well.
    support_root = work / "synthetic"
    pool_dir = support_root / "std/concurrent"
    pool_dir.mkdir(parents=True)
    (support_root / "main.ml2").write_text("async dynamic work() { return 1; }", encoding="utf-8")
    (pool_dir / "thread_pool.ml2").write_text("package std.concurrent.thread_pool; dynamic stub() { return 0; }", encoding="utf-8")
    _, loaded, _, packages = load_modules_recursive(classic, str(support_root / "main.ml2"))
    assert str(pool_dir / "thread_pool.ml2") in packages and any(getattr(node, "name", None) == "stub" for node in loaded)
    (pool_dir / "thread_pool.ml").write_text("package std.concurrent.thread_pool\n", encoding="utf-8")
    try:
        load_modules_recursive(classic, str(support_root / "main.ml2"))
    except CompileError as failure:
        assert "Ambiguous async support module" in str(failure)
    else:
        raise AssertionError("implicit async runtime silently preferred a suffix")

    # An external Classic frontend remains the AST authority in a mixed graph.
    override_dir = work / "override"
    override_dir.mkdir()
    shutil.copyfile(pyrepo / "mlc/minilang_parser.py", override_dir / "minilang_parser.py")
    override_source = override_dir / "main.ml2"
    override_source.write_text("dynamic main(dynamic args) { print(42); }", encoding="utf-8")
    override = frontend.load_minilang_frontend(str(override_source))
    _, override_ast = frontend.parse_program(override, str(override_source))
    assert isinstance(override_ast[0], override.FunctionDef)
    print("PASS frontend: original offsets, keep-going, discovery, token cache, external AST", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--python-repo", type=Path)
    parser.add_argument("--target", choices=("linux-x64", "windows-x64"), default="linux-x64")
    args = parser.parse_args()
    pyrepo = (args.python_repo or (REPO if (REPO / "mlc_win64.py").is_file()
                                   else REPO.parent / "MiniLangCompilerPy")).resolve()
    backends = [("python", [sys.executable, str(pyrepo / "mlc_win64.py")], [])]
    if args.native:
        command = [str(args.native.resolve())]
        backends += [("native-mono", command, ["--no-object-pipeline"]),
                     ("native-object", command, ["--object-pipeline"])]
    with tempfile.TemporaryDirectory(prefix="ml2-integration-") as temporary:
        work = Path(temporary)
        shutil.copytree(REPO / "tests/ml2_modules", work, dirs_exist_ok=True)
        frontend_checks(pyrepo, work)

        for name, command, pipeline in backends:
            output = work / (name + ".exe")
            def compile_file(source, *, flags=(), success=True):
                result = subprocess.run([*command, str(work / source), str(output),
                                         "--target", args.target, "--no-asm", *pipeline, *flags],
                                        cwd=pyrepo, capture_output=True, text=True, timeout=180)
                log = result.stdout + result.stderr
                assert (result.returncode == 0) == success, (name, source, flags, log)
                return log

            def run_image(expected):
                if (args.target == "linux-x64") != (sys.platform != "win32"):
                    return
                output.chmod(output.stat().st_mode | 0o111)
                result = subprocess.run([str(output)], capture_output=True, text=True, timeout=15)
                assert result.returncode == 0 and result.stdout.splitlines() == expected, (name, result)

            compile_file("main.ml2")
            run_image(["42", "88"])
            compile_file("classic_main.ml")
            run_image(["42"])
            compile_file("cycle_main.ml2")
            run_image(["init-once", "42", "42"])

            # The explicit syntax setting applies to the entry, not its imports.
            (work / "forced.ml").write_bytes((work / "main.ml2").read_bytes())
            compile_file("forced.ml", flags=["--syntax", "modern"])
            run_image(["42", "88"])
            compile_file("forced.ml", success=False)
            (work / "forced.ml2").write_bytes((work / "classic_main.ml").read_bytes())
            compile_file("forced.ml2", flags=["--syntax=classic"])
            run_image(["42"])
            compile_file("forced.ml2", success=False)

            diagnostics = compile_file("broken.ml2", flags=["--keep-going", "--max-errors", "2"], success=False)
            assert "broken.ml2:3:14" in diagnostics and "broken.ml2:4:14" in diagnostics, diagnostics
            bad_source = "dynamic main(dynamic args) { dynamic x = 5-1; dynamic y = ; }\r\n"
            (work / "offset.ml").write_bytes(bad_source.encode("utf-8"))
            diagnostics = compile_file("offset.ml", flags=["--syntax", "modern"], success=False)
            column = bad_source.index(";", bad_source.index("y =")) + 1
            assert f"offset.ml:1:{column}" in diagnostics, diagnostics

            # Presentation converts native UTF-8 byte offsets to character
            # columns without changing token spans. Include 2- and 4-byte
            # characters, CRLF and an explicitly overridden entry suffix.
            unicode_cases = [
                ("unicode.ml2", 'dynamic x="λ𐍈"; print(;\n', []),
                ("unicode.ml", 'x="λ𐍈"; print(;\n', []),
                ("unicode_override.ml", '// first line\r\ndynamic x="λ𐍈"; print(;\r\n', ["--syntax", "modern"]),
            ]
            for filename, unicode_source, flags in unicode_cases:
                (work / filename).write_bytes(unicode_source.encode("utf-8"))
                diagnostics = compile_file(filename, flags=flags, success=False)
                error_offset = unicode_source.rindex(";")
                line_number = unicode_source.count("\n", 0, error_offset) + 1
                line_start = unicode_source.rfind("\n", 0, error_offset) + 1
                column = error_offset - line_start + 1
                assert f"{filename}:{line_number}:{column}" in diagnostics, diagnostics
                caret_line = next(line for line in diagnostics.splitlines() if line.strip() == "^")
                assert caret_line == "  " + " " * (column - 1) + "^", diagnostics

            # Both suffixes are candidates even when they are found in different roots.
            other_root = work / "other"
            other_root.mkdir(exist_ok=True)
            duplicate = other_root / "leaf.ml"
            duplicate.write_text("package leaf\nfunction value()\n return 90\nend function\n", encoding="utf-8")
            ambiguity = compile_file("main.ml2", flags=["-I", str(other_root)], success=False)
            assert "Ambiguous import" in ambiguity and "leaf.ml" in ambiguity and "leaf.ml2" in ambiguity
            duplicate.unlink()
            duplicate = work / "leaf.ml"
            duplicate.write_text("package leaf\nfunction value()\n return 90\nend function\n", encoding="utf-8")
            ambiguity = compile_file("main.ml2", success=False)
            assert "Ambiguous import" in ambiguity
            explicit = work / "explicit.ml2"
            explicit.write_text('import "leaf.ml2" as leaf; dynamic main(dynamic args) { print(leaf.value()); }', encoding="utf-8")
            compile_file("explicit.ml2")
            run_image(["41"])
            duplicate.unlink()

            # Modern imports enter project fingerprints: creating a second
            # candidate must invalidate an old successful artifact.
            manifest = work / (name + ".toml")
            manifest.write_text('[project]\nentry = "main.ml2"\n' +
                                f'output = "{output.name}"\ncache_dir = "project-{name}"\n' +
                                f'target = "{args.target}"\n' +
                                f'object_pipeline = {str(name == "native-object").lower()}\n', encoding="utf-8")
            def project_build(success=True):
                result = subprocess.run([*command, "--project", str(manifest), "--no-asm"],
                                        cwd=pyrepo, capture_output=True, text=True, timeout=180)
                log = result.stdout + result.stderr
                assert (result.returncode == 0) == success, (name, log)
                return log
            project_build()
            before = output.read_bytes()
            assert "cache hit; restored" in project_build()
            modern_module = work / "shared/modern.ml2"
            modern_module.write_text(modern_module.read_text().replace("88", "89"), encoding="utf-8")
            assert "cache hit; restored" not in project_build()
            assert output.read_bytes() != before
            run_image(["42", "89"])
            modern_module.write_text(modern_module.read_text().replace("89", "88"), encoding="utf-8")
            duplicate.write_text("package leaf\nfunction value()\n return 90\nend function\n", encoding="utf-8")
            assert "Ambiguous import" in project_build(success=False)
            duplicate.unlink()

            # Explicit entry files can use any suffix with --syntax modern.
            # Their content must be fingerprinted even though broad discovery
            # intentionally limits unrelated files to .ml and .ml2.
            override_root = work / ("entry-override-" + name)
            override_root.mkdir()
            override_entry = override_root / "entry.txt"
            override_manifest = override_root / "project.toml"
            override_manifest.write_text('[project]\nentry = "entry.txt"\n' +
                                         f'output = "../{output.name}"\ncache_dir = "cache"\n' +
                                         f'target = "{args.target}"\n' +
                                         f'object_pipeline = {str(name == "native-object").lower()}\n' +
                                         'compiler_args = ["--syntax", "modern"]\n', encoding="utf-8")
            for value, expect_hit in ((61, False), (61, True), (62, False)):
                override_entry.write_text(f'dynamic main(dynamic args) {{ print({value}); }}\n', encoding="utf-8")
                result = subprocess.run([*command, "--project", str(override_manifest), "--no-asm"],
                                        cwd=pyrepo, capture_output=True, text=True, timeout=180)
                log = result.stdout + result.stderr
                assert result.returncode == 0, (name, log)
                assert ("cache hit; restored" in log) == expect_hit, (name, value, log)
                run_image([str(value)])

            # Function fragments must be invalidated by Modern directive context.
            directed = work / "directed.ml2"
            directed.write_text('#option bool CHOICE = false\n'
                                'dynamic answer() { dynamic result = 0;\n#if CHOICE\n'
                                'for (int ci = 0; ci < 19; ++ci) { result++; }\n#else\n'
                                'for (int ci = 0; ci < 27; ci += 1) { result += 1; }\n#endif\n'
                                'return result;\n}\n'
                                'dynamic main(dynamic args) { print(answer()); }\n', encoding="utf-8")
            cache = work / ("fragments-" + name)
            for choice, expected in (("false", "27"), ("false", "27"), ("true", "19")):
                flags = ["-D", "CHOICE=" + choice]
                compile_file("directed.ml2", flags=[*flags, "--incremental-cache", str(cache)])
                cached = output.read_bytes()
                compile_file("directed.ml2", flags=flags)
                assert output.read_bytes() == cached, (name, "fragment cache changed output")
                run_image([expected])

            # Shared-library emission also dispatches the Modern entry grammar.
            if name != "native-object":
                library_source = work / "export.ml2"
                library_source.write_text("i64 add(i64 left, i64 right) { return left + right; }", encoding="utf-8")
                suffix = ".so" if args.target == "linux-x64" else ".dll"
                library_path = work / ("export-" + name + suffix)
                result = subprocess.run([*command, str(library_source), str(library_path), "--target", args.target,
                                         "--emit", "library"], cwd=pyrepo, capture_output=True, text=True, timeout=180)
                assert result.returncode == 0, (name, result.stdout, result.stderr)
                if (args.target == "linux-x64") == (sys.platform != "win32"):
                    library = ctypes.CDLL(str(library_path))
                    library.add.argtypes = [ctypes.c_int64, ctypes.c_int64]
                    library.add.restype = ctypes.c_int64
                    assert library.add(20, 22) == 42
            print(f"PASS {name}: mixed imports, cycles, entry override, ambiguity, project/fragment caches, library", flush=True)


if __name__ == "__main__":
    main()
