"""Verify Modern test discovery and generated Classic runners end to end."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MODERN = '''package modern_examples;

namespace Nested
{
    struct Fixtures
    {
        /// @beforeall
        static void setup
        (
        )
        {
        }

        /** @testmethod multiline callback
         * @category modern
         * @covers docs
         * @timeout 1000
         */
        static void first
        (
            /* zero parameters */
        )
        {
            dynamic text = "namespace Fake { /* } */ \\\" //";
            /* a comment with } namespace Other { */
            /// @testmethod this must stay invisible
            dynamic local() { return 7; }
        }
    }

    class More
    {
        /// @testmethod class callback
        public static void second() { }
    }
}

/// @testmethod escaped callback
void @new() { }
'''
CLASSIC = '''package classic_examples
/// @testmethod classic callback
function caseOne()
end function
'''


def run(command, *, expected=0, cwd=None):
    result = subprocess.run([str(x) for x in command], cwd=cwd, capture_output=True, text=True, timeout=180)
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result.stdout + result.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--python-repo", type=Path)
    args = parser.parse_args()
    pyrepo = (args.python_repo or (ROOT if (ROOT / "mlc_win64.py").is_file()
                                   else ROOT.parent / "MiniLangCompilerPy")).resolve()
    compilers = [("python", [sys.executable, pyrepo / "mlc_win64.py"])]
    if args.native:
        compilers.append(("native", [args.native.resolve()]))
    target = "windows-x64" if sys.platform == "win32" else "linux-x64"
    with tempfile.TemporaryDirectory(prefix="ml2-discovery-") as temporary:
        work = Path(temporary)
        fixtures = work / "cases"
        fixtures.mkdir()
        (fixtures / "modern.ml2").write_bytes(MODERN.replace("\n", "\r\n").encode("utf-8"))
        (fixtures / "classic.ml").write_text(CLASSIC, encoding="utf-8")
        expected_line = MODERN[:MODERN.index("        static void first")].count("\n") + 1
        expected_generated = None
        for name, compiler in compilers:
            (fixtures / "modern.ml2").write_bytes(MODERN.replace("\n", "\r\n").encode("utf-8"))
            tool = work / (name + "-mltest.exe")
            run([*compiler, ROOT / "tools/mltest.ml", tool, "--target", target, "-I", ROOT, "--no-asm"], cwd=ROOT)
            tool.chmod(tool.stat().st_mode | 0o111)
            listed = run([tool, "list", fixtures], cwd=ROOT)
            assert "Discovered 4 test(s) in 2 suite(s)." in listed, listed
            assert "this must stay invisible" not in listed and "multiline callback" in listed and "class callback" in listed
            runner = work / "runner.ml"
            run([tool, "generate", fixtures, runner], cwd=ROOT)
            generated = runner.read_text(encoding="utf-8")
            assert '.ml2" as mltest_module_' in generated
            assert "Nested.Fixtures.first" in generated and "Nested.More.second" in generated
            assert "setBeforeAll(mltest_module_1.Nested.Fixtures.setup)" in generated
            assert f".line = {expected_line}\n" in generated
            assert '.categories = ["modern"]' in generated and '.covers = ["docs"]' in generated
            assert ".new)" in generated
            if expected_generated is None:
                expected_generated = generated
            else:
                assert generated == expected_generated, "tool compilers generated different source"
            # Nested static class method references already fail in Classic
            # Stage0 (Undefined variable 'Nested.More'). Cover their discovery
            # above; execute the supported callback forms in the runner below.
            class_start = MODERN.index("    class More")
            class_end = MODERN.index("\n}\n\n///", class_start)
            runnable_source = MODERN[:class_start] + MODERN[class_end:]
            (fixtures / "modern.ml2").write_bytes(runnable_source.replace("\n", "\r\n").encode("utf-8"))
            run([tool, "generate", fixtures, runner], cwd=ROOT)
            binary = work / (name + "-runner.exe")
            run([*compiler, runner, binary, "--target", target, "-I", ROOT, "--no-asm"], cwd=ROOT)
            binary.chmod(binary.stat().st_mode | 0o111)
            report_path = work / (name + "-report.json")
            run([binary, "--format", "json", "--output", report_path], cwd=ROOT)
            report = report_path.read_text(encoding="utf-8")
            assert '"failed":0' in report.replace(" ", ""), report
            assert "multiline callback" in report and "escaped callback" in report

            invalid = work / "invalid"
            invalid.mkdir(exist_ok=True)
            for declaration, expected in [
                ("void invalid(int value) { }", "must have zero parameters"),
                ("async dynamic invalid() { return 1; }", "async and iterator"),
                ("struct Box { /// @testmethod\nvoid invalid() { } }", "must be static"),
            ]:
                (invalid / "invalid.ml2").write_text("package invalid;\n/// @testmethod\n" + declaration, encoding="utf-8")
                message = run([tool, "list", invalid], expected=1, cwd=ROOT)
                assert expected in message, message
            print(f"PASS {name}: Modern lexical discovery, metadata/line numbers, generated runner and callback validation", flush=True)


if __name__ == "__main__":
    main()
