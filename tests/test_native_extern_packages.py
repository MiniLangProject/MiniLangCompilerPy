"""Preserve native module packages during FFI signature/layout collection.

Exercise the real parser and native interface serialization/restoration. No
native image is loaded and no operating-system FFI function is invoked.
"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mlc import minilang_parser as ml, native_imports
from mlc.compiler import (collect_extern_sigs, collect_extern_structs,
                          load_modules_recursive)
from mlc.errors import CompileError


class NativeExternPackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="mlc-native-extern-")
        self.root = Path(self.temporary.name)
        ml.set_compile_target("linux-x64")
        ml.set_compile_defines({})

    def tearDown(self):
        self.temporary.cleanup()

    def provider(self, package, body, *, native=True):
        name = (package or "global").replace(".", "_")
        filename = self.root / (name + ".ml")
        filename.write_text(("package " + package + "\n" if package else "")
                            + body, encoding="utf-8")
        _, statements, aliases, packages = load_modules_recursive(
            ml, str(filename), target="linux-x64")
        if not native:
            return statements, packages
        snapshot = native_imports.snapshot(
            ml, statements, packages, aliases, str(filename), "linux-x64")
        owner = native_imports.NativeImport(
            str(filename.with_suffix(".so")), snapshot.entry_id,
            snapshot.records, snapshot.aliases,
            [native_imports.getter_symbol(snapshot.entry_id), 0, 0, 0, [], []])
        declarations = []
        native_packages = {}
        for record in snapshot.records:
            declarations.extend(native_imports.declarations(ml, record, owner))
            native_packages[native_imports.canonical_filename(record[0])] = record[1]
        return declarations, native_packages

    def test_equal_extern_names_in_distinct_native_packages(self):
        body = 'extern function _open(path as cstr, flags as int, mode as u32) from "libc.so.6" symbol "open" returns i32\n'
        first, first_packages = self.provider("std._linux_fs", body)
        second, second_packages = self.provider("std.io.file", body)
        signatures = collect_extern_sigs(
            ml, first + second, {**first_packages, **second_packages})
        self.assertEqual(set(signatures), {"std._linux_fs._open", "std.io.file._open"})
        for value in signatures.values():
            self.assertEqual(value["symbol"], "open")
            self.assertEqual(value["params"], [
                {"ty": "cstr", "out": False}, {"ty": "int", "out": False},
                {"ty": "u32", "out": False}])

    def test_native_struct_names_and_parameter_types_keep_their_packages(self):
        body = '''extern struct Point
    x as i64
    y as i64
end struct
extern function inspect(point as Point) from "ffi-fixture.so" returns i32
'''
        first, first_packages = self.provider("fixture.first", body)
        second, second_packages = self.provider("fixture.second", body)
        packages = {**first_packages, **second_packages}
        layouts = collect_extern_structs(ml, first + second, packages)
        signatures = collect_extern_sigs(ml, first + second, packages)
        self.assertEqual(set(layouts), {"fixture.first.Point", "fixture.second.Point"})
        for package in ("fixture.first", "fixture.second"):
            self.assertEqual(layouts[package + ".Point"]["size"], 16)
            self.assertEqual(signatures[package + ".inspect"]["params"],
                             [{"ty": package + ".Point", "out": False}])

    def test_native_namespace_is_appended_to_the_package(self):
        statements, packages = self.provider("fixture.namespaced", '''namespace inner
extern function probe(value as int) from "ffi-fixture.so" returns int
end namespace
''')
        self.assertEqual(set(collect_extern_sigs(ml, statements, packages)),
                         {"fixture.namespaced.inner.probe"})

    def test_unrelated_native_user_function_does_not_conflict(self):
        external, external_packages = self.provider("fixture.external",
            'extern function probe() from "ffi-fixture.so" returns int\n')
        user, user_packages = self.provider("fixture.user", '''function probe()
    return 7
end function
''')
        self.assertEqual(set(collect_extern_sigs(
            ml, external + user, {**external_packages, **user_packages})),
            {"fixture.external.probe"})

    def test_same_native_package_duplicates_are_still_rejected(self):
        statements, packages = self.provider("fixture.duplicate",
            'extern function probe() from "ffi-fixture.so" returns int\n')
        with self.assertRaisesRegex(CompileError, "Duplicate extern function declaration: fixture.duplicate.probe"):
            collect_extern_sigs(ml, statements + statements, packages)
        statements, packages = self.provider("fixture.duplicate", '''extern struct Point
    x as i32
end struct
''')
        with self.assertRaisesRegex(CompileError, "Duplicate extern struct declaration: fixture.duplicate.Point"):
            collect_extern_structs(ml, statements + statements, packages)

    def test_same_native_package_function_conflict_is_still_rejected(self):
        statements, packages = self.provider("fixture.conflict", '''extern function probe() from "ffi-fixture.so" returns int
function probe()
    return 7
end function
''')
        with self.assertRaisesRegex(CompileError, "Name conflict: fixture.conflict.probe"):
            collect_extern_sigs(ml, statements, packages)

    def test_source_package_lookup_still_normalizes_real_paths(self):
        statements, packages = self.provider("fixture.source", '''extern struct Point
    x as i32
end struct
extern function probe(point as Point) from "ffi-fixture.so" returns int
''', native=False)
        (self.root / "nested").mkdir()
        for node in statements:
            node._filename = str(self.root / "nested" / ".." / Path(node._filename).name)
        self.assertEqual(set(collect_extern_structs(ml, statements, packages)),
                         {"fixture.source.Point"})
        self.assertEqual(collect_extern_sigs(ml, statements, packages)["fixture.source.probe"]["params"],
                         [{"ty": "fixture.source.Point", "out": False}])

    def test_native_global_extern_stays_unqualified(self):
        statements, packages = self.provider(None,
            'extern function probe() from "ffi-fixture.so" returns int\n')
        self.assertEqual(set(collect_extern_sigs(ml, statements, packages)), {"probe"})


if __name__ == "__main__":
    unittest.main()
