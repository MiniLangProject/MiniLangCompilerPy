# MiniLang 1.3.25 — native-library extern package identities

The compiler CLI and the `MINILANG_VERSION` conditional compilation constant
report **1.3.25**. The native module metadata format and shared runtime ABI
versions are unchanged.

## Preserve native-module package lookup

The Python compiler now preserves synthetic file identities such as
`<native:p:std.io.file>` when collecting external function signatures and
external struct layouts from a compiled MiniLang DLL or SO. These identities
are keys in the native-module package table; they are not filesystem paths.

Previously, applying filesystem path normalization to those keys lost the
package. Valid declarations such as `std._linux_fs._open` and
`std.io.file._open` then collided as an unqualified `_open`, causing a false
`Duplicate extern function declaration` error. External struct names and
struct-typed parameters could also lose their package qualification.

Native package and nested namespace names are now retained. Ordinary source
paths still use the existing normalization. Genuine duplicate declarations and
same-package function/extern conflicts are still rejected. The self-hosted
compiler already preserves synthetic native-module paths in its path helper;
its corresponding behavior is covered by the shared regression matrix.

## Regression coverage

`tests/test_native_extern_packages.py` exercises the real parser and the native
interface serialization/restoration path. It covers distinct packages with the
same external function or struct name, qualified struct parameters, nested
namespaces, unrelated user functions, real duplicates, function/extern
conflicts, ordinary source paths and global extern declarations.

Run the focused Python collector tests from the source checkout:

```sh
python3 -m unittest discover -s tests -p test_native_extern_packages.py -v
```

This test does not load native images or invoke operating-system FFI functions.
It complements the native producer/consumer and exact-byte comparison matrix
for the release rather than establishing arbitrary program compatibility.

The preceding copy-signature, metadata-name and Thread/member dispatch fixes
are retained; see the [1.3.24](RELEASE_NOTES_1.3.24.md) and
[1.3.23](RELEASE_NOTES_1.3.23.md) release notes.
