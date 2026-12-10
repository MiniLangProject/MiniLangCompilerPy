# MiniLang 1.3.25 — native extern identity and library parity

Both compiler CLIs and the `MINILANG_VERSION` conditional-compilation constant
report **1.3.25**. The native module metadata format and shared runtime ABI
versions remain unchanged. Rebuild affected libraries and applications with
this release so their declarations and generated code include the corrections.

## Native FFI declarations retain their package

The Python compiler now preserves synthetic file identities such as
`<native:p:std.io.file>` when collecting external function signatures and
external struct layouts from a compiled MiniLang DLL or SO. These identities
are keys in the native-module package table; they are not filesystem paths.

Previously, applying filesystem path normalization to those keys lost the
package. Valid declarations such as `std._linux_fs._open` and
`std.io.file._open` then collided as an unqualified `_open`, causing a false
`Duplicate extern function declaration` error. External struct names and
struct-typed parameters could also lose their package qualification.

The self-hosted compiler already preserved synthetic native identities in its
path cache. Its signature collector now also qualifies non-scalar struct
parameter types with the declaration's package and namespace, matching the
Python compiler. Explicitly qualified types and primitive ABI spellings retain
their meaning. Ordinary source paths keep the existing normalization.

Both collectors retain nested namespaces and global declarations. Genuine
duplicate externs and same-package function/extern conflicts remain errors;
both self-hosted compilation pipelines report those errors consistently.

## Identical ASM scratch operands in native metadata

Both self-hosted syntax parsers now create ASM scratch initializers as `Num(0)`.
The old `Int` leaf name was not part of the compact AST schema and produced a
missing node. This made full-body native content identities differ from the
reference compiler even when the source and public interface were identical,
including the Linux helpers in `std.time`.

The correction uses the same canonical AST node in Classic and Modern source
and retains full content-compatibility validation. It addresses the specific
mixed-compiler `std.time` identity difference recorded during the 1.3.24
investigation. No image bytes, metadata fields or content fingerprints are
ignored to make differing compiler outputs agree.

## Canonical native code and diagnostics

The self-hosted backend now follows the reference compiler when emitting
native-library support and semantic adapters. Compiler-generated statements
without source-line metadata do not acquire invented line updates. Their
runtime error-origin paths use the same display normalization, while their
native declaration identities remain unchanged. Imported declaration groups
retain the same module-initialization guards, and library-initialization errors
return directly through the library return path after releasing synchronized
acquisitions.

The garbage collector emits binary-struct dispatch only when a registered
binary layout exists. Scalar-only layouts do not emit an unused pointer save;
reference layouts still trace their declared string, bytes and array slots.
Binary-field conversion errors now use the same messages as the reference
compiler, without changing their error codes or validation rules.

Imported global declarations retain their type contracts without re-running
metadata placeholder initializers. Persistent library state is allocated in
the same order as program globals, and ELF run-path tags use the same canonical
order. The Python backend stops emitting disabled reference-counting helpers
after their return instruction instead of appending unreachable instructions.

The CLI catches declaration-collector errors in both native entry paths and
reports the qualified `CompileError` with exit code 2. Invalid declarations do
not create an output image.

When inlining a user function inside generated library dispatch, the native
backend now saves, switches and restores the current function identity. Native
semantic dispatch therefore uses the inlined callee's context, preserving the
required host-bound calls in libraries that import the standard library.

## Included corrections since the previous published packages

The previous published packages were **1.3.22**. This release also includes the
intervening source updates:

- [1.3.23](RELEASE_NOTES_1.3.23.md): dispatch user methods such as `Status`,
  `Stop` and `Close` according to receiver identity, including compiled-library
  calls. Actual Thread objects retain Thread behavior; user receivers keep
  ordinary member calls. Receiver and arguments are evaluated once and remain
  rooted across nested calls and garbage collection.
- [1.3.24](RELEASE_NOTES_1.3.24.md): declare Windows `RtlMoveMemory` with its
  actual `void` return while preserving Linux `memmove`'s pointer return.
  Preserve ordinary field/parameter arrays beginning with names such as `node`
  or `array` during native metadata canonicalization and source-contract
  traversal.

Historical release notes and reports retain the versions, executable hashes and
verification scope under which they were produced. Their earlier test results
are not relabeled as fresh 1.3.25 release runs.

## Regression coverage and release verification

The Python collector suite, `tests/test_native_extern_packages.py`, uses the
real parser and native interface serialization/restoration. The self-hosted
`tests/native_extern_packages.ml` fixture exercises its actual parser, metadata
projection/restoration and signature/layout collectors. The cases cover
distinct packages with equal FFI names, nested namespaces, qualified struct
parameters, unchanged scalar types, opaque native identities, global externs,
real duplicates and both orders of function/extern conflicts.

The shared `tests/check_native_extern_parity.py` driver builds native libraries
and executable consumers with both compilers. It covers external declarations,
standard-library imports and ASM scratch metadata in Classic and Modern source.
Sources are hidden before native-library consumers are built. Exact image-byte
comparisons retain metadata and complete content identities. The driver also
checks execution on its supported host target and records cross-compilation
separately.

`tests/check_native_extern_diagnostics.py` verifies genuine declaration
conflicts and valid equal names in unrelated packages through both CLI pipeline
flags. `tests/check_gc_binary_layout_parity.py` compares full images with no
binary layouts, scalar layouts, and reference layouts; its runtime checks cover
explicit collection and rejected field assignments with preserved values.

The [1.3.25 release verification matrix](docs/reports/release-1.3.25-version-matrix.json)
records the exact executed cases, compiler and bundled-tool hashes, version
checks, build options, packing checks and host limitations. Final archive and
source-commit checks accompany the downloads as
`release-1.3.25-package-verification.json`. The focused regression matrices
establish their recorded cases, not arbitrary compatibility of every native
library dependency graph.

Windows and MinUX images are cross-compiled and checked on the Linux build host;
this release's verification does not claim Windows/Wine or MinUX guest execution.

## Downloads

- [Python reference compiler](https://github.com/MiniLangProject/MiniLangCompilerPy/releases/tag/v1.3.25):
  a ZIP of the complete tagged source tree, standard library, tests and
  documentation. Python 3.11 or newer is required.
- [Native compiler](https://github.com/MiniLangProject/MiniLangCompilerML/releases/tag/v1.3.25):
  Windows x64 ZIP, Linux x64 tar.gz and packed MinUX x64 tar.gz. Windows/Linux
  bundles include `mlfmt` and `mltest`; all bundles contain the matching standard
  library, runtimes, licenses, examples and `BUILD_INFO.json`.

Archive and report downloads have SHA-256 sidecars. Compiler and tool images
are built from the 1.3.25 source. Unchanged media and MinUX runtime libraries are
reused from the official 1.3.22 packages after verifying archive and library
hashes, source equality, and the MinUX runtime manifest. The packed MinUX image
uses the existing MLNPACK1 format and loader; LZ4 HC is a packaging dependency
only, with no added deployed runtime dependency.

Extract the complete package. See the
[native installation guide](https://github.com/MiniLangProject/MiniLangCompilerML/blob/v1.3.25/README-BINARY.md)
and [native library guide](docs/NATIVE_LIBRARIES.md) for deployment, replacement
compatibility and platform requirements. Full managed native imports target
Windows and Linux x64; MinUX retains its earlier restricted library mode.
