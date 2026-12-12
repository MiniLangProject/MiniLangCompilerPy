# MiniLang 1.3.28 — Windows x64 relocation and packing fixes

Rebuild existing Windows programs with this release. Earlier compilers
could leave absolute pointers at their preferred addresses when Windows
loaded a program elsewhere. A call through such a pointer could cause
`0xC0000005`. Both direct compilation and native object linking now emit
the required PE relocations. The shared-library ABI is unchanged.

Use `--pack` with Windows x64 programs, project resources and MiniLang DLLs.
Standalone `--pack-exe` and `--unpack-exe` also accept these DLLs. Plugin
metadata, exports and embedded resources remain available for discovery
and imports. The packer preserves the Windows icon section. Repacking an
old executable cannot replace missing link information.

Generated library support code now uses stable source names when the
build directory and project directory differ.

See the [packing guide](docs/EXECUTABLE_PACKING.md) and the
[verification matrix](docs/reports/release-1.3.28-version-matrix.json).
