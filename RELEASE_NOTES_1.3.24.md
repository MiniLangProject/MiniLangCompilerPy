# MiniLang 1.3.24 — native-library copy declarations and metadata names

This support patch addresses two native-library build failures. Both compiler
CLIs and the `MINILANG_VERSION` conditional compilation constant report
**1.3.24**. The native module metadata format and shared runtime ABI versions
are unchanged.

## Platform-correct copy declarations

Generated Windows library support now declares
`kernel32.dll!RtlMoveMemory(ptr, ptr, u64)` with a `void` result. Its previous
pointer result conflicted with correct declarations in user libraries,
including MiniGui. Both compilers generate the corrected declaration, and the
self-hosted compiler's own native-byte-copy declaration is aligned with it.

Linux continues to declare `libc.so.6!memmove(ptr, ptr, u64)` with its pointer
result. Generated library support discards the copy function's return value on
both platforms. The change preserves Linux code that uses `memmove`'s returned
destination pointer.

## Preserve ordinary names in native metadata

The self-hosted compiler now distinguishes an encoded array from the ordinary
values inside it when canonicalizing metadata and applying source contracts.
Previously, a three-element field or parameter list such as
`["node", "x", "y"]` could be mistaken for an internal AST node. A valid struct
with those field names could therefore fail during native-library emission.

The correction retains the original field positions, parameter names, default
arrays, declarations and type identities. Application APIs do not need to be
renamed. The Python compiler already handles these payload arrays as data;
the regression fixtures are shared by both repositories.

## Targeted verification

The final 1.3.24 compilers pass these focused checks:

- `tests/check_library_copy_abi.py` builds a library that declares the platform
  copy function explicitly, hides its source, then builds consumers with both
  compilers. All four producer/consumer combinations execute on Linux and
  cross-compile for Windows. Linux execution checks copied bytes, guard bytes
  and the returned destination pointer.
- `tests/check_native_metadata_names.py` exercises field and parameter lists
  beginning with `node` or `array`, default array values, imported type and
  field identities, and a library callback into an application-defined type.
  Both source builds and all four source-free producer/consumer combinations
  pass on Linux, with nine assertions per execution. The corresponding Windows
  builds also pass cross-compilation.
- The actual staged MiniGui Windows library builds with the corrected Python
  compiler. A minimal native-library dependency followed by a `DragNode`
  declaration also compiles and executes with the patched native candidate.

The preceding Thread/member dispatch matrix also passes with the final native
1.3.24 executable. Its bootstrap, exact executable hash and final matrix
results are recorded in [the support verification report](docs/reports/native-library-1.3.24.json).

Run the focused matrices from either compiler checkout, with the Python
reference repository available beside the self-hosted repository:

```sh
python3 tests/check_library_copy_abi.py --native /path/to/rebuilt/mlc
python3 tests/check_native_metadata_names.py --native /path/to/rebuilt/mlc --cross-windows
```

Windows execution was unavailable on the build host. Cross-compilation is not
reported as a Windows runtime result. These focused matrices establish the
listed cases; they do not establish arbitrary interchangeability of every
source/native dependency graph across the two compilers.

## Separate mixed-compiler identity observation

A mixed build using the 1.3.23 compilers rejected a source/native combination of
`std.time`. The standard-library source files were identical, and the projected
public declaration trees matched exactly, but their complete body-content
identities differed. The exact body representation difference has not been
established in this investigation. This observation is separate from the
metadata name-list failure fixed above.

Content compatibility checks remain enforced. Build an affected dependency
graph consistently with one compiler and its matching standard library rather
than bypassing those checks. The targeted mixed-compiler fixtures above do not
remove this separately observed limitation.

See the [native library guide](docs/NATIVE_LIBRARIES.md) for existing lookup,
ownership, deployment and compatibility requirements, and the
[1.3.23 release notes](RELEASE_NOTES_1.3.23.md) for the preceding Thread/member
dispatch correction.
