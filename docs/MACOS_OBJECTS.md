# macOS ARM64 object pipeline

Both compilers emit real relocatable MiniLang `.mlo` files and link them directly
into ARM64 Mach-O executables. The implementation uses the same native encoder,
dyld imports, rebases and ad-hoc code signature as the monolithic path. No host
assembler, C compiler or external linker is needed.

## Commands

```sh
python3 mlc_win64.py examples/macos_managed.ml managed --target macos-arm64 --object-pipeline
python3 mlc_win64.py examples/macos_managed.ml managed --target macos-arm64 --object-emit-only
python3 mlc_win64.py unused-source.ml managed-relinked --target macos-arm64 --link-obj-dir tmp/managed
```

The native self-hosted compiler accepts the same options. `--object-emit-only`
implies the object pipeline and leaves the executable output untouched. The
standalone linker needs only the object directory; the source placeholder is
not read. Object files are ordered by their numeric filename prefix.

The Python compiler partitions its canonical unlinked instruction stream at
function boundaries. Its entry fragment contains the data sections; subsequent
fragments contain function/runtime text. The self-hosted compiler emits bounded
function batches and their newly allocated data sections directly to disk. Its
linker reads each fragment twice and retains the final sections and relocation
records. The Python compiler retains its existing whole-program generation
memory cost. These are execution-equivalent pipelines; they need not choose
identical fragment boundaries.

## Container and relocation contract

The binary container remains `MLO1`, version 2. Strings and section payloads use
32-bit little-endian lengths. Each object contains text, read-only data, writable
data and a zero-filled section size, plus labels and relocation records. No
finished Mach-O image is embedded in an object.

- The kind is `macos-arm64:entry`, `macos-arm64:module` or
  `macos-arm64:support`. Foreign-target objects are rejected.
- Import metadata `macos-arm64:libSystem` contains the exact ordered runtime
  import table. Objects from an incompatible runtime ABI are rejected.
- Text fixup kinds use `arm64:KIND:SIGNED_ADDEND`. `KIND` is one of `jump`,
  `branch26`, `branch19`, `adr21`, `page21`, `pageoff12`, `pageoff_load8`.
  ADRP page calculations are performed only after the final virtual layout is
  known. The fixed three-instruction `jump` reserves all twelve bytes.
- Targets are symbol names or version-2 numeric offsets local to the source
  object's text. Canonical compiler output keeps unique native symbol names.
- Data relocations use `abs64`. The linker emits a dyld rebase for every such
  pointer, including immortal managed objects and function references.

The linker checks the target/import contract, a unique `_start`, duplicate and
unresolved symbols, section bounds, relocation alignment, relocation overlap,
unknown relocation kinds and signed addends. The encoder additionally checks
instruction displacement ranges. Link failures do not replace an existing
executable. Debug information still uses the monolithic pipeline;
`--debug-info` with explicit object mode is rejected in both compilers.

## Verification

`tests/test_macos_objects.py` checks binary round-trips, malformed containers,
cross-compiler standalone linking, byte identity against monolithic output and
execution of emitted A64. Its independent native probe covers a cross-fragment
branch, a nonzero page/address addend, zero-filled storage and an absolute data
pointer after a nonzero image slide. Managed fixtures cover arrays, bytes,
cyclic objects, dynamic strings, captured closures, floating point, collection,
typed indirect calls/callbacks and the concurrent collector. A complete TLS
import graph additionally exercises empty pruned function fragments and crosses
the emitter's explicit collection stride; its stream, delayed-completion and
listener cases run against the independent Network/Blocks model.

The optional emulator is a test dependency, never an application dependency.
These tests establish behavior for their executed CPU models and schedules;
they do not replace native Apple loader or hardware acceptance. On an Apple
Silicon Mac, add `--object-pipeline` to `tests/run_macos_native.py`. Every selected
fixture is then emitted through MLO, independently relinked without source, and
compared byte-for-byte before native execution and signature verification.
