# MiniLang 1.3.37

## Features

- The built-in packer supports Linux x64 shared objects. Compiled libraries can
  be packed during the build, packed as a standalone artifact and restored
  exactly:

  ```sh
  python3 mlc_win64.py lib.ml lib.so --emit library --target linux-x64 --pack
  python3 mlc_win64.py --pack-exe lib.so lib-packed.so
  python3 mlc_win64.py --unpack-exe lib-packed.so lib-original.so
  ```

  An unpacked Linux x64 shared object is about 700 KiB, a packed one about
  280 KiB for the reference fixture. The same flags work with the self-hosted
  compiler.

- A shared object has no entry point, so the packed stub runs as `DT_INIT`. The
  dynamic loader maps the library, applies its relocations and calls the stub
  before any caller can reach an exported function. The stub verifies the
  compressed block with FNV-1a, makes the original code pages writable,
  decompresses them in place and restores read-and-execute protection.
  Exported symbols, their addresses and the load-time metadata stay unchanged,
  so the packed file is a drop-in replacement that is still found through the
  normal library search path. A corrupted compressed block aborts the load
  instead of executing the library.

- Compiler-generated `ET_DYN` images pack without moving any segment:
  the executable segment becomes a zero-filled hole, the content behind it is
  compacted and the stub, the compressed code and a copy of the dynamic table
  are appended. The compiled dynamic table has no free `DT_NULL` slot, so it is
  copied into a new writable segment and the stub address is recorded as
  `DT_INIT`. A checked `PT_NULL` program header stores the compacted trailer, so
  `--unpack-exe` recreates the original file byte-for-byte.

- Only safe layouts are accepted. Position-independent executables, libraries
  with `PT_INTERP`, `DT_INIT`/`DT_FINI`/init-array code, text relocations or
  RELR are rejected instead of packed unsafely. Images that do not shrink are
  rejected as before.

- Both compilers report `MiniLang Compiler 1.3.37`. The error text for an
  unsupported library pack option now names the built-in Windows or Linux x64
  packer.

## Tests

- `tests/test_native_packing.py` gains seven shared-object unit tests: layout
  and `DT_INIT` placement, exact roundtrip, rejection of PIE, `DT_INIT`,
  text relocations and truncated images, the no-savings rule and the CLI
  roundtrip.
- `tests/check_native_packing.py` gains a Linux shared-object matrix. The Python
  and self-hosted compilers pack the same fixture to byte-identical images, each
  host restores the original bytes exactly, a consumer program links against the
  packed library and prints `native shared total 55 / native shared pack [OK]`
  with `LD_LIBRARY_PATH` pointing at the packed directory, and a corrupted
  payload no longer loads.
- The Python unified suite gains the `packing: Linux shared object roundtrip and
  load` gate. The self-hosted suite packs, restores and loads the same library in
  its Linux section.
- Runtime behavior was verified on Linux x64 (Ubuntu, glibc 2.39): packed and
  unpacked libraries export the same symbols and produce the same results,
  including managed integer and string returns.

## Compatibility

- Windows PE executables, DLLs and Linux executables pack exactly as before.
- The checked-in loader stubs were regenerated from
  `mlc/pack_stubs/loader.S` because the shared-object stub was added. The
  Windows stub now uses an equivalent `add` encoding that the current GNU
  assembler prefers, so packed Windows images can differ byte-wise from 1.3.36
  for the same input. Behavior and the byte parity between both compilers are
  unchanged.
- `docs/api/` stays at the 1.3.34 reference. It is regenerated with MiniDoc
  0.5.0, which is not available in this environment.
