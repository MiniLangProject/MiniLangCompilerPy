# MiniLang 1.3.35

## Fixes

- Linux x64 double formatting matches the Windows CRT exactly. `_gcvt` used
  `%f`/`%e` before, so Linux printed `1e+15` where Windows prints `1.e+015`, kept
  trailing zeros and rounded differently. The Linux runtime now imports
  `snprintf` from `libc.so.6`, asks for 17 significant digits, rounds them to 17
  and then to 15 digits with the same half-up discriminator as the Windows CRT,
  and builds the shortest form itself (`100.`, `1.e+015`, `123456789012345`).
  Special values keep the x87 encodings (`1.#INF`, `-1.#INF`, `1.#QNAN`,
  `1.#SNAN`, `-1.#IND`, `-0.`). All 9,103 formatting cases recorded on Windows
  reproduce byte for byte.
- `std.bytes`, `std.memory`, `std._native_memory` and
  `std.concurrent.shared_value` declare their Windows `RtlMoveMemory` bindings
  with `returns void` again. 1.3.34 declared `returns ptr` while the compiler
  injects a `void` helper for the same symbol, so every `--emit library` build
  that imported `std.bytes` stopped with `incompatible ABI signature for native
  target 'kernel32.dll' symbol 'RtlMoveMemory'`. No call site used the result,
  and the Linux `memcpy` bindings keep their destination pointer.
- The self-hosted compiler compiles `async`/`await` again. Dead-function
  pruning read every filename that appears in the AST from disk, and the
  synthetic name `__ml_generated__` used by async, iterator and `select` lowering
  made that read fail, which aborted the compile. The pass now bails out
  conservatively for missing sources, exactly like the Python compiler.
- Both backends emit the same callsite-line stores again. Rewritten nodes
  (member-call dispatch, `synchronized` acquire/release and `defer` captures)
  carry a source position but no precomputed line, so the Python backend now
  derives the callsite line from the node position exactly like the self-hosted
  backend, and the self-hosted backend no longer attaches source positions to
  the synthetic acquire/release captures. The
  `'<receiver>' has no function '<name>'` diagnostic also names the receiver
  instead of repeating the method name. Scaffolding that the front end creates
  for `async` (wrapper, entry, forwarding arguments and the submit call) keeps
  its compiler-generated identity in both front ends, so its debug metadata
  stores `__ml_generated__` instead of a synthetic absolute path.
  Programs that import `std.concurrent.thread_pool` - including
  `tests/language_async_variadic.ml` - therefore build to identical images on
  both backends again.

## Standard library

- `std.math.vector` covers 2D, 3D and N-dimensional vectors: `vec2`, `vec3`,
  `fromArray`, `zeros`, `add`, `subtract`, `hadamard`, `scale`, `dot`, `cross2`,
  `cross`, `normSquared`, `norm`, `normalize`, `distance`, `angle` and
  `project`. Integral input keeps exact `int` results; mixed or floating input
  promotes to `float`. `norm` scales before squaring so large and subnormal
  vectors stay finite.
- `std.math.matrix` adds row-major matrices with `fromFlat`, `fromRows`, `zeros`,
  `identity`, `diagonal`, `at`, `row`, `column`, `toRows`, `transpose`, `add`,
  `subtract`, `hadamard`, `scale`, `multiply`, `multiplyVector`,
  `vectorMultiply`, `outer`, `trace`, `determinant` (exact integer path plus
  LU-based float path), `solve` and `inverse`.
- `std.math._linear` holds the shared shape checks and promotion rules.
  `docs/LINEAR_ALGEBRA.md` documents the API, the type rules and the numerical
  guarantees.

## Tests

- `tests/linux_float_format.ml` verifies the complete Windows formatting
  contract on Linux instead of three carry cases, and `tests/bytes_64bit.ml`
  keeps its strict `-0.` assertion.
- `tests/std_library_abi.ml2` is a new unified-suite gate that emits a library
  for `windows-x64` and `linux-x64` from a consumer importing `std.bytes`,
  `std.memory` and `std.concurrent.shared_value`, so the copy ABI cannot regress
  unnoticed. `tests/binary_fields.ml` declares its own Windows copy helper with
  `returns void` for the same reason.
- `scripts/run_tests.ps1` pins the refreshed self-hosted runtime blob
  (2,429 + 1,074 bytes, 2,639 bytes spliced, 96 labels) and checks that all four
  rip-relative patch sites, including the new `snprintf` thunk, sit on an
  `FF 15` indirect call. The harness also keeps running when a fixture writes to
  stderr on purpose (PowerShell escalated the child's stderr to a terminating
  error and aborted the run at `process_spawn`), and its version check expects
  the current compiler version again.
- `tests/linear_algebra.ml2` and `tests/language_async_variadic.ml` run on both
  targets and both compilers.

## Documentation

- The standard-library sources validate with the documented MiniDoc baseline:
  only the 16 known `std/reflect` class-method warnings remain, and the new
  linear-algebra modules are clean.
- `docs/api/` still contains the 1.3.34 reference. It is regenerated with
  MiniDoc 0.5.0, which is not available in this environment; the new modules are
  documented through their MiniDoc comments and
  [docs/LINEAR_ALGEBRA.md](docs/LINEAR_ALGEBRA.md).
