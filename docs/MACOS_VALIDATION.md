# macOS ARM64 validation record

## Integration with MiniLang 1.3.49 (2026-12-26)

Both `feature/macos-arm64` branches now integrate their respective 1.3.49
`main` histories. The Windows-hosted self-hosted compiler was rebuilt from the
merged source and reports `MiniLang Compiler 1.3.49`. The Darwin callback and
foreign-call lowering incorporates the newer managed-string FFI conversions
while preserving full-width ARM64 tagged pointers and indirect native calls.

The 1.3.49 standard-library integration adds Darwin file metadata, timed TCP
connect and portable ARM64 paths for BigInt modular arithmetic and linear
algebra. The direct `ChildProcess` API introduced on `main` remains unavailable
on macOS; the existing shell-based process operations are available.

Cross-build and emulation results from Windows and WSL/Unicorn 2.1.4:

- The Python compiler built the complete 1.3.49 self-hosted compiler as a
  **509,413,600-byte** ARM64 Mach-O image. Its ad-hoc CodeDirectory hashes
  verified independently. A64-emulated execution with
  `argv = ("mlc", "--version")` returned exactly
  `MiniLang Compiler 1.3.49\n` and exit code 0. SHA-256:
  `9592109bdae5839e74e5389c8827f1a91e3a79b0422928fe13fc5fb9f4cca400`.
- The WSL Python-compiler macOS suite completed **100 tests**, all passing.
  The Darwin ABI suite completed **31 tests** with both compilers, with one
  optional skip. The Mach-O suite completed **8 tests** with one optional skip.
  The generated Darwin common runtime still reproduces all **818 operations**
  from the shared emitter, and the native-module AST generator check passes.
- The Windows dual-compiler macOS suite ran **98 tests** (38 platform-dependent
  skips). Its two failures came from a test fixture written in the Windows
  default code page. After writing that fixture as UTF-8, both affected
  managed-object tests passed on rerun. No compiler or emulation failure
  remained in that run.
- Both compilers generated and emulated the 1.3.49 application-stdlib and
  portable BigInt fixtures. The Python compiler also generated and emulated
  the linear-algebra fixture. The self-hosted compiler generated **520
  canonical ARM64 object files** for the complete compiler. The Python linker
  consumed those ML-generated objects and wrote a **509,479,648-byte** Mach-O.
  Its CodeDirectory hashes verified independently; A64-emulated `--version`
  returned `MiniLang Compiler 1.3.49\n` and exit code 0. SHA-256:
  `09cefba4cd5275bd94d00fd9e9959125e9632e157cf327b778de9d74be2a7cc2`.
- The self-hosted linker did not write the full image after 60 minutes and was
  stopped on the Windows host. It consumed about 30.35 GiB of working memory.
  Its full-image link remains unverified for 1.3.49, although the smaller
  self-hosted macOS link and execution fixtures passed.

These are cross-compilation and emulated execution results. No native Apple
acceptance or macOS-hosted self-rebuild has been recorded.

## Integration with MiniLang 1.3.39 (2026-12-21)

Both `feature/macos-arm64` branches now contain their respective 1.3.39 `main`
histories. The self-hosted Windows compiler was rebuilt from the merged source
and reports `MiniLang Compiler 1.3.39`. Both compilers produce ARM64 Mach-O
programs whose hello-world output and exit status agree in the independent
emulator. The main integration also regenerated the self-hosted Darwin common
runtime from the current shared emitter: **818 operations** reproduce exactly.

Cross-builds ran on Windows; ARM64 execution checks ran on Ubuntu x86_64 under
WSL with Unicorn 2.1.4:

- The macOS suite ran **98 methods** with both compilers. 97 passed in the full
  run. The remaining assertion checked the Unix execute bit of an `.app`
  executable written through a Windows-hosted compiler; the WSL test adapter
  now sets that bit, and the affected test passed when rerun. Two new ARM64
  socket-ABI regressions passed with both compilers: one covers Darwin
  `sockaddr`, `fcntl` and `SO_BROADCAST`; the other covers IPv4/IPv6 resolver
  and interface layouts.
- The Darwin ABI suite passed **31 methods** with both compilers and the native
  bridge probe. The ARM64 suite passed **22 methods** with one optional skip;
  the native assembler and compatibility probes were enabled. The Mach-O
  suite passed **8 methods**, including the self-hosted writer probe.
- All standard-library provider bodies compiled for macOS. The new
  `std.net._ipv4`/`_ipv6` paths use Darwin resolver, interface and poll layouts;
  the portable Linux IPv6 regression still passed. The native-module AST
  schema and generated Darwin GC synchronization source pass their checks.
- The Python 1.3.39 compiler cross-built the complete 1.3.39 self-hosted
  compiler as a **470,197,120-byte** ARM64 Mach-O image. Its ad-hoc
  CodeDirectory hashes verified independently, and A64-emulated execution with
  `argv = ("mlc", "--version")` returned exactly `MiniLang Compiler 1.3.39\n`
  and exit code 0. SHA-256:
  `7dd4012d63f5a21cc6cfe10dacbc5a31b8b3782ff89e3875f8e50db10c7f3df8`.
- The self-hosted 1.3.39 Windows compiler built the same source with the
  macOS object pipeline in one command: **507 objects**, followed by a
  **470,263,168-byte** ARM64 Mach-O image. Its CodeDirectory hashes verified,
  and A64-emulated `--version` returned the same output and exit code.
  SHA-256: `8d5e5edcd40ef8a99bb4b92cb909b920495ef11710cb988120cf9088c358c73a`.
  The compiler host used a 32 GiB virtual heap reserve and
  `--compiler-gc-limit 28g`; peak committed process memory was about 30.6 GB.
  The 256 MiB mark-stack reservation is committed on demand, starting at
  64 KiB, and resolves the overflow observed with the previous 64 MiB limit.

The self-hosted full build used these host and target settings on Windows:

```powershell
python ..\MiniLangCompilerPy\mlc_win64.py mlc_win64.ml build\mlc_host.exe --target windows-x64 -I . --no-object-pipeline --heap-reserve 32g --heap-commit 512m
.\build\mlc_host.exe mlc_win64.ml build\mlc_macos_arm64 --target macos-arm64 -I . --object-pipeline --compiler-gc-limit 28g --heap-reserve 8g --heap-commit 512m --heap-shrink --heap-shrink-min 16m --gc-limit 1536m
```

These are cross-compilation and emulated execution results. Native Apple
acceptance remains the gate described below.

## Earlier completion record (2026-12-08)

Date: **2026-12-08**. Scope: the completion update on `feature/macos-arm64` in
`MiniLangCompilerPy` and `MiniLangCompilerML`: concurrent GC, expanded C FFI,
TLS 1.3, AppKit, native output/debug/cache tools and the ARM64 object pipeline.

**No program in this record was executed on a real Mac.** The development host
was Linux x86_64 with Python 3.12.16 and optional test-only Unicorn 2.1.4.
Emitted A64 instructions execute in an independent CPU emulator; native system
calls and frameworks are modeled at their ABI boundaries. Those test tools are
not dependencies of either compiler or of generated macOS programs.

## Completed test groups

| Check | Result | Scope |
| --- | --- | --- |
| Encoder, Mach-O, ML/Python lowering/bridge parity, scalar/language regressions, Modern parser, tooling and imported-FFI cache invalidation | **83 passed**, 41.065 s in the final combined run | Includes the 77 existing core groups, 5 output/cache groups and 1 new imported-layout cache regression. Optional ML writer/encoder/bridge probes were enabled. |
| Managed runtime against both compilers | **9 groups passed** | Heap graphs, classes, arrays/typed/packed storage, closures, iterators, async/thread contexts, strings/bytes/slices/errors, boxed floats, general FFI and portable std. These ran with the 17 std groups in a successful 26-group run (296.519 s). |
| Standard library and framework ABI | **17 groups passed**, 201.642 s in the final run | Source/platform contracts, identical std trees, complete provider compilation, crypto vectors, native pointer vectors, synchronization, media and MIDI interfaces. The final run selects the compiler with automatic macOS MLO support. |
| Expanded FFI plus existing scalar/callback regressions | **27 groups passed**, 22.007 s with both compilers | Typed indirect calls, nested/HFA/small/large aggregates, stack exhaustion, `x8` returns, variadic aggregates, omitted out arguments, independent captured contexts, foreign callbacks and GC reentry. Includes 15 target/layout diagnostic subcases. |
| Concurrent collector | **7 groups passed**, no skips | Four native-event protocol groups and three managed SATB/worker groups, including two scheduler quanta, mutation during marking, free-list reuse, overflow retention, frame budgets and lock profiling. |
| AppKit application context | **3 groups passed**, 35.236 s with both compilers | Window construction bytes, typed delegates, bounded event pumping, close/Quit/reinitialization, main-thread guards and initializer failure ownership. |
| Network TLS/Blocks | **7 groups passed**, 202.818 s with both compilers | Eleven scenarios per compiler. Includes native completion calls, verification failure, delayed completions after timeout/GC, I/O/EOF/shutdown, listener ownership and the accept-timeout race. A final certificate-chain/listener check also passed with both compilers (139.792 s). |
| SecureTransport failure cleanup | **3 groups passed**, 42.130 s with both compilers | Five scenarios: two client verification failures, server setup after identity import, DER fallback and malformed PEM cleanup. The probe keeps all provider functions reachable. |
| ARM64 MLO files and linker | **9 groups passed**, no skips | Eight container/relocation/CLI/execution groups (21.648 s) plus a large TLS import-graph regression (207.671 s). Both compilers produce and consume each other's objects. |

These are **165 distinct test methods/groups**, with multiple source, numerical,
ABI and scheduling subcases inside many groups. Repeated regression runs are
not counted as additional groups. No test in the recorded runs was skipped.

Additional checks passed:

- Six existing Python incremental-codec/cache-invalidation tests.
- Existing native-library regression: byte-identical Python/ML libraries for
  Windows, Linux and MinUX; actual Linux shared-library calls succeed. Windows
  and MinUX outputs were compiled/compared, not executed on this Linux host.
- `generate_darwin_common.py --check`: **604 common runtime operations match**.
- `generate_darwin_gc.py --check`: checked-in Darwin synchronization operations
  reproduce from their Python source.
- Python syntax checks on changed Python files and `git diff --check`.
- Shared standard-library providers, native runners, fixtures and macOS guides
  are identical in both repositories.

## What the execution tests establish

The Mach-O test loader uses a nonzero image slide, applies data rebases and
validates native stack alignment, reserved `x18`, writable-data/executable-code
separation, sparse VM commitments and partial/error returns. Native-call models
poison volatile integer, vector and flag registers. Expected registers and
stack bytes are derived independently of the compiler's argument planner.
Every signed code page is independently hashed in the Mach-O checks.

Managed cases retain cyclic objects, arrays, dynamic strings/bytes, boxed
floats and captured environments over deliberate collections. A deterministic
pthread scheduler saves complete CPU contexts and models native blocking.
Concurrent GC cases run different scheduling quanta and stress SATB overflow.
These checks establish behavior under the tested schedules; they do not prove
real hardware memory ordering, native race freedom, throughput or pause times.

Portable crypto validation includes RFC 7748 X25519 public/shared-secret and
weak-key cases, a GHASH known-answer case and 1,650 GCM combinations against an
independent OpenSSL test oracle on Linux. That oracle is not a macOS application
dependency. The tests verify functional results and rejection/wiping behavior;
they do not establish native CommonCrypto behavior or a constant-time guarantee.

The Network/Blocks model drives real A64 callbacks, including callbacks arriving
on modeled foreign threads. It tracks `_Block_copy`/dispose, native contexts,
operation leases, semaphores, dispatch data and certificate references. The
retaining-array test checks the actual `kCFTypeArrayCallBacks` structure address
and requires certificate entries to remain alive when an accepted connection
sends after the listener and original PKCS12 import objects have been released.
It does not perform a cryptographic TLS handshake against Apple's implementation.

## Cross-compiler object pipeline

The small independent native-object probe combines a cross-fragment branch,
ADRP/address addend, zero-filled storage and an absolute data pointer requiring
dyld rebasing. Its A64 result is known independently of either compiler.
Managed MLO cases add objects, closures, floating point, native indirect
calls/callbacks, GC and the background collector.

The final large Network/TLS probe produces **39 Python fragments and 44
MiniLang fragments**, including a completely empty/pruned MiniLang fragment.
It crosses the compiler's periodic object-emission collection boundary.
Fresh monolithic and MLO outputs are byte-identical for each producer, and all
four producer/linker combinations agree for the same object stream. The fresh
MiniLang monolithic/MLO images are each **12,933,968 bytes**. The resulting
programs execute success, delayed receive-timeout/close and listener/accept
scenarios with balanced native Block/context/object references.

The Python implementation retains whole-program code generation before
partitioning unlinked instructions. The MiniLang implementation emits bounded
function batches. Linkers retain final image sections and relocation metadata;
this is not a claim that linking a large executable uses constant memory.

## Concrete regressions found and fixed

The completion work includes targeted regressions for these failures:

- Dylib emission passed an executable-only negative entry value to the ML ULEB
  writer, causing a nonterminating loop. Dylibs now use their own export path;
  negative ULEB input is rejected.
- A C extern with no arguments, and later a completely pruned MLO fragment,
  exposed MiniLang's inclusive descending `for 0 to -1` semantics. Both empty
  cases now use guarded/while iteration.
- A Python cached caller survived a change in an imported extern-struct field
  from `i32` to `i64`, printing 705032704 instead of 5000000000. The cache key now
  includes resolved extern layouts/signatures; the changed build recompiles and
  matches a clean build. ML already invalidated this case correctly.
- Python accepted `--emit library --debug-info` but emitted no debug sections.
  Both compilers now reject that unsupported combination before touching output.
- An accept-timeout race could consume a queued connection without its matching
  semaphore completion. The next accept now retains both connection and token.
- A borrowed CFArray did not retain certificate-chain entries for accepted
  connections. The Network identity now owns a retaining CFArray.
- Three SecureTransport error-return sites bypassed intended cleanup. Explicit
  `try(...)` now reaches cleanup on both client verification paths and server
  setup failure after importing identity objects. An isolated removal of only
  these fixes reproduced the expected reference leaks.

## Full compiler cross-build

The complete current MiniLang compiler was cross-built from `mlc_win64.ml`
with the Python reference compiler:

```sh
python3 ../MiniLangCompilerPy/mlc_win64.py mlc_win64.ml build/mlc_macos_completion \
  --target macos-arm64 -I . --no-object-pipeline \
  --heap-reserve 8g --heap-commit 512m \
  --heap-shrink --heap-shrink-min 16m --gc-limit 1536m
```

- File size: **380,717,472 bytes** (approximately **363 MiB**).
- SHA-256: `c33631fda9d16e9a496c705c2e7b66783147f3e2770382321f7ff8115ead2899`.
- Every ad-hoc CodeDirectory page hash was independently verified.
- A64-emulated execution with `argv = ("mlc", "--version")` returned exit **0**
  and exactly `MiniLang Compiler 1.3.21` followed by a newline.

This demonstrates emission and startup/version execution of the large image,
including logical calls beyond direct ARM64 branch range. It is not a native
Apple dyld acceptance or a macOS-hosted self-rebuild. Image size and compilation
performance remain optimization work; small programs do not embed the compiler.

## Native Apple acceptance still required

`tests/run_macos_native.py` refuses to report success on a non-Darwin/non-ARM64
host. On an Apple-Silicon Mac it compiles fixtures, verifies signatures with the
system `codesign` command and executes the results. Optional gates cover:

```sh
python3 tests/run_macos_native.py --compiler ./mlc --extended --ffi --tooling
python3 tests/run_macos_native.py --compiler ./mlc --object-pipeline
python3 tests/run_macos_native.py --compiler ./mlc --appkit
python3 tests/run_macos_native.py --compiler ./mlc \
  --self-rebuild-source /path/to/MiniLangCompilerML/mlc_win64.ml
```

`--tooling` loads a real generated dylib through dyld, executes an app bundle's
binary and checks cache replay. It does not claim LaunchServices launch or LLDB
stepping/unwinding validation. `--appkit` needs a graphical login session.
`--object-pipeline` independently relinks each selected fixture without source
and compares its signed image before execution. The self-rebuild gate produces
three native compiler generations and requires stage 2/3 byte identity, then
compiles/runs a managed fixture with the resulting compiler. It needs substantial
memory, disk and time; its per-build timeout is separately configurable.

On macOS 15+ the TLS runner prepares disposable certificates/identities and
executes nine loopback cases using Python SSL as an independent peer:

```sh
python3 tests/run_macos_tls13_native.py --compiler ./mlc
```

The `openssl` command creates test certificates only. Neither that tool nor
Python SSL becomes a dependency of generated programs. No external server or
system/user trust-store modification is required. Native media playback,
WindowServer behavior, actual multicore stress, certificate/keychain policy,
LLDB and distribution signing still require their corresponding real-Mac checks.

## Feature boundaries

See MACOS.md and the dedicated FFI/TLS/GC/object/AppKit guides for exact contracts.
Remaining implementation limits include executable self-packing, a general
managed-runtime dylib export/unload model, unsupported C aggregate categories
and general C++ ABI integration. The current dylib mode deliberately preserves
the existing runtime-free integer-expression library subset. DWARF requires
monolithic output. TLS 1.3 uses owned Network.framework connections; the existing
socket provider remains explicitly TLS 1.2. These limits are not hidden by
emulated test results or by the presence of prepared native acceptance scripts.
