# macOS ARM64 validation record

Date: **2026-12-08**. Scope: the managed-runtime update on `feature/macos-arm64`
in `MiniLangCompilerPy` and `MiniLangCompilerML`.

This record distinguishes generated-machine-code tests from native Apple
platform acceptance. **No program in this record was executed on a real Mac.**
The test host was Linux x86_64 with Python 3.12.16; optional Unicorn 2.1.4 was
used to execute A64 instructions. Test-only emulation/oracle libraries are not
compiler or emitted-program dependencies.

## Completed checks

| Check | Result | What it establishes |
| --- | --- | --- |
| Mach-O writer, extended encoder, ML/Python adapter and Darwin bridge parity, native adapter semantics, macOS target regressions, Modern parser | **77 tests passed**, 11.833 s | Header/section/import/rebase/signature structure, exact code-generation parity, instruction semantics, diagnostics and source behavior. The optional writer and ML parity probes were enabled. |
| Managed runtime against both compilers | **9 test groups passed**, 84.079 s | Classes, arrays/typed/packed storage, named/default/variadic calls, captures, iterators, UTF-8/bytes/slices/errors, cyclic GC graphs, boxed floats, general FFI and portable std. |
| Typed native callbacks and scalar ABI against both compilers | **14 tests passed**, 10.856 s | Packed stack arguments, separate FP/GPR banks, nested/foreign-thread callbacks with GC, void callback errors, high-bit native pointers, first-class externs, narrow integer extension, f32/out/varargs and full-range float formatting. |
| Standard-library source, providers, algorithms and framework ABI | **17 tests passed**, 146.419 s | Darwin constants/layouts, identical std in both repositories, complete provider compilation, crypto vectors and strict native-interface test models. |
| Common-runtime source generation | **601 operations match** | `tools/generate_darwin_common.py --check` reproduces the checked-in ML native macro source. |
| Whitespace / syntax | **Passed** | `git diff --check` and Python syntax checks on changed Python modules and test tools. |

These four suites comprise **117 test methods/groups**, with multiple source,
ABI and numeric subcases within the groups. No test in these recorded runs was
skipped.

The 77-test command combined `test_macho`, `test_arm64_runtime_primitives`,
`test_arm64_compat_ml`, `test_darwin_ml`, `test_arm64_compat`,
`test_macos_arm64` and `test_modern_parser`. The 14-test command combined
`test_darwin_scalars` and `test_darwin_callbacks`.

The selected self-hosted compiler for the final cross-compiler runs was freshly
bootstrapped from the updated source, named `mlc_linux_macos_managed_release`
in the development workspace. An older pre-port compiler was not used as the
source of truth for the macOS output.

### Heap and thread coverage

The managed cases use a small heap and deliberate collections while retaining
cyclic nodes, arrays, dynamic strings/bytes, boxed floating values and mutable
closure environments. They compare observable behavior with native Linux x64
programs. A worker scenario allocates/collects on two A64 thread contexts and
checks independent TLS, joins, returned values and cleanup with scheduler
quanta of 257 and 2048 instructions. The scheduler saves complete CPU contexts,
models native mutex/condition blocking and treats the ARM YIELD instruction as
a hint. This does not establish hardware memory ordering or native race freedom.

### FFI and platform-boundary coverage

Independent C-ABI doubles inspect physical registers and stack bytes without
using the compiler's argument-layout helper. Cases include high-bit Objective-C
style pointers, pointer vectors over GC, 19 mixed callback arguments, more than
eight FP/integer arguments, packed narrow stack values and Float32 promotion.
Native calls deliberately poison volatile GPR/vector/flag state. A dedicated
errno probe returns only `W0=0xffffffff` and checks signed/unsigned normalization
before the -1 sentinel test.

Long-branch probes execute actual calls/jumps between sparse code pages 256 MiB
apart, including taken/non-taken branches and a private call/return. Additional
ML/Python probes check both directions, page offsets, B26 boundaries and ADRP
range diagnostics. Code offsets stay fixed during finalization.

Console tests inject EINTR and partial writes. The Mach-O loader randomizes
ASLR, applies data rebases, checks the reserved x18 register and native SP
alignment, models sparse VM reservation/commitment, and rejects writable code.
The signature tests independently hash every signed page.

### Standard library and independent review

All **18 provider compile fixtures** force complete function-body emission
through both compiler implementations. Portable crypto validation includes
RFC 7748 X25519 public/shared-secret and weak-key cases, a GHASH known-answer
case and **1,650 GCM combinations** against an independent OpenSSL oracle on
Linux. This verifies algorithms and rejection/output-wiping behavior, not
native CommonCrypto behavior or a constant-time guarantee.

Native-interface execution tests cover CF tagged pointers, mutex/semaphore/event
behavior with a worker/GC handoff, AudioToolbox Float32 gain and loop records,
MIDI failure queues, and Objective-C media construction and retain/release
ordering. The strict Objective-C model rejects unknown selectors and checks
Loading-to-Ready loop activation, cancellation and invalid duration cases.

A separate source/API review found and corrected the two-argument AVPlayerLooper
factory selector, zero/unknown-duration handling, MIDI errors that could not be
polled after failure, and retain ordering when reattaching the same view. These
fixes have targeted A64 regressions for both compilers. The models do not replace
actual Foundation/AVFoundation/AudioToolbox execution.

## Full compiler cross-build

The complete MiniLang compiler was compiled from `mlc_win64.ml` to a native
macOS ARM64 Mach-O using the Python reference compiler and the documented
8 GiB reserve / 512 MiB initial commit configuration.

- File size: **368,497,664 bytes** (approximately **351 MiB**).
- SHA-256: `0863d5ed903d70544e39758f70d851689b3fbb39761e726e19a98bf46279ada3`.
- Every ad-hoc signature code page was independently rehashed successfully.
- ARM64-emulated execution with `argv = ("mlc", "--version")` returned exit **0**
  and exactly `MiniLang Compiler 1.3.21` followed by a newline.

This demonstrates that the large image can be emitted and can execute its
startup/version path through far calls. It does not establish native dyld
acceptance or a completed macOS-hosted self-rebuild. The compiler image is still
large; size and throughput optimization are not finished.

## Remaining native acceptance

Run `tests/run_macos_native.py` on an Apple-Silicon Mac. It compiles actual
fixtures, calls macOS `codesign --verify --strict`, runs the generated programs
and refuses to record a pass on another OS/architecture. Use the provider guide
for TLS/certificates, audible audio/MIDI, video attachment and repeated object
lifetime tests. Rebuild the compiler on that Mac, then compile and run the
fixtures with the resulting compiler as a separate self-hosting gate.

Known feature limits remain documented in `MACOS.md` and `std/MACOS.md`:
TLS 1.3 is not supplied by the existing-socket SecureTransport provider;
macOS-specific C aggregate-by-value/C++/Blocks ABI lowering is not general;
Windows background concurrent-GC mode, native object/shared-library output,
packing, debug info and executable function caches are not enabled for this
target. Normal shared-heap GC and pthreads are implemented.
