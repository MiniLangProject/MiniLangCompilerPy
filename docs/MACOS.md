# Native macOS ARM64 target

The `feature/macos-arm64` branch implements a native `macos-arm64` target in
both MiniLang compilers. Classic `.ml` and Modern `.ml2` use the shared language
frontend, code generator, tagged values, managed heap and garbage collector.
The earlier restricted scalar backend is no longer the command-line target.
The branch includes the MiniLang 1.3.49 `main` history.

The compiler emits ARM64 machine instructions, Mach-O loader metadata,
relocations and a deterministic SHA-256 ad-hoc signature itself. Building a
MiniLang program needs no C/C++ compiler, assembler, linker, LLVM, Rosetta,
Homebrew or third-party runtime. The Python compiler uses the Python standard
library. The MiniLang compiler is written in MiniLang. Programs call macOS
system libraries and frameworks directly.

**Status: implemented and tested through independent ARM64 execution and
cross-compiler comparisons. Native execution on Apple hardware has not been
verified in this development environment.** Emulation verifies emitted code and
modeled ABI boundaries, not Apple's loader, system implementations, real
multicore scheduling, framework object lifetimes or media devices. This branch
is not yet a production macOS release.

## Build and run

From the Python compiler checkout:

```sh
python3 mlc_win64.py examples/macos_managed.ml build/managed --target macos-arm64 -I .
```

From a native self-hosted compiler, on any supported host:

```sh
./mlc examples/macos_managed.ml build/managed --target macos-arm64 -I .
```

On an Apple-Silicon Mac:

```sh
codesign --verify --strict build/managed
./build/managed
```

Compilation can run on Linux, Windows or macOS; the resulting Mach-O runs on
macOS ARM64. The default target remains `windows-x64`. The target defines
`TARGET_OS == "macos"` and `TARGET_ARCH == "arm64"`. Source conditions should
select platform APIs by OS and inline instruction paths by architecture.
Explicit `asm x64` in an active ARM64 source path is a compilation error.

An ordinary output path produces a console executable. A path ending in `.app`
produces `Contents/MacOS/<name>`, `Info.plist`, `PkgInfo` and a Resources
directory. The embedded executable has the compiler's ad-hoc signature; the
bundle itself still needs its normal distribution signing process. Ad-hoc
signing is not Developer ID signing or notarization.
The image records an ARM64 macOS 11.0 deployment baseline and no SDK version;
this metadata is not evidence that every selected framework feature works on
11.0. In particular, memory-only PKCS12 import needs macOS 15 or newer. Check
[the standard-library platform guide](../std/MACOS.md) for provider requirements.

## Language and managed runtime

| Area | Implementation |
| --- | --- |
| Heap and GC | Shared process heap, tagged values, precise shadow roots, mark/sweep collection, cyclic graphs, free-list reuse, thread-local allocation and collection coordination. VM commits and decommits use 16 KiB alignment on this target. |
| Arrays and bytes | Mutable and immutable arrays, typed/packed arrays, byte buffers, slices, overlapping copies, indexing and existing bounds/type errors. |
| Strings | Dynamically built UTF-8 strings, conversions, concatenation and the existing string/encoding APIs. |
| Objects | Structs, classes, constructors, fields, inheritance, access checks and the shared language dispatch rules. |
| Closures | Lexical captures, mutable captured bindings, nested functions and collected environments. |
| Floating point | Existing immediate/boxed float representation, native ARM floating operations, binary `f32`/`f64` fields and correctly preserved float roots. Darwin libc supplies decimal digits; the shared formatter preserves MiniLang's output across targets. |
| Functions and control flow | Default/named/variadic MiniLang arguments, first-class functions and externs, modules, errors, iterators and the shared Classic/Modern language constructs. |
| Threads and tasks | Native pthread workers, independent TLS/root contexts, shared heap, native-call transitions, safepoints, joins and the existing `Thread`/task/async APIs. |
| Native callbacks | Typed C callbacks into named functions or capturing closures with an explicit C userdata parameter, including allocation/GC, nested reentry and temporary collector attachment for foreign pthreads. |

The optional `--gc-concurrent` mode now runs the existing SATB background
collector on a Darwin pthread. It includes deletion barriers, snapshot retention
on log overflow, frame budgets and lock profiling. The default remains the
normal collector. Concurrent mode cannot be combined with `--heap-shrink`.
See [MACOS_CONCURRENT_GC.md](MACOS_CONCURRENT_GC.md) for its lifecycle and tests.

Heap options such as `--heap-reserve`, `--heap-commit`, `--heap-grow`,
`--heap-shrink` and `--gc-limit` apply to this target. Existing call profiling and
call tracing also use the shared runtime. The heap remains nonmoving: native
buffer addresses are stable while their owning managed value is alive. Keep
that owner reachable for as long as native code uses its address; an integer
address alone does not establish a managed ownership edge.

Native worker synchronization is implemented, but the interpreter-based test
scheduler is not a substitute for stress tests on a real multicore Mac. No
macOS-specific throughput or pause-time claim is made here.

## C interoperability

An `extern function` names the exact system library, symbol and ABI signature:

```minilang
extern function squareRoot(value as double) from "/usr/lib/libSystem.B.dylib" symbol "sqrt" returns double
extern function openFile(path as cstr, flags as i32, mode as u32) from "/usr/lib/libSystem.B.dylib" symbol "open" returns i32 variadic 2
```

Fixed C calls support `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `int`/`i64`/`u64`,
`bool`, `double`, `f32`, `ptr`/`pointer`, strings and buffers, plus `void`
returns and trailing `out` parameters. The `f32` extern type is currently a
macOS feature; other targets diagnose it instead of emitting the wrong ABI.

The bridge handles eight native integer and eight floating argument registers,
separate register banks, naturally packed stack arguments, signed/unsigned
narrow values and explicitly declared scalar arguments beyond the register banks.
Private compiler frames continue to use their established logical ABI; the
boundary adapter emits actual Apple ARM64 calls. C `int` results are normalized
before checking error sentinels, because C need not define their upper 32 bits.

`variadic N` declares the number of fixed C arguments. The source signature
still explicitly types every tail argument for that call view. The tail uses
Apple's stack rules and C promotions. A declared `f32` is rounded to Float32
and promoted back to double for a variadic call. Use another typed declaration
for another arity. Multiple views of the same symbol, such as `objc_msgSend`,
receive distinct signature adapters but resolve through the stated library's
handle. A missing library/symbol produces a MiniLang conversion error.

`bytes` passes the payload address; `cstr` passes NUL-terminated UTF-8. Existing
`wstr` is the compiler's UTF-16 compatibility representation, **not** Darwin's
32-bit `wchar_t`; use an explicitly constructed UTF-32 buffer and `ptr` for a
Darwin API taking `wchar_t*`. MiniLang integers retain their signed 61-bit value
range. Declaring a C `i64` or `u64` does not add arbitrary 64-bit integer
arithmetic to the language; use byte buffers for wider numeric payloads.

C `extern struct` parameters and results now support natural by-value layouts,
including nested structures, homogeneous floating aggregates, small integer
register aggregates, stack copies and large indirect results through `x8`.
First-class extern functions and omitted trailing `out` parameters use the same
marshalling. Fixed scalar native function pointers can be called explicitly with
`nativeCall(pointer, "c:ptr,i32->i32", context, value)`.

General C++ object/exception ABI, unions, bit fields, fixed-array members,
custom packed/aligned aggregate layouts and variadic callbacks are not inferred
from an ordinary extern declaration. Those interfaces require an explicit
pointer/buffer contract or a C wrapper. The media provider retains its existing
public `NSInvocation` bridge for CMTime/CGSize/CGRect. See
[MACOS_FFI.md](MACOS_FFI.md) for exact supported cases and ownership rules.

### Lossless native pointers

Apple may encode Objective-C/CoreFoundation object references in tagged native
pointers with high bits set. The compiler preserves the full 64-bit pattern.
Pointers that round-trip exactly through a MiniLang integer remain integers.
Other values use a collected opaque leaf object with `typeof(value)` and
`typeName(value)` equal to `"pointer"`. Equality compares the native bit pattern,
not the address of the wrapper. Both forms are accepted by `ptr` FFI parameters,
including stack arguments, first-class extern calls and callbacks.

Two ARM64 intrinsics preserve pointer values in native memory:

```minilang
slots = bytes(16, 0)
nativePointerWrite(nativeBytesPtr(slots), someNativeObject)
sameObject = nativePointerRead(nativeBytesPtr(slots))
```

`nativePointerRead(address)` reads one native pointer word and boxes it only
when needed. `nativePointerWrite(address, value)` writes one word and returns
void. Invalid argument types and null addresses return a conversion error.
These are raw native-memory operations: the caller must supply accessible,
correctly sized memory. They do not retain/release CF/Objective-C objects or
make a stale address valid. Opaque wrappers own only their stored bits.

### Callbacks

```minilang
function compareNative(left, right)
  // Read only valid memory belonging to the caller.
  return 0
end function

callback = nativeCallback(compareNative, "c:ptr,ptr->i32")
```

The signature is a compile-time string; arity must match a top-level function.
Scalar integer, bool, pointer, `f32` and double arguments/returns are supported,
as is a void result. Callback code is immutable A64 text. It does not allocate
an executable heap trampoline.

For C APIs with userdata, `nativeCallbackWithContext(closure, signature, slot)`
returns `[callbackPointer, contextOwner]`. The closure receives the native
arguments other than the selected userdata slot. Keep `contextOwner` reachable
until the C API has unregistered the callback and all calls have returned.
Instances keep independent captures without a finite trampoline pool. C APIs
without userdata still use a statically named callback. The Network provider
uses a separate Blocks implementation with native copy/dispose ownership.
Returning a value incompatible with the declared C result terminates with a
clear diagnostic instead of returning corrupted native register contents.

## Standard library

The two repositories contain identical Darwin providers. Platform-independent
algorithms continue to use MiniLang source; OS operations use Apple system APIs.
The full module and limitation matrix is in [std/MACOS.md](../std/MACOS.md).

| Modules | Native macOS path |
| --- | --- |
| Files, paths, streams, processes, console and time | Darwin libc/POSIX layouts and constants; executable path discovery, monotonic clocks, UTF-8 I/O and atomic file operations. The 1.3.48 direct `ChildProcess` API is not yet available on macOS. |
| Networking | BSD sockets and Darwin socket/address/poll layouts; existing higher-level MiniLang protocols reuse this transport. |
| Threads and concurrent collections | pthread mutexes/conditions, relative timed waits, locks/events/semaphores, existing shared-value and container code. |
| Math, memory, encodings and compression | libSystem math and memory calls, portable BigInt modular arithmetic, and vector/matrix floating operations; existing MiniLang byte/SIMD fallbacks cover older x64 inline assembly. |
| Crypto | Public CommonCrypto and Security APIs, plus MiniLang X25519 and GCM/GHASH components; no bundled OpenSSL or private Apple crypto entry points. |
| TLS on an already connected socket | SecureTransport with certificate/hostname verification, custom roots, pins and identities. **TLS 1.2 only.** Applications must explicitly request 1.2 for this socket provider. |
| Owned TLS connections/listeners | `std.tls.dial`, `listen` and `Listener.accept` use Network.framework with default TLS 1.3, SNI, trust/pins, asynchronous Blocks, timeouts, cancellation and explicit native ownership. |
| Application/windows | `std.macos.application` supplies AppKit initialization, windows, content views, event pumping, Quit and cleanup on the main thread. |
| Audio/video | AVFoundation, Foundation and Objective-C; video attaches an owned player layer to a caller-supplied native `NSView`. |
| MIDI | AudioToolbox MusicSequence/MusicPlayer and its synthesizer graph, with native Float32 gain control, playback position/rate and track loops. |

The Network provider creates its own transport connection. It never silently
reconnects a caller-owned socket or downgrades a TLS 1.3 request. See
[MACOS_TLS13.md](MACOS_TLS13.md) for the client/listener APIs and native
certificate/interoperability gate.

Media can attach to `std.macos.application.contentView(window)` and use the
provided event loop. This supplies a native window and application context; a
separate MiniPixels rendering-backend port is not part of these two compiler
repositories. Framework resources retain their explicit `close` lifecycle.
The [AppKit guide](../std/macos/README.md) includes an executable window/video
demonstration.

## Compiler implementation and current target limits

The shared emitter's logical x64 register names now lower directly to ARM64
through `arm64_compat`; no x64 instructions execute in the emitted program.
Darwin modules supply startup, C bridges, callback attachment, runtime services
and image assembly. Existing Linux service-selector numbers are private
compiler-internal selectors; the runtime never submits Linux syscalls to Darwin.

Read [MACOS_RUNTIME_ABI.md](MACOS_RUNTIME_ABI.md) before changing register
mapping, flag semantics, stack tracking, TLS, root publication or atomic code.
Python and self-hosted implementations have matching bridge-byte probes.

## Output, diagnostics and build tools

- **Applications:** use an output such as `build/Hello.app`. `--subsystem gui`
  is accepted; application initialization is explicit through
  `std.macos.application`, not a side effect of a compiler flag.
- **DWARF:** `--debug-info` embeds source lines, function names and ARM64 frame
  information in `__DWARF`. This currently requires monolithic program output.
  Actual LLDB source stepping/unwinding remains a native acceptance check.
- **Listings:** `--asm`, `--asm-out`, `--asm-cols`, `--asm-data` and
  `--dump-labels` describe the final relocated A64 image. Listings contain
  addresses, bytes and `.inst` instruction words; they are not an x86 listing
  or a mnemonic disassembler.
- **Function caches:** `--incremental-cache DIR` supports native A64 fragments,
  native fixups and the assembler label serial. Cache identity covers codegen
  configuration; malformed entries are discarded and rebuilt.
- **Object pipeline:** `--object-pipeline`, `--object-emit-only` and
  `--link-obj-dir DIR` emit/link real relocatable ARM64 MLO sections. Both
  compilers read each other's objects; the self-hosted compiler emits bounded
  function batches. Python retains whole-program code generation before
  partitioning. See [MACOS_OBJECTS.md](MACOS_OBJECTS.md) for the file/ABI contract.
- **Dylibs:** `--emit library` creates a signed `MH_DYLIB`, `LC_ID_DYLIB`, export
  trie and native ARM64 C exports. This preserves the existing runtime-free
  library subset shared by the other targets: top-level functions with up to
  six required `i64` parameters, an `i64` result and a single expression using
  parameters/literals/unary minus/`+`/`-`/`*`. Exporting managed MiniLang heaps,
  classes, closures or GC threads from an unloadable dylib is not implemented.

Example application with debug and diagnostics:

```sh
python3 mlc_win64.py examples/macos_window.ml build/Hello.app \
  --target macos-arm64 -I . --subsystem gui --debug-info \
  --asm --dump-labels build/Hello.labels
```

Windows PDB/PE diagnostics and active x64 inline assembly remain inappropriate
for this target and are diagnosed. Self-unpacking Mach-O executables are not
implemented: the current PE/ELF loaders rewrite executable pages and cannot
simply be reused under the signed Mach-O mapping contract. No runtime JIT or
unsigned-executable-memory entitlement is silently added.

### Building the MiniLang compiler itself

With the two checkouts as siblings, run this from `MiniLangCompilerML`:

```sh
python3 ../MiniLangCompilerPy/mlc_win64.py mlc_win64.ml build/mlc_macos_arm64 \
  --target macos-arm64 -I . --heap-reserve 8g --heap-commit 512m \
  --heap-shrink --heap-shrink-min 16m --gc-limit 1536m
```

The complete 1.3.49 compiler cross-build completed at **509,413,600 bytes**
(about **486 MiB**), and its `--version` command executed successfully under
ARM64 emulation. Every signed code page was independently verified; the exact
hash and test scope are in [MACOS_VALIDATION.md](MACOS_VALIDATION.md).
The self-hosted compiler emitted all 520 ARM64 objects for the complete
compiler; the Python linker combined them into a verified, emulated Mach-O.
The full self-hosted link did not finish in the recorded Windows run. Its host
settings and the remaining validation gate are in the validation report.
Code-size and compilation-throughput tuning remain development work. Small
MiniLang programs do not include the compiler implementation. The full image
also exercises logical calls beyond the direct ARM64 branch range.

The MiniLang compiler's own file/process/parser host paths have Darwin branches,
and its internal byte encoders have portable ARM host fallbacks. A macOS-hosted
bootstrap must still pass the native acceptance and self-rebuild gate before it
is advertised as a supported compiler distribution.

## Validation

From the Python checkout, using optional test-only Unicorn for machine execution:

```sh
python3 -m unittest discover -s tests -p test_macho.py
python3 tests/test_macos_arm64.py
python3 tests/test_arm64_runtime_primitives.py
python3 tests/test_arm64_compat.py
python3 tests/test_macos_managed.py
python3 tests/test_darwin_callbacks.py
python3 tests/test_darwin_scalars.py
python3 tests/test_macos_std.py
python3 tests/test_darwin_indirect.py
python3 tests/test_darwin_aggregate.py
python3 tests/test_darwin_context_callbacks.py
python3 tests/test_macos_gc.py
python3 tests/test_macos_network_tls.py
python3 tests/test_macos_application.py
python3 tests/test_macos_tooling.py
python3 tests/test_macos_objects.py
python3 tests/test_macos_ffi_cache.py
python3 tests/test_macos_tls_cleanup.py
```

Set `MINILANG_MACOS_ML_COMPILER` to a current executable built from the companion
MiniLang checkout to run the same managed, callback, scalar and provider cases
against both compilers. Optional native bridge/assembler parity probes have
their environment variables documented in their test files.

The Mach-O test loader uses ASLR/rebases, poisoned volatile registers, a reserved
x18 canary, native stack alignment, sparse VM commitments, partial writes and
error injection. Managed tests cover cyclic object graphs, retained closures,
arrays/bytes, boxed floats, errors and separate worker CPU/TLS/stack contexts.
The deterministic scheduler checks more than one schedule and models blocking
native synchronization; it does not prove real hardware memory ordering.

On an Apple-Silicon Mac, run the stdlib-only acceptance runner:

```sh
python3 tests/run_macos_native.py --compiler ./mlc --extended --ffi --tooling
# Requires a graphical login session:
python3 tests/run_macos_native.py --compiler ./mlc --appkit
# Exercise independently relinked MLO output:
python3 tests/run_macos_native.py --compiler ./mlc --object-pipeline
# Native TLS 1.3, macOS 15+ identity/pin fixtures:
python3 tests/run_macos_tls13_native.py --compiler ./mlc
```

It builds in a temporary directory, verifies the ad-hoc signatures with the
system `codesign` tool and executes language, heap, FFI, thread and selected std
fixtures. It refuses to report success on a non-Darwin/non-ARM64 host. Use
`--extended` for larger crypto/concurrency/FFI cases and `--tooling` for actual
dyld library loading, app-executable execution and cache replay. Use
`--self-rebuild-source /path/to/MiniLangCompilerML/mlc_win64.ml` for three native
compiler generations, including stage-2/stage-3 byte equality. Visible/media
and additional TLS certificate/transport cases use the gates described in
[std/MACOS.md](../std/MACOS.md). The compiler self-rebuild gate is described in
[MACOS_VALIDATION.md](MACOS_VALIDATION.md). No native success is recorded until
those commands have actually run on the intended Mac.

For the recorded checks and their limits, see [MACOS_VALIDATION.md](MACOS_VALIDATION.md).

## Platform references

- [Apple: Writing ARM64 code for Apple platforms](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms)
- [Apple: TN3151, Choosing the right networking API](https://developer.apple.com/documentation/technotes/tn3151-choosing-the-right-networking-api)
- [Apple public objc4 runtime: tagged pointers](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-internal.h)
- [Apple XNU: Mach-O loader declarations](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
