# MiniLang Python reference compiler

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

MiniLang compiles Classic `.ml` and Modern `.ml2` programs directly to native **Windows x64 (PE32+)**,
**Linux x64 (ELF64)** and **MinUX x64 (ELF64)** executables. This repository contains the Python bootstrap
and reference compiler. The [self-hosted compiler](https://github.com/MiniLangProject/MiniLangCompilerML)
is written in MiniLang and provides ready-to-run compiler packages.

The `feature/macos-arm64` branch also implements an **experimental native macOS
ARM64 target with the managed runtime**: heap/GC, arrays, dynamic strings,
objects, closures, floating point, typed C FFI/callbacks, pthreads and Darwin
standard-library providers. It writes ARM64 Mach-O and its ad-hoc signature
directly, with no external compiler toolchain or third-party runtime. See the
[macOS guide](docs/MACOS.md) for tested behavior, native Apple-Silicon acceptance
and explicit platform limits, including TLS 1.2 for the existing-socket provider.
**A native Mac run has not yet been verified.**

The reference compiler is distributed as source. See the [latest release](https://github.com/MiniLangProject/MiniLangCompilerPy/releases/latest),
[release notes](RELEASE_NOTES_1.3.49.md) and [changelog](CHANGELOG.md).
The [documentation site](https://minilangproject.github.io/MiniLangCompilerPy/) links the guides and the searchable standard-library API.

The built-in packer supports Linux x64 shared objects: `--emit library --target
linux-x64 --pack` produces a drop-in `.so` that unpacks itself from `DT_INIT`
before the first call, and `--unpack-exe` restores the original bytes. See the
[release notes](RELEASE_NOTES_1.3.38.md).

Version 1.3.36 repairs `--emit library` chains: a library that exports functions
using the `std.bytes` float accessors can be imported by another library or
program again, because binary struct fields keep their fixed-width types when
library metadata is decoded. See the
[release notes](RELEASE_NOTES_1.3.36.md).

Version 1.3.35 fixes three regressions: Linux x64 doubles now print exactly
like the Windows CRT (`1.e+015`, `100.`, `-0.`), `--emit library` builds can
import `std.bytes` again after the Windows `RtlMoveMemory` bindings were aligned
with the compiler helper, and the self-hosted compiler compiles `async`/`await`
again. It also adds vector and matrix arithmetic in `std.math.vector` and
`std.math.matrix`. See the [release notes](RELEASE_NOTES_1.3.35.md) and
[linear algebra](docs/LINEAR_ALGEBRA.md).

Version 1.3.34 adds `std.json` with correctly rounded number parsing and
shortest round-trip output, 64-bit word and IEEE-754 access plus native memory
copying in `std.bytes`/`std.memory`, child-process capture in `std.process`,
IPv6 and readiness polling in `std.net`, and AES-CTR, ChaCha20-Poly1305 and
Ed25519/RSA signing in `std.crypto`. See the
[release notes](RELEASE_NOTES_1.3.34.md) and
[platform services](docs/PLATFORM_SERVICES.md).

Version 1.3.33 makes `import ... as <alias>` file-local, adds SHA-512,
ECDSA P-256 signing, RSA and Ed25519 verification to `std.crypto`, and repairs
the `std.memory` copy ABI. See the [release notes](RELEASE_NOTES_1.3.33.md).

Version 1.3.31 adds elliptic-curve arithmetic over finite fields in
`std.math.ec`, with customizable curves and 81 named parameter sets.
See the [elliptic-curve guide](docs/ELLIPTIC_CURVES.md) and
[release notes](RELEASE_NOTES_1.3.31.md).

Version 1.3.30 adds arbitrary-precision integers in `std.math.bigint`
and improves resource enumeration, hash tables, sorting, substring
search and the test and concurrency libraries. See the
[release notes](RELEASE_NOTES_1.3.30.md).

Version 1.3.29 adds optional Windows executable version metadata to project
manifests and aligns DWARF output across both compilers. See the
[release notes](RELEASE_NOTES_1.3.29.md).

Version 1.3.28 fixes Windows x64 executable rebasing and adds built-in
packing for MiniLang DLLs and programs with resources. Rebuild affected
Windows executables. See the [release notes](RELEASE_NOTES_1.3.28.md).

Version 1.3.27 adds embedded project resources to unpacked Windows and Linux
executables and libraries. See the [release notes](RELEASE_NOTES_1.3.27.md).

Version 1.3.26 adds direct interface dispatch on dynamically loaded plugin
classes, deferred plugin attachment, and auto-properties, events and
function attributes in Classic and Modern. See the [release notes](RELEASE_NOTES_1.3.26.md).

Version 1.3.25 preserves native-library package identities while collecting
external function signatures and struct layouts. It aligns struct ABI parameter
qualification and ASM scratch metadata with the self-hosted compiler, keeping
equal FFI names in separate packages independent and complete native content
identities comparable. The packages also include the 1.3.23 and 1.3.24 source
corrections described below. See the [1.3.25 release notes](RELEASE_NOTES_1.3.25.md)
and [release verification matrix](docs/reports/release-1.3.25-version-matrix.json).

Version 1.3.24 corrects the Windows copy declaration used by generated library
support. The companion self-hosted compiler also preserves field and parameter
name arrays when producing native module metadata. See the
[1.3.24 release notes](RELEASE_NOTES_1.3.24.md) for the historical targeted
verification. The later 1.3.25 ASM correction addresses the specific mixed-compiler
`std.time` content-identity difference recorded in that investigation.

Version 1.3.23 fixes user-defined methods whose names overlap native Thread
methods, including calls across compiled MiniLang libraries. Dynamic calls
select Thread behavior by receiver identity and preserve ordinary struct
dispatch. See the [1.3.23 release notes](RELEASE_NOTES_1.3.23.md).

Version 1.3.22 adds full MiniLang DLL/SO output and ordinary imports of compiled
libraries on Windows and Linux. Imported code shares the application's managed
values and runtime, while compatible libraries remain separately replaceable.
The existing external-library ABI remains supported. See the
[native library guide](docs/NATIVE_LIBRARIES.md) and
[1.3.22 release notes](RELEASE_NOTES_1.3.22.md).

Version 1.3.21 adds MiniLang Modern (`.ml2`) alongside Classic (`.ml`):
C/Java-style braces, type-first declarations, symbolic operators and both
range and three-clause `for` loops. Both dialects share MiniLang semantics
and can import one another. See the [Modern guide](docs/ML2.md) and
[1.3.21 release notes](RELEASE_NOTES_1.3.21.md).

Version 1.3.20 adds named memory spaces, binary structs/classes with fixed
layouts and managed asset references, and shared-library output. See the
[1.3.20 release notes](RELEASE_NOTES_1.3.20.md).

Version 1.3.19 reduces Windows x64 concurrent-GC allocation waits by copying
an indexed free-range snapshot and coalescing smaller ranges after root capture.
See the [1.3.19 release notes](RELEASE_NOTES_1.3.19.md).

Version 1.3.18 adds optional QPC lock profiling for the Windows x64 concurrent
collector. Build with `--gc-concurrent --gc-lock-profile` and read the results
through `gc_lock_stat(index)`. See the [1.3.18 release notes](RELEASE_NOTES_1.3.18.md).

Version 1.3.17 adds source-line and function debugging to both compilers.
Use `--debug-info` for DWARF on Windows and Linux; add `--pdb` on Windows for
Visual Studio and WinDbg. See the [1.3.17 release notes](RELEASE_NOTES_1.3.17.md).

Version 1.3.16 shortens the Windows concurrent collector's global pauses by
preparing free ranges and clearing the mark bitmap before parking managed
threads. It also speeds up large forward-overlapping native copies. Root
capture and mark termination still require short cooperative pauses. See the
[1.3.16 release notes](RELEASE_NOTES_1.3.16.md).

Version 1.3.15 adds optional frame pacing for the Windows x64 concurrent
collector. Games can call `gc_frame_step(budgetMicroseconds)` once per frame
to spread background collection work across frames. Existing programs continue
to run without changes; synchronous collection and allocation failure still
make progress immediately. See the [1.3.15 release notes](RELEASE_NOTES_1.3.15.md).

Version 1.3.14 fixes struct and function namespace identity, declaration-context
defaults and outgoing argument frames. It also preserves resolved names through
native builtin lowering and repairs formatter spacing, indentation and multiline
literal preservation. The [namespace audit](docs/reports/STRUCT_NAMESPACE_IDENTITY_2026-11-26.md)
documents the reproducer, silent field-layout failure and regression coverage.

This release also includes the source changes from 1.3.12 and 1.3.13: NaN-safe
numeric normalization, complete allocation counts and full-stop GC diagnostics,
native-thread reachability through defaults, and scalable, cycle-safe array equality.
See the [1.3.14 release notes](RELEASE_NOTES_1.3.14.md) for behavior and validation
scope; deep array comparisons have documented memory and performance costs.

Version 1.3.11 makes `copyBytes` and `copyArray` safe for overlapping ranges and
fixes constant string lengths to match the native UTF-8 byte-length contract.
Shared regressions cover both compilers and their compilation pipelines.
Version 1.3.10 introduced fixed variable types and expanded typed numeric code generation.
Native MinUX output, packing and compiler selfhosting arrived in 1.3.9,
including MinUX standard-library, TLS/crypto, file, terminal and media adapters.
See the [MinUX guide](docs/MINUX.md) for setup, verified capabilities and limits.

## Quick start

Both compilers support [MiniLang Modern (`.ml2`)](docs/ML2.md) alongside
Classic `.ml`: braces, mandatory semicolons, type-first functions, `&&`/`||`/`!`,
and both `for (int i = 0; i < 10; i++)` and inclusive range loops, with the same
MiniLang semantics. This is included since version 1.3.21; see
[examples/hello.ml2](examples/hello.ml2) and the [dialect guide](docs/ML2.md).
Mixed imports work, and `--syntax auto|classic|modern` can override the entry file.

Save this as `hello.ml`:

```ml
function main(args)
  print "Hello from MiniLang!"
  return 0
end function
```

From the repository root, on Windows:

```powershell
python mlc_win64.py hello.ml hello.exe -I .
.\hello.exe
```

On Linux (Python 3.11 or newer):

```sh
python3 mlc_win64.py hello.ml hello --target linux-x64 -I .
./hello
```

The default target is Windows x64, even when the compiler runs on Linux. Set
`--target linux-x64` to produce a Linux executable. The output runs on its
selected target OS. Top-level statements also work without `main`; if present,
`main(args)` runs after module initialization and its integer return value
becomes the process exit code.

### Build a native shared library

Use `--emit library` with a separate MiniLang source file and an output name such as
`miniadd.dll` for `windows-x64` or `libminiadd.so` for `linux-x64` and `minux-x64`.
The default mode is `--emit program`.

```minilang
package miniadd

function add(left as i64, right as i64) returns i64
  return left + right
end function
```

```sh
python3 mlc_win64.py add.ml libminiadd.so --target linux-x64 --emit library
```

On Windows and Linux, another MiniLang program can use `import miniadd` and
call `miniadd.add(...)` directly. Put the DLL/SO in an import directory and pass
that directory with `-I` when needed. The compiler reads declarations from the
library and deploys its native dependencies beside the executable. Imported
values share the application's managed runtime; a compatible DLL/SO can be
replaced between process runs without rebuilding that executable.

The explicit external ABI remains available. Declare the function using
`extern function add(left as i64, right as i64) from "$ORIGIN/libminiadd.so" returns i64`.
On Windows, use `"miniadd.dll"` and put the DLL next to the program. On MinUX,
use the basename `"libminiadd.so"` and install the library under `/lib` or `/usr/lib`.

Windows and Linux libraries now use the normal MiniLang backend and runtime:
function bodies can contain branches, loops, recursion, imports, standard-library
calls, strings, arrays, objects and closures. Native scalar annotations produce
C ABI parameters/results; managed values use owned, GC-rooted handles. Each
library also receives a generated C header (`output.dll.h` or `output.so.h`).
`--target win-lib` and `--target linux-lib` are convenient library-output aliases.

See [Native libraries](docs/NATIVE_LIBRARIES.md) for the value/ownership API,
generic calls with defaults and variadics, foreign-thread calls, errors and
host examples. Managed integers retain their signed61 range even with an
`int64_t` C carrier. Use compiler version 1.3.22 or later for this expanded
mode; the original 1.3.20/1.3.21 packages contain the earlier restricted emitter.
MinUX still uses that runtime-free, single-expression `i64` mode.

## Language and runtime

- Dynamic values with optional checked type annotations, functions, closures,
  arrays, bytes, structs, enums, packages and imports.
- Classes with single inheritance, virtual methods, overloaded constructors
  and methods, `override`, `super`, visibility, abstract/final members and
  inherited interfaces. See the [OOP guide](docs/OOP.md).
- `binary struct` and `binary class` for fixed-width native layouts with traced `bytes`, `string` and `array` references.
  See [binary layout](docs/LANGUAGE_REFERENCE.md#binary-layout).
- Native threads, synchronization, managed tasks and a shared garbage-collected
  heap on both targets.
- Standard-library modules under `std/`, native FFI, conditional compilation,
  typed inline x64 assembly, and `error`/`try` propagation.

For example, virtual dispatch calls the derived method:

```ml
class Animal
  function speak() returns string
    return "animal"
  end function
end class

class Dog extends Animal
  override function speak() returns string
    return super.speak() + " / dog"
  end function
end class

function main(args)
  pet as Animal = Dog()
  print pet.speak()
  return 0
end function
```

See the [language reference](docs/LANGUAGE_REFERENCE.md) for syntax and the
[standard-library API reference](docs/api/std/markdown/README.md) for generated
API documentation.

## Compile a project

```powershell
python mlc_win64.py src/main.ml build/app.exe -I . -I src
python mlc_win64.py --project minilang.toml
python mlc_win64.py --version
python mlc_win64.py --help
```

A shared project manifest can be used with either compiler:

```toml
[project]
entry = "src/main.ml"
output = "build/app.exe"
include = ["src", "vendor"]
target = "windows-x64"
incremental = true
cache_dir = ".minilang-cache"
```

Paths in the manifest are relative to the manifest file. `--project` requires
Python 3.11 or newer. A direct build can opt into native-function reuse with
`--incremental-cache DIR`; `--no-incremental` bypasses the cache. See the
[incremental-build guide](docs/INCREMENTAL_BUILDS.md).

| Option | Use |
| --- | --- |
| `--target windows-x64\|linux-x64\|minux-x64\|macos-arm64` | Select the output platform. |
| `-I DIR` | Add an import root; repeat as needed. |
| `-DNAME[=VALUE]` | Set a typed conditional-compilation option. |
| `--subsystem windows` | Build a Windows GUI application. |
| `--asm`, `--asm-data` | Emit an assembly listing and optional data sections. |
| `--heap-reserve SIZE`, `--gc-limit SIZE` | Configure the native runtime. |
| `--profile-calls`, `--pgo-profile FILE` | Collect call counts and guide inlining. |
| `--debug-info`, `--pdb` | Embed DWARF source lines; on Windows, also write a PDB. |
| `--gc-concurrent --gc-lock-profile` | Profile Windows concurrent-GC heap-monitor timings. |

`--object-pipeline` is accepted for shared build commands but the Python
compiler emits the equivalent monolithic image. The self-hosted compiler can
also emit and link `.mlo` objects. Both compiler implementations are expected
to produce identical target bytes for the same supported inputs, options and
target. Version 1.3.2 restored this parity for the OOP regression programs;
see the [parity guide](COMPILER_PARITY.md) and
[1.3.47 verification report](https://github.com/MiniLangProject/MiniLangCompilerML/blob/v1.3.47/docs/reports/release-1.3.47-version-matrix.json).

## Documentation and development

| Topic | Document |
| --- | --- |
| Classes and interfaces | [OOP guide](docs/OOP.md) |
| Language syntax, standard library and FFI | [Language reference](docs/LANGUAGE_REFERENCE.md) |
| Named memory spaces for levels and assets | [API and lifetime guide](docs/MEMORY_SPACES.md) |
| Incremental builds | [Guide](docs/INCREMENTAL_BUILDS.md) |
| Compiler optimization measurements | [Allocation and emission](docs/reports/COMPILER_OPTIMIZATIONS_2026-11-04.md), [bounded concat, typed scalar replacement, and metadata](docs/reports/COMPILER_OPTIMIZATIONS_2026-11-06.md) |
| Generated-program runtime and memory | [Measured codegen and GC experiments](docs/reports/GENERATED_RUNTIME_OPTIMIZATIONS_2026-11-20.md) · [Allocation and GC audit](docs/reports/MEMORY_AUDIT_2026-11-22.md) |
| Dynamic index code generation | [Bounds-check optimization and A/B measurements](docs/reports/INDEX_BOUNDS_CODEGEN_2026-11-22.md) |
| Typed numeric helper calls | [Inlining A/B evaluation](docs/reports/TYPED_NUMERIC_CALL_OPTIMIZATION_2026-11-20.md) |
| Fixed variable types | [Type contracts and measured check elision](docs/reports/TYPED_BINDINGS_2026-11-21.md) |
| Typed fields, typed arrays and strict checking | [Syntax and behavior](docs/LANGUAGE_REFERENCE.md#typed-fields) · [Verification and benchmarks](docs/reports/TYPE_CONTRACTS_AND_ARRAYS_2026-11-22.md) · [Packed array access](docs/reports/PACKED_I32_ACCESS_2026-11-22.md) |
| Typed inline assembly | [Guide](docs/INLINE_ASM.md) |
| Native crypto, checksums and CPU features | [Native primitives](docs/NATIVE_PRIMITIVES.md) |
| Compression and platform services | [Platform services](docs/PLATFORM_SERVICES.md) |
| Stateful standard-library methods | [API and measurements](docs/reports/STDLIB_OOP_2026-11-14.md) |
| Executable packing | [Packing guide](docs/EXECUTABLE_PACKING.md) · [Size and startup measurements](docs/reports/NATIVE_PACKING_2026-11-14.md) |
| Standard-library API | [Searchable HTML](https://minilangproject.github.io/MiniLangCompilerPy/api/std/html/) · [Repository reference](docs/api/std/markdown/README.md) |
| Changes and releases | [Changelog](CHANGELOG.md) · [Releases](https://github.com/MiniLangProject/MiniLangCompilerPy/releases) |

To regenerate the standard-library reference, build [MiniDoc from source](https://github.com/MiniLangProject/MiniDoc/tree/251481d841dd031c8861dd9953f59e9071d882db) and run `minidoc --config minidoc-std.toml --strict` from the repository root.

Run the Python regression suite from the repository root on a supported host:

```powershell
python tests/run_tests.py
```

Both compiler implementations and their documentation were developed with the
assistance of generative AI. Licensed under [Apache 2.0](LICENSE); see
[third-party notices](THIRD_PARTY_NOTICES.md) for bundled or generated-code
components that require attribution.

### IPv4 UDP and X.509

`std.net` provides IPv4 name resolution and interface enumeration on Windows and
Linux. Its UDP APIs let you bind to a specific IPv4 address, query the assigned
port, configure the socket, and receive into an existing buffer. Set nonblocking
mode before calling `UdpSocket.tryReceiveFromInto` to poll for datagrams.

On Windows x64, `std.crypto.x509` provides DER certificate inspection, offline
chain validation against a caller-supplied root, ephemeral PKCS#12 RSA identities,
and RSASSA-PKCS1-v1_5 signing and verification with SHA-256. Call `close()` on
owned identities and trust anchors. Offline validation checks chain trust and
validity dates. Applications handle revocation and intended usage separately.

## MinUX target (source builds)

Use `--target minux-x64` to cross-compile native MinUX programs. The target
uses MinUX ELF loading, libc, VM services and pthreads; it includes file, time,
process, synchronization, networking/TLS/crypto, native GUI/media adapters,
built-in packing and compiler self-rebuild. See [MinUX usage and verification](docs/MINUX.md)
for prerequisites, supported modules, repeatable guest tests and current limits.
Available in release 1.3.9; older compiler packages must be rebuilt.
