# Native macOS ARM64 target

The `feature/macos-arm64` development branch adds an **experimental scalar
target** selected with `--target macos-arm64`. Both compiler implementations
write ARM64 instructions, Mach-O loader metadata and an ad-hoc code signature
directly. They do not invoke LLVM, Clang, an assembler, a linker or `codesign`.
The Python implementation uses only the Python standard library. The matching
MiniLang implementation includes its own encoder, image writer and SHA-256.

This target does **not yet provide full MiniLang language, runtime or standard
library coverage**. It is not a macOS build of the compiler itself: the
self-hosted compiler still needs its existing x64 host runtime. Programs within
the scalar profile can be cross-compiled from a supported compiler host.
Unsupported reachable features produce a compilation error.

## Compile a program

From the Python repository root:

```sh
python3 mlc_win64.py examples/macos_hello.ml hello-macos --target macos-arm64 -I .
python3 mlc_win64.py examples/macos_hello.ml2 hello-modern-macos --target macos-arm64 -I .
```

The matching development branch of `MiniLangCompilerML` accepts the same target:

```sh
sh build.sh --compiler ../MiniLangCompilerPy/mlc_win64.py
./build/mlc_linux_x64 examples/macos_hello.ml hello-macos --target macos-arm64 -I .
```

The second command block is run from the MiniLang compiler repository on Linux
x86-64. An existing native compiler can also bootstrap that branch. Output is
a macOS executable, so Linux and Windows cannot launch it directly. The default
target remains `windows-x64`; selecting this target does not change it.

Both Classic `.ml` and Modern `.ml2` frontends, mixed imports, aliases,
namespaces, packages, include roots and project manifests use the existing
frontend. Target conditionals expose:

| Predefined value | Setting |
| --- | --- |
| `TARGET_OS` | `"macos"` |
| `TARGET_ARCH` | `"arm64"` |
| `TARGET_ABI` | `"darwin"` |
| `TARGET_FORMAT` | `"macho"` |
| `POINTER_SIZE` | `8` |

## Supported scalar profile

| Area | Current behavior |
| --- | --- |
| Values | Signed 61-bit MiniLang integers, booleans, immutable literal strings and `void` |
| Integer operations | Wrapping arithmetic, bit operations, shifts, floor `div`, remainder and comparisons |
| Expressions | Short-circuit `and`/`or`, `not`, `??`, scalar equality, `typeof`, scalar `is` checks and type contracts |
| Strings | UTF-8 byte lengths, embedded NULs, printing, content equality, `len` and compile-time literal concatenation |
| State | Variables, constants, explicit global writes and lexical block/loop scopes |
| Control flow | `if`, `while`, post-test loops, inclusive numeric `for` in either direction, nearest-loop `break` and `continue` |
| Functions | Direct calls, recursion, scalar returns, named arguments and scalar literal defaults, including unary literal defaults |
| Argument ABI | First eight scalar arguments in registers; further arguments in aligned stack slots; outgoing scalar frame capped at 4080 bytes |
| Entry | Top-level statements followed by conventional `main(args)` when present; `args` must remain unused |
| Errors | Native fatal paths for uncaught supported scalar errors, including source origin where the existing runtime supplies one |

Untyped function parameters currently use an integer representation. Annotate
string and boolean parameters explicitly. Variables must retain a scalar
representation, although `void` is allowed as a missing value. This is a more
restricted lowering profile than MiniLang's full runtime. Named arguments are
normalized to parameter order before evaluation, matching the existing direct
call implementation. No general C variadic ABI or arbitrary extern call support
is implied by support for more than eight user-function arguments.

Numeric range bounds are evaluated once, ranges are inclusive and the counter
is a fresh loop binding. UTF-8 lengths count bytes. `div` rounds down and `%`
follows the divisor's sign. Integer overflow retains the language's signed
61-bit wraparound. Division by zero and negative shift counts produce `void`;
using that value in an unsupported operation follows the scalar error rules.

### Work still required

The target has no managed heap or garbage collector. Arrays, bytes, allocated
strings, dynamic string concatenation, objects/classes, closures, first-class
functions, floating point, general FFI, threads, async/iterators, recoverable
error values/`try`, variadic parameters, nonliteral defaults, inline assembly,
and the complete `std` platform adapters need further implementation. Command
line argument access depends on the array/string runtime and is rejected.
Switches and multilevel `break` also remain outside the initial profile.
An initializer that reads its own fresh numeric `for` counter is explicitly
rejected; use a separate outer bound variable instead.

An imported module being parsed does not establish that all its functions are
supported. Its executed initialization and reached functions must fit this
profile. The existing Windows/Linux/MinUX platform adapters are not substitutes
for macOS implementations. The self-hosted compiler and MiniPixels use features
outside this profile and cannot yet be built as macOS programs.

Shared libraries, native object output/linking, executable packing, assembly
listings, debugger information, profiling and managed-heap configuration are
rejected for this target. Project builds can still cache complete artifacts;
the x64 native-function cache is not used. Compilation failures leave an
existing output unchanged. Python publishes completed output through an atomic
replacement; executable permissions are set on supported POSIX hosts.

## Native implementation

| File | Responsibility |
| --- | --- |
| `mlc/macos_scope.py` | Preserve lexical binding identities before scalar planning |
| `mlc/macos_arm64.py` | Scalar lowering, direct calls and emitted Darwin runtime |
| `mlc/arm64.py` | ARM64 encoding, labels and PC-relative address fixups |
| `mlc/macho.py` | Mach-O layout, imports, ASLR metadata, UUID and signature |
| `mlc/compiler.py` | Target selection, shared frontend and output publication |

The executable dynamically imports `write`, `exit` and `memcmp` from the
macOS-provided `/usr/lib/libSystem.B.dylib`. It needs no bundled third-party
runtime. It uses 16 KiB VM segments, RX code, RW data, eager GOT bindings and
PC-relative code/data references. The writer also supports rebasing absolute
data pointers. Apple's reserved `x18` register is not used, and call stacks are
16-byte aligned. Output handles short writes; a failed write terminates with
status 74, including interrupted writes that return an error.

Mach-O records the macOS 11.0 ARM64 deployment baseline and no SDK version. This
is format metadata, **not a tested compatibility claim for every macOS version**.
Code signing uses deterministic SHA-256 page hashes embedded by the writer;
Python and MiniLang produce byte-identical images for the shared writer fixture.
The ad-hoc signature is distinct from Developer ID signing or notarization.

## Validation

The encoder and image-writer tests use standard Python only:

```sh
python3 -m unittest discover -s tests -p test_arm64.py -v
python3 -m unittest discover -s tests -p test_macho.py -v
python3 tests/test_macos_arm64.py -v
python3 tests/test_macos_scope.py -v
```

The last suite always runs CLI/format checks. Execution comparisons require
Linux x86-64 and the optional **test-only** `unicorn` Python package. They run
the existing Linux target as the semantic reference and load the generated
Mach-O independently in an ARM64 emulator. The loader randomizes the load
address, forces short writes, poisons caller-saved state and checks stack
alignment, `x18` preservation and memory protection. Neither compiler imports
Unicorn or any other test package.

To exercise both compiler implementations with the same suite:

```sh
MINILANG_MACOS_ML_COMPILER=../MiniLangCompilerML/build/mlc_linux_x64 \
  python3 tests/test_macos_arm64.py -v
```

Optional `MINILANG_ARM64_ML_PROBE` and `MLC_MACHO_PROBE` environment variables select
native executables built from the corresponding MiniLang `tests/*_probe.ml`
files. They enable encoder/image byte-parity checks. The SHA-256 probe also
checks known vectors. The binary-format tests independently verify every
signature page hash, loader command alignment, bindings and rebases.

### Required check on a real Mac

**No native macOS run has been verified in this development environment.**
Before promoting this target to a supported release, copy the smoke programs
to an Apple-Silicon Mac and check both the loader and actual execution:

```sh
chmod +x hello-macos hello-modern-macos
file hello-macos
otool -L hello-macos
codesign --verify --strict --verbose=2 hello-macos
./hello-macos
./hello-modern-macos
```

Expected output for each smoke program, with process status 0:

```text
Hello from native MiniLang — Grüße!
55
-3
2
6
```

Do not re-sign the test image before this check: that would conceal a defect in
the embedded signature. Linux structural checks and CPU emulation cannot prove
dyld startup, kernel/AMFI signature acceptance, Gatekeeper behavior or real
libSystem execution. The branch does not claim that these checks have passed.

## Format references

- [Apple ARM64 calling convention](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms)
- [Mach-O loader structures](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h)
- [Code-signature structures](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [dyld LINKEDIT validation](https://github.com/apple-oss-distributions/dyld/blob/main/common/MachOLayout.cpp)
- [dyld image validation](https://github.com/apple-oss-distributions/dyld/blob/main/common/MachOAnalyzer.cpp)
- [dyld entry invocation](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [XNU signature-page validation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
