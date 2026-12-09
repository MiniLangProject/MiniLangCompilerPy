# MiniLang 1.3.22 — native libraries and ordinary imports

Released on 2026-12-09.

Both compilers can now build full MiniLang libraries for Windows x64 and Linux
x64 and consume them through a regular `import`. The DLL or SO remains a
separate native image at runtime. Compatible implementation updates can be
deployed without rebuilding the application. The compiler CLI and the predefined
`MINILANG_VERSION` report **1.3.22**.

## Import a compiled MiniLang module

A library can contain normal Classic `.ml` or Modern `.ml2` code. For example,
save this as `src/greetings.ml2`:

```csharp
package greetings;

string greet(string name = "World") { return "Hello, " + name; }
int revision() { return 1; }
```

The application in `app/main.ml2` uses an ordinary import:

```csharp
import greetings as g;

dynamic main(dynamic args)
{
    print(g.greet());
    print(g.revision());
    return 0;
}
```

Keep library sources, compiled libraries and application sources in separate
directories. Build on Linux with the self-hosted compiler:

```sh
mkdir -p lib app
mlc src/greetings.ml2 lib/libgreetings.so --target linux-lib
mlc app/main.ml2 app/main --target linux-x64 -I lib
./app/main
```

For Windows, use `greetings.dll`, `--target win-lib`, and a `windows-x64`
application target. The Python compiler accepts the same arguments after
`python3 mlc_win64.py`. The existing `--emit library` form remains available.

The compiler reads versioned declarations embedded in the library without
executing it. The original MiniLang sources and a metadata sidecar are not
required to compile the application. Native dependencies are copied beside the
output; Linux uses `$ORIGIN` so the application can start from another directory.
Explicit `-I` directories select native candidates in order. A source module
and a binary module with the same import name produce an ambiguity diagnostic.

## Shared language behavior

Imported functions run from their separately compiled library bodies. Calls
support defaults, named and variadic arguments, closures, nullable values,
async functions and iterators. Globals, structs, classes, inheritance,
interfaces and enums participate in the application's language environment.
Objects, arrays, bytes and captured values retain their identity across module
boundaries. Persistent typed globals keep their contracts when another module
writes them.

The application and attached libraries share one managed heap. Dependencies
attach before their initializers run, each module initializes once, and globals
and callable captures remain reachable by the collector. Dispatch includes
application-defined types that were not present when the library was built.
Project caches track native dependency contents and restore missing or changed
deployment copies on cache hits.

## Existing external libraries and C callers

Explicit `extern` declarations continue to use their existing native ABI.
Other-language DLLs and SOs retain that workflow. MiniLang libraries also expose
the standalone C interface, with scalar signatures, owned GC-rooted handles for
managed values, generic calls and a generated `.dll.h` or `.so.h` header.

Windows/Linux library functions now use the normal backend and runtime, including
branches, loops, recursion, standard-library calls, managed allocations and
errors. Foreign-thread entry, callbacks, nested library calls and handle lifetime
are covered by the native C regressions. MiniLang's managed integer range and
ordinary language contracts still apply to native exports.

## Compatibility and platform scope

Replace a DLL/SO while the application is stopped, then start the same executable
again. The module identity, public declaration interface, target, runtime ABI
and GC configuration must remain compatible. Signature, layout, declaration
default or dependency-interface changes can require rebuilding consumers. A
replacement that adds a dynamic dispatch requirement absent from the original
application's type/callable catalog also requires rebuilding that application.
The loader checks compatibility and required native bindings before initialization.

This supports replacement between process runs. Attached modules and their
shared runtime dependency graph stay loaded for the process lifetime; shutdown
returns busy while that graph owns live runtime bindings.

Full-runtime libraries and ordinary native imports apply to **Windows x64 and
Linux x64**. MinUX retains its earlier runtime-free, restricted `i64` library
emitter. Existing 1.3.20/1.3.21 packages contain that earlier restricted emitter;
use 1.3.22 for the expanded Windows/Linux support.

## Verification and packages

The release version matrix covers both compilers, Classic and Modern source,
and Linux, Windows and MinUX targets: twelve builds and four successful Linux
executions. The native Linux compiler passes its self-hosting, monolithic/MLO
and project smoke checks. Source-free native import chains, 37 Modern assertions,
Classic callers, replacement with unchanged host hashes, compatibility failures
and diagnostics pass with the release compiler. The Python source archive also
passes the native import driver after extraction outside the repository.

Implementation regressions additionally cover mixed Python/native producers and
consumers, shared values and globals, object/interface dispatch, binary layouts,
async/iterator GC roots, cache invalidation, C ABI calls, re-entry and dependency
lifetime. Windows images, imports, exports and embedded metadata are checked
structurally. **Windows/Wine and MinUX guest execution were unavailable on this
Linux build host.** Unexecuted platform checks are not reported as runtime passes.

The MinUX compiler uses LZ4 HC at packaging time to remain below its existing
16 MiB image limit. The MLNPACK1 format and runtime loader are unchanged, the
pack/unpack roundtrip is exact, and no liblz4 runtime dependency is introduced.

The Windows/Linux packages include newly built `mlfmt` and `mltest` tools.
Unchanged native-media and MinUX runtime libraries are reused from the official
1.3.20 packages after archive and library hash verification. Compiler builds and
packaging run locally from `main`; no GitHub Actions workflow is added or used.
All release assets have SHA-256 sidecars.

See the [native library guide](docs/NATIVE_LIBRARIES.md) for lookup, ownership,
compatibility and complete examples, and the
[release verification matrix](docs/reports/release-1.3.22-version-matrix.json)
for image hashes and the exact validation scope.

[Native compiler packages](https://github.com/MiniLangProject/MiniLangCompilerML/releases/tag/v1.3.22)
and [Python reference source](https://github.com/MiniLangProject/MiniLangCompilerPy/releases/tag/v1.3.22)
are published from their corresponding `v1.3.22` tags on `main`.
