# Native libraries on Windows and Linux

Both compilers can compile normal MiniLang code into an x64 Windows DLL or
Linux shared object. Library functions use the same language backend as
programs: their bodies can contain local variables, branches, loops, calls,
recursion, imports, standard-library calls and managed objects. Classic `.ml`
and Modern `.ml2` sources can be mixed in the same project.

This guide describes the expanded mode released in **1.3.22**. Use version
1.3.22 or later; the original 1.3.20/1.3.21 binary packages contain the earlier
arithmetic-only library emitter.

The same library supports two entry paths: a normal MiniLang `import`, and the
native C interface for other languages or explicit `extern` declarations.
MiniLang imports share the application's managed runtime and preserve ordinary
language values across module boundaries. The C interface uses the scalar and
handle conventions described later in this guide. A standalone C caller can
still use the runtime included in the library.

The compiler also writes a C header next to the output, using the exact filename
plus `.h`, for example `libsample.so.h` or `sample.dll.h`.

## Use a compiled library with a normal import

A MiniLang program can import a separately compiled DLL or SO with its normal
module name. No `extern` declarations, wrappers or manual value handles are
needed. The library contains a versioned declaration interface, so its original
`.ml`/`.ml2` files are not needed when compiling the application. Function bodies
execute from the loaded native image.

Keep library sources, compiled libraries and application sources in separate
directories. For example, save this as `src/greetings.ml2`:

```csharp
package greetings;

string greet(string name = "World") { return "Hello, " + name; }
int revision() { return 1; }

void changeFirst(array values, int value) { values[0] = value; }

class Counter
{
    int value = 0;
    int read() { return this.value; }
    void add(int amount) { this.value = this.value + amount; }
}
```

Save the caller as `app/main.ml2`:

```csharp
import greetings as g;

dynamic main(dynamic args)
{
    dynamic values = [1, 2];
    dynamic alias = values;
    g.changeFirst(values, 42);
    print(alias[0]);                         // 42: the same array

    dynamic counter = new g.Counter(value: 10);
    counter.add(5);
    print(counter.read());                   // 15
    print(g.greet());                        // Hello, World
    print(g.revision());                     // 1
    return 0;
}
```

Build the Linux x64 library and application from the project directory:

```sh
mkdir -p lib app
python3 /path/to/MiniLangCompilerPy/mlc_win64.py \
  src/greetings.ml2 lib/libgreetings.so --target linux-lib
python3 /path/to/MiniLangCompilerPy/mlc_win64.py \
  app/main.ml2 app/main --target linux-x64 -I lib
./app/main
```

For Windows x64, use the corresponding output names and targets:

```sh
python3 /path/to/MiniLangCompilerPy/mlc_win64.py \
  src/greetings.ml2 lib/greetings.dll --target win-lib
python3 /path/to/MiniLangCompilerPy/mlc_win64.py \
  app/main.ml2 app/main.exe --target windows-x64 -I lib
```

The self-hosted compiler accepts the same arguments; replace
`python3 /path/to/MiniLangCompilerPy/mlc_win64.py` with its executable. Classic
source uses the same import without the semicolon:

```text
import greetings as g

function main(args)
  print g.greet("Classic")
  return 0
end function
```

### Lookup and deployment

For `import example.values`, the compiler looks for the normal source module
and target-specific native candidates:

| Target | Native candidate paths under an import root |
| --- | --- |
| Windows x64 | `example/values.dll` |
| Linux x64 | `example/values.so`, `example/libvalues.so` |

When matching candidates are all native libraries, explicitly supplied `-I`
directories take priority in their supplied order, followed by the importer’s
local directory. This lets a repeat build select the requested library even
when an older deployed copy already exists beside the application. Explicit
quoted filenames retain their usual relative-path lookup.

A source module and a binary module with the same import name are ambiguous.
Use a directory containing only compiled modules in `-I`, and keep the library
source directory outside the application's import search roots. This makes the
choice of native implementation explicit while keeping the source-level import
ordinary.

The compiler copies imported native libraries, including their declared native
dependencies, beside the generated application. On Linux the executable uses
`$ORIGIN` for this lookup, so it can start from a different working directory.
On Windows the dependent DLLs are deployed beside the executable. Distribute
these files together. Different dependency images must have distinct deployment
filenames; a conflicting filename is rejected rather than overwritten silently.

### Values, initialization and replacement

Native imports support the ordinary compiled language interface: functions,
defaults and named arguments, variadic calls, namespaces, globals, structs,
classes, inheritance, interfaces, enums, nullable values and callable values.
Arrays, bytes, class instances and closure captures retain their identity.
Mutating an object in a library is visible through aliases held by the caller
or another imported library. The application and its imported modules use one
managed heap, with module globals and live closure values registered as GC
roots. A class implemented by the application can satisfy an interface declared
by a library.

Dependencies are attached before module initializers run. A module initializes
once even when several imported libraries depend on it. Module globals remain
shared throughout that dependency graph. Calls and errors use normal MiniLang
semantics; the `ml_value` handle API below is not used by an ordinary import.

To update an implementation, rebuild the DLL/SO and replace the deployed file
while the application is stopped. Keep its module identity, compiled public
interface, runtime ABI version, target and GC configuration compatible. Then
start the existing executable again. For example, changing only `revision()`
to return `2` can take effect without rebuilding `app/main`. This is a separate
dynamic library image; the application does not recompile the library's source
or statically include its function bodies.

Compatibility is deliberately conservative. Use the same compiler ABI and GC
options for the application and all libraries. Changes to exported signatures,
type declarations/layouts, relevant declaration defaults or dependency
interfaces can require rebuilding the affected consumers. The loader checks
the compiled interface fingerprint, runtime configuration and required native
bindings before module initialization and reports incompatible libraries. A
replacement that introduces a dynamic dispatch requirement absent from the
original application's type/callable catalog also requires rebuilding that
application. This is replacement between
process runs, not live hot reload or individual module unloading. An attached
module's `ml_library_shutdown()` returns busy because it must not free the
application's shared runtime. The same applies to a standalone C-loaded image
that owns the runtime for attached native dependencies: the dependency graph
stays loaded for the process lifetime, including after its C handles are released.

Missing, corrupt or unsupported MiniLang module metadata is a compilation
error. Native libraries created by another language still use explicit
`extern` declarations and their own ABI. The existing MiniLang C exports and
their per-library handles remain available; a C handle is not an ordinary
MiniLang import value and must not be passed as one.

## Typed native calls and callbacks

On Windows x64 and Linux x64, `nativeCall` calls a C function through an
address obtained at runtime. Its second argument is a string literal with the
return type and the comma-separated ABI parameter types. Pass one MiniLang
argument per native parameter. This covers COM and other function tables,
where the receiver pointer is an explicit argument.

```ml
import std.reflect._native_image as native

function processId(address, processHandle)
  return nativeCall(address, "u32(ptr)", processHandle)
end function

// kernelPath is the absolute DLL path and processHandle is a Win32 HANDLE.
function query(kernelPath, processHandle)
  image = native.NativeImage(kernelPath)
  defer image.close()
  return image.withSymbol("GetProcessId", function(address) => processId(address, processHandle))
end function
```

Signatures support `ptr`, `i32`, `u32`, `i64`, `u64`, and `size_t`.
Calls also accept `bytes` for a writable buffer and `cstr` for a UTF-8 string.
Use `void` as the return type for a native procedure. Calls support up to
32 parameters. Use fixed signatures with integer and pointer arguments.

A `ptr` argument is an integer address or `void` for NULL. For wide strings,
pass a pointer to a NUL-terminated UTF-16 buffer on Windows. The direct
`bytes` and `cstr` conversions keep their MiniLang owners reachable for the
duration of the call. When passing an address extracted from a buffer, pass
the buffer itself as `bytes` where possible or keep its owner live on the
managed side. Native code that retains a pointer beyond the call requires
a separate lifetime arrangement.

`nativeCall` returns a catchable extern-conversion error for NULL function
addresses, invalid argument values and results outside MiniLang's integer
range. The caller supplies a trusted, mapped address with the declared
signature. `NativeImage.withSymbol` pins the library while its handler runs.
Keep the same image pinned when reading and calling a function from one of
its tables. Unregister callbacks before closing the module containing them.

```csharp
int onDraw(int widget, int context, int data) {
    return 0;
}

dynamic drawCallback() {
    return nativeCallback(onDraw, "i32(ptr,ptr,ptr)");
}
```

Use the address with the system registration function, along with any user
data the native API accepts. Typed callbacks accept up to six integer or
pointer parameters. MiniLang receives those values as integers and converts
the result according to the signature. A `void` callback discards the result.
An error result or unrepresentable value returns zero across the native
boundary. Use top-level functions of the matching fixed arity. Callbacks
are intended for synchronous use on the owning managed thread or the
module's GUI thread. The existing `nativeCallback(fn, "wndproc")` spelling
continues to work.

## Compile a library

Save `sample.ml2`:

```csharp
int sumTo(int limit)
{
    int total = 0;
    for (int i = 0; i <= limit; i++)
    {
        total += i;
    }
    return total;
}

string greeting(string name)
{
    return "Hello, " + name;
}
```

Python reference compiler:

```sh
python3 mlc_win64.py sample.ml2 libsample.so --target linux-x64 --emit library -I .
python3 mlc_win64.py sample.ml2 sample.dll --target windows-x64 --emit library -I .
```

Self-hosted compiler, running on Linux:

```sh
./build/mlc_linux_x64 sample.ml2 libsample.so --target linux-x64 --emit library -I .
./build/mlc_linux_x64 sample.ml2 sample.dll --target windows-x64 --emit library -I .
```

On Windows, use `build\mlc_win64.exe` instead. The compiler host and the output
platform are independent. `--target linux-lib` is a convenience spelling for
`--target linux-x64 --emit library`; `win-lib` and `windows-lib` select the
corresponding Windows output. The default output mode remains `program`.

Functions defined in the entry source form the public interface, including
functions inside its package and namespaces. Qualified names use `__` in C
symbols: `example.math.add` becomes `example__math__add`. Generic calls also
accept the qualified MiniLang spelling.
Imported modules supply implementation code and dependencies. Include paths,
conditional compilation and mixed Classic/Modern imports work as for programs.
Use the generated header as the authority for each exported C prototype.

## Native scalars and managed values

Explicit scalar annotations select ordinary native C parameters and results:

| MiniLang annotation | C ABI type |
| --- | --- |
| `int`, `i64` | `int64_t` |
| `u64` | `uint64_t` |
| `i8`, `i16`, `i32` | Corresponding signed fixed-width integer |
| `u8`, `u16`, `u32` | Corresponding unsigned fixed-width integer |
| `bool` | `uint8_t` |
| `f32` | `float` |
| `float`, `double`, `f64` | `double` |
| `ptr`, `pointer` | `void *` |
| `void` result | `void` |
| `string`, `bytes`, arrays, classes, structs, functions and other managed types | `ml_value`, a `uint64_t` handle |
| Untyped/dynamic or optional parameters and results | `ml_value` |

The managed integer representation is unchanged: its signed range is
**−2^60 through 2^60−1**. The C `int64_t` carrier does not expand that range.
Unsigned carriers also have to fit a nonnegative managed integer. Narrow
integer annotations retain their corresponding native bounds. An input or
result outside its ABI range reports an error instead of silently truncating.
The native `f32`, `f64` and `double` annotations accept numeric results even
when ordinary arithmetic normalizes an exact result to a managed integer.
An original MiniLang `float` annotation retains its normal strict type contract.

Functions can use more than six parameters. The compiler marshals register and
stack arguments according to Windows x64 or System V AMD64, including mixed
integer/floating arguments and C `float` values.

A managed handle is an opaque reference owned by one loaded library. It is not
a raw object address and must not be passed to another library instance. The
handle table keeps its referenced value reachable during garbage collection.

## Call scalar functions from Python or C

For `sumTo`, Python uses a normal `ctypes` declaration:

```python
import ctypes
from pathlib import Path

lib = ctypes.CDLL(str(Path("libsample.so").resolve()))
lib.sumTo.argtypes = [ctypes.c_int64]
lib.sumTo.restype = ctypes.c_int64
assert lib.sumTo(10) == 55
```

On Windows, load the absolute path to `sample.dll` with the same x64 signatures.
The calling process must also be x64.

C callers include the generated header:

```c
#include "libsample.so.h"

int main(void)
{
    return sumTo(10) == 55 ? 0 : 1;
}
```

For a Linux library in the current directory:

```sh
cc host.c -L. -lsample -Wl,-rpath,'$ORIGIN' -o host
./host
```

Windows hosts can obtain the exported functions with their normal DLL loading
API. The generated header describes the signatures; the compiler does not
generate a Windows import-library archive.

## Ownership and the value API

`ml_value` is declared as `uint64_t` in the generated header. Handle `0`
represents MiniLang `void`. A managed result is an owned handle; release it
when the host no longer needs it.

| Operation | Meaning |
| --- | --- |
| `ml_value_i64(value)`, `ml_value_f64(value)`, `ml_value_bool(value)` | Create an owned handle to a scalar value. |
| `ml_value_get_i64(value)`, `ml_value_get_f64(value)`, `ml_value_get_bool(value)` | Read a scalar through a handle. |
| `ml_value_string(data, length)` | Copy `length` UTF-8 bytes from a native input buffer. |
| `ml_value_bytes(data, length)` | Copy a native byte buffer, including embedded NUL bytes. |
| `ml_value_array(length)` | Create an array initially containing `void` values. |
| `ml_value_array_get(value, index)` | Return an owned handle to an array element. |
| `ml_value_array_set(value, index, item)` | Assign the value referenced by `item`; success is `0`. |
| `ml_value_size(value)` | String/bytes length in bytes, or array element count. |
| `ml_value_copy_utf8(value, buffer, capacity)` | Copy a string into a caller-owned buffer. |
| `ml_value_copy_bytes(value, buffer, capacity)` | Copy a bytes value into a caller-owned buffer. |
| `ml_value_retain(value)` | Create a **new independently owned handle** to the same value. |
| `ml_value_release(value)` | Release this handle; success is `0`. |
| `ml_value_type(value)` | Return an owned string handle naming the value's runtime type. |

Copy operations return the copied byte count and **do not append a NUL
terminator**. Capacity is measured in bytes and must fit the complete payload;
insufficient capacity returns `-1`. Native input buffers remain caller-owned;
the library copies their contents. Native output buffers must be valid writable
storage supplied by the caller.

Releasing a handle does not invalidate separately retained handles or values
still reachable from MiniLang arrays, objects or globals. It invalidates that
specific handle ID. Generation checks detect subsequent use of a released
handle, even after its storage slot is reused.

For example, the generated C prototype for `greeting` is:

```c
ml_value greeting(ml_value name);
```

A host creates `name` with `ml_value_string`, calls `greeting`, checks its result,
reads its length and UTF-8 bytes, then releases both owned handles. Complex
objects remain inside the library; expose ordinary MiniLang functions to
construct, query or modify them.

## Generic calls, defaults and closures

Two additional entry points accept an array of managed handles:

```c
ml_value ml_invoke(void *name, int64_t count, void *arguments);
ml_value ml_call(ml_value callable, int64_t count, void *arguments);
```

`name` points to a NUL-terminated UTF-8 export name. `arguments` points to
`count` consecutive `ml_value` entries; it may be null when `count` is zero.
The input handles remain owned by the caller. The result is a new owned handle.

Use `ml_invoke` to supply omitted default parameters or a variable number of
arguments to a variadic function. A direct C prototype always describes its
full parameter list; C itself cannot omit an argument because a MiniLang
default exists. `ml_call` invokes a callable value returned by the library,
including a closure with captured state. These calls use the normal MiniLang
argument checks and execution machinery.

Async and iterator functions retain their language behavior. Their public
result is a managed handle. A normal exported function can also await a task
or consume an iterator internally and return its final scalar result.

## Error reporting

Recoverable MiniLang error values do not use C++ exceptions or unwind a
host-language stack.

For status/size/copy operations, `-1` indicates failure. Other scalar exports
return `0` on failure, so a scalar zero alone is not sufficient to distinguish
a valid zero from an error. Query `ml_last_error()` when that distinction is
needed. It returns an owned error handle, or `0` when the calling thread has no
recorded error. `ml_clear_error()` clears that thread's recorded error.

A managed result can itself be an error value. Check it with
`ml_value_is_error(value)`. `ml_value_error_code(value)` reads its numeric code,
and `ml_value_error_message(value)` returns an owned string handle. Release
error and message handles just like other returned values.

Validation covers handle identity/lifetime, scalar conversion, managed type
contracts, argument counts and buffer capacities. Fatal runtime failures,
including the normal runtime's out-of-memory paths, can still terminate the
host process. The library boundary does not provide process isolation or
convert every runtime failure into a recoverable error value.

## Initialization, threads and lifetime

For a standalone C/`extern` caller, module initialization runs once, on the first
exported call. Windows does not
execute MiniLang initialization under `DllMain` and the Windows loader lock.
Subsequent calls observe persistent library globals. A function named `main`
is an ordinary export in a library; initialization does not call it.

An image used only through the C interface has its own runtime, heap and handle
table. An image attached by a normal MiniLang import uses the application's
runtime and heap, while its C handles remain local to that image. External host
threads can enter exports; the boundary coordinates their access to the managed
runtime and restores the host thread state when the call returns.
Errors are recorded for the calling OS thread. Native MiniLang worker threads
continue to use the normal runtime's synchronization and GC coordination.

Foreign host entries are serialized per library and may reenter on the same
thread. MiniLang's own worker callbacks keep their existing worker context.
A host call must not wait for another foreign host thread to enter the same
library, because that thread needs the entry lock. If host threads nest calls
across several libraries, use a consistent order to avoid lock-order deadlocks.

Before unloading a library, finish all calls, stop/join its worker tasks and
release the host's handles, then call `ml_library_shutdown()`. Its return codes
are `0` for successful/already-completed shutdown, `1` when the runtime is busy
and must remain loaded, and `2` when runtime entry or native resource cleanup
failed. A cleanup failure can leave status `4`; inspect the status rather than
assuming that a nonzero result leaves the runtime open. A busy result leaves
the runtime usable. The implementation refuses shutdown while external
handles or active worker execution remain; a build using the concurrent GC
also remains busy until that collector has a dedicated stop/join lifecycle.

`ml_library_status()` does not initialize the runtime and reports:

| Value | State |
| --- | --- |
| `0` | Not initialized |
| `1` | Initialization in progress |
| `2` | Ready |
| `3` | Initialization failed |
| `4` | Shut down |

Initialization failure is permanent for that loaded image. Managed entries
are rejected and shutdown reports `2`; partial initialization does not yet
have a separate cleanup path. If module initialization started workers before
failing, their possible activity must be resolved before the image can be
unloaded. Avoid starting long-lived work in a module initializer that can fail.

After successful shutdown, subsequent managed entries are rejected; the loaded
image does not silently restart. The host can then use its operating system's
normal unload function. Do not retain function pointers or managed handles
after unloading the image. Loading the same image again while it is already
loaded normally reuses the operating system's module and its initialized
state; distinct images have independent state.

## Scope and compatibility

- This full-runtime mode applies to **Windows x64 and Linux x64**.
- MinUX retains the earlier runtime-free library mode and its restricted
  `i64` arithmetic bodies until its host-entry/runtime integration is extended.
- Ordinary MiniLang runtime semantics remain in force, including managed
  integer range and type contracts. A native C ABI does not turn classes or
  arrays into C++ objects or raw C arrays.
- Libraries include the runtime they need. Standard-library modules retain
  their usual operating-system dependencies; this is not a guarantee of zero
  external platform libraries.
- Windows x64 DLLs and Linux x64 shared objects support the
  [built-in packer](EXECUTABLE_PACKING.md) with `--pack`. Object-pipeline
  linking and program debugging switches remain unavailable for libraries.

## Verification

From the Python compiler checkout, with a rebuilt native compiler available:

```sh
python3 tests/test_shared_image_writers.py -v
python3 tests/check_general_libraries.py \
  --native ../MiniLangCompilerML/build/mlc_linux_x64 \
  --work /tmp/minilang-library-check
python3 tests/check_library_emit.py \
  --native ../MiniLangCompilerML/build/mlc_linux_x64
python3 tests/check_library_lifecycle.py
python3 tests/check_library_lifecycle.py \
  --compiler ../MiniLangCompilerML/build/mlc_linux_x64
```

The integration driver builds both output targets by default. It executes a
library only on a matching x64 host and explicitly reports a foreign target as
**not run**. Linux additionally compiles a C caller against the generated
header and exercises native pthread callers when a C compiler is available.
The result JSON distinguishes structural checks from actual runtime execution.

On Linux, two additional regressions check native resource release and a managed
worker's nested calls across independent libraries:

```sh
python3 tests/check_library_lifecycle.py
python3 tests/check_library_reentry.py
```

Pass `--compiler /absolute/path/to/rebuilt/native/compiler` to run either test
through the self-hosted compiler as well.

The compatibility test checks matching exported APIs and generated headers,
valid images, and separately compiled MiniLang callers. Full-runtime output
from the two compiler implementations is not expected to be byte-identical:
their ordinary program code-generation pipelines already differed before this
feature, as confirmed with a baseline hello program. The smaller MinUX library
emitter still has a byte-parity check. The lifecycle test also checks that
native resource mappings are released and that active calls and owned handles
prevent shutdown.

The native-import regression builds three DLLs/SOs in dependency order, removes
their sources, compiles Modern and Classic callers, and checks their deployment:

```sh
python3 tests/check_native_imports.py \
  --native ../MiniLangCompilerML/build/mlc_linux_x64 \
  --work /tmp/minilang-native-import-check

# Cross-build and inspect Windows artifacts without claiming Windows execution:
python3 tests/check_native_imports.py --target windows-x64 --compile-only \
  --work /tmp/minilang-native-import-windows

# C entry into a native dependency graph must not free its shared runtime:
python3 tests/check_native_dependency_lifecycle.py \
  --compiler ../MiniLangCompilerML/build/mlc_linux_x64

# Host-only types, fixed global contracts, and both producer/consumer directions:
python3 tests/check_native_import_semantics.py \
  --native ../MiniLangCompilerML/build/mlc_linux_x64
python3 tests/check_native_import_bindings.py \
  --native ../MiniLangCompilerML/build/mlc_linux_x64

# Async/iterator execution, transitive cache invalidation and redeployment:
python3 tests/check_native_import_async_cache.py \
  --compiler ../MiniLangCompilerML/build/mlc_linux_x64
```

On a matching x64 host it executes 37 Modern assertions plus the Classic caller,
rebuilds only one deployed library, checks that the original executable hashes
are unchanged, and verifies that the new implementation runs. The fixture
covers mutable aliases, shared globals, diamond initialization, imported and
host-defined classes/interfaces, virtual dispatch, closures in both directions,
cross-module GC roots and cyclic garbage. It also checks repeat-build include
priority, a rejected runtime interface change, corrupt metadata and ordinary
native images without a MiniLang interface. Compile-only results explicitly
leave runtime behavior marked as not run.

The dependency lifecycle regression compiles a C caller that loads library B,
lets B attach native library A, and keeps a managed C handle owned by A. It checks
collection from B, refuses shutdown of either image, and verifies that the handle
and both libraries remain usable. This covers the case where B owns the shared
heap even though B itself was entered through the ordinary C ABI.

## Embedded project resources

Windows x64 and Linux x64 projects can include binary or text resources in
executables and MiniLang libraries. Windows x64 also supports `--pack`
with these resources. Add a `[resources]` table to the
project manifest and build with `mlc --project minilang.toml`. Relative resource
paths are resolved beside the manifest.

```toml
[project]
entry = "plugin.ml2"
output = "component.dll"
target = "windows-x64"
compiler_args = ["--emit", "library"]

[resources]
"component.icon" = "assets/icon.png"
"component.help.de" = "docs/help.de.md"
"component.settings" = "ui/settings.mson"
```

Names are case-sensitive and use 1–255 ASCII letters, digits or `._/-`.
A project can include up to 4096 entries totaling at most 256 MiB. Resources
are stored as raw bytes. Their bytes and names are project cache inputs.
Changing a resource preserves the native declaration metadata and ABI
fingerprint of a library.

```ml
import std.reflect.discovery as discovery
import std.reflect.resources as resources

catalog = discovery.inspectLibrary(pluginPath)
for each info in catalog.resources
  print info.name
end for
icon = resources.readBytes(pluginPath, "component.icon")
helpText = resources.readText(pluginPath, "component.help.de")
```

`resources.list(path)` provides the same name/size records for executables and
libraries. Use an empty path for the running executable. `readBytes` returns
an owned buffer, which remains usable after a plugin is closed. `readText`
requires valid UTF-8. These APIs inspect the file without loading any plugin
code. Missing resources and malformed directories produce catchable errors.
Classic and Modern use the same project format and API.

The file layout consists of the ordinary PE/ELF image, concatenated resource
data, a directory and an `MLRES001` footer. Each directory entry has three
little-endian 32-bit integers for its payload offset, byte length and name
length, followed by the name bytes. Entries are sorted by name and contiguous
in the payload. The 24-byte footer holds the eight-byte signature, version 1,
directory length, payload length and directory CRC-32. When native module
metadata is present, it follows the resource footer and its own footer stays at
EOF. Resource blocks are read from disk on demand and remain outside the
image's loadable segments.
