# Native libraries on Windows and Linux

Both compilers can compile normal MiniLang code into an x64 Windows DLL or
Linux shared object. Library functions use the same language backend as
programs: their bodies can contain local variables, branches, loops, calls,
recursion, imports, standard-library calls and managed objects. Classic `.ml`
and Modern `.ml2` sources can be mixed in the same project.

This guide describes the expanded mode in the current source revision. Rebuild
the compiler to use it; the original 1.3.20/1.3.21 binary packages contain the
earlier arithmetic-only library emitter.

The compiler emits native ABI entry points and includes the required MiniLang
runtime in the library. It also writes a C header next to the output, using the
exact filename plus `.h`, for example `libsample.so.h` or `sample.dll.h`.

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

Module initialization runs once, on the first exported call. Windows does not
execute MiniLang initialization under `DllMain` and the Windows loader lock.
Subsequent calls observe persistent library globals. A function named `main`
is an ordinary export in a library; initialization does not call it.

Each loaded image has its own runtime, heap and handle table. External host
threads can enter exports; the boundary coordinates their access to the
managed runtime and restores the host thread state when the call returns.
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
- Packing, object-pipeline linking and program-only debugging switches are
  not part of this shared-library mode.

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
