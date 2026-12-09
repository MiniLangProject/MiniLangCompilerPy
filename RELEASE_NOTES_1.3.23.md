# MiniLang 1.3.23 — Thread and user-method dispatch

This support patch fixes calls to user-defined methods whose names overlap
native Thread methods. It applies to ordinary source imports and compiled
MiniLang libraries. Both compiler CLIs and the `MINILANG_VERSION` conditional
compilation constant report **1.3.23**.

## Method calls follow the receiver

User structs can define `Start`, `Stop`, `Join`, `Status`, `IsAlive`, `Id`,
`LogicalId`, `SetLogicalId`, `Result` and `Close` with their own signatures.
Previously, the compiler selected Thread handling from the method name before
ordinary member dispatch. That rejected valid custom calls or returned a
Thread-specific receiver error. For example, a queue's three-argument `Status`
method was incorrectly checked against `Thread.Status()`.

Dynamic calls now inspect the receiver's native object identity. Actual Thread
objects use the existing Thread helpers and signature checks; other receivers
continue through ordinary struct and managed-library dispatch. This includes
calls from a compiled library to application-defined types that were absent
when the library was built. Invalid native Thread signatures still return an
error, and `Join` retains its timeout validation.

Known struct receivers keep normal named and default argument handling.
Dynamic receivers and arguments are evaluated once, from left to right, and
their managed values remain rooted across nested calls and garbage collection.

## Verification

The shared regression `tests/check_thread_method_dispatch.py` checks source
imports and hides the producer's MiniLang source before compiling library
consumers. Its 38 assertions cover all ten overlapping method names, distinct
custom arities, named/default arguments, application-defined receivers, ordered
side effects, collection between arguments, native Thread lifecycle, and
non-object/void receiver errors.

Both compilers pass the source programs and all four Python/native library
producer/consumer combinations on Linux. Corresponding Windows executable and
DLL builds pass cross-compilation checks. This is twelve compilation scenarios
and six Linux executions of the regression. The existing native-thread feature
regression also passes on Linux. Windows execution was unavailable on the build
host, so these checks do not claim a Windows runtime result.

Run the Python compiler cases from this checkout:

```sh
python3 tests/check_thread_method_dispatch.py --cross-windows
```

Add `--native /path/to/rebuilt/mlc` to check both compiler directions.

The native-library feature and its compatibility requirements remain described
in the [1.3.22 release notes](RELEASE_NOTES_1.3.22.md) and
[native library guide](docs/NATIVE_LIBRARIES.md).
