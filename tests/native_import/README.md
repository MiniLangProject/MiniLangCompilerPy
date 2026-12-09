# Native import semantic fixtures

These modules define the semantic contract for MiniLang imports across native
library boundaries. They also compile as ordinary source imports, which gives
the integration test a reference for the language's existing behavior.

`import_contracts.ml2` contains interfaces only. `import_values.ml2` owns mutable
state, types and functions. `import_callbacks.ml2` imports both modules and
derives a class from the values module. The main program imports all three, so
the dependency graph also exercises a diamond import.

The Modern caller checks:

| Exit codes | Contract |
| --- | --- |
| 1–10 | Module initialization/state, namespaces, eight arguments, floats, booleans, strings, defaults, named arguments and variadic calls. |
| 11–12 | Array and bytes mutation through an alias held by the caller. |
| 13–19 | Imported classes/interfaces, a host class implementing an imported interface, cross-module inheritance and virtual dispatch. |
| 20–24 | Object identity through another module, closures in both directions, GC roots in module globals and a live cyclic object graph. |
| 25–26 | Error values and reclamation of an unreachable cycle containing a 2 MiB buffer. |
| 27–34 | Direct imported global reads/writes, structs, nested arrays, enums, first-class functions/classes and nullable values. |
| 35–37 | Nested namespace constructor defaults, equal simple class names in different packages and nominal type identity. |

`caller.ml` exercises a smaller set through the Classic frontend while its
dependencies use the Modern frontend. Import aliases are used for declarations
as well as for expressions.

The `revision()` function supports replacement of a deployed library without
rebuilding its caller. A native integration run must build revision 1, build the
caller once, run it, rebuild the library with `return 2` in that function, replace
only the native library image, and run the unchanged caller again. The caller's
binary hash must remain the same and its second output must contain
`native-import-revision=2`. A source-import reference run alone does not establish
this property.

## Source reference runs

From the Python compiler checkout:

```sh
python3 mlc_win64.py tests/native_import/caller.ml2 /tmp/native-import-source \
  --target linux-x64 -I tests/native_import --no-incremental
/tmp/native-import-source

python3 mlc_win64.py tests/native_import/caller.ml /tmp/native-import-classic \
  --target linux-x64 -I tests/native_import --no-incremental
/tmp/native-import-classic
```

Replace `python3 mlc_win64.py` with the rebuilt self-hosted compiler to verify the
same reference through that implementation. A Windows image can be cross-built
with `--target windows-x64`; execution must be reported separately and requires
a matching Windows x64 environment.

Successful Modern output contains `native-import=ok` and
`native-import-revision=1`. Successful Classic output contains
`native-import-classic=ok`. Every failure returns a nonzero exit code.
