# Named memory spaces: graph and asset evaluation — 2026-12-02

## Behavior verified

`std.memory.Space` now holds ordinary MiniLang strings, arrays, structs and
bytes, including cycles and shared references. `loadBytes` reads a file directly
into a region-owned `bytes` object accepted by existing byte APIs. `addBlob`
and `loadBlob` remain available for native pointer consumers. `remove` drops a
name; `close` reclaims all native blocks. `MLSPACE2` snapshots relocate graph
pointers and preserve object identity; `MLSPACE1` binary-only snapshots remain
readable.

The four fixtures `memory_space.ml`, `memory_space_graph.ml`,
`memory_space_edges.ml` and `memory_space_stress.ml` cover binary assets,
direct bytes I/O, mixed snapshots, cyclic graphs, static and dynamic strings,
primitive roots, empty spaces and objects, rollback on unsupported functions,
GC after insertion/restoration, cloning between independent spaces, truncation
rejection, sealing, removal and repeated close. All four passed as Windows and
Linux executables compiled by
both the Python reference compiler and freshly bootstrapped self-hosted
compilers. The graph fixture also passed via the Windows and Linux MLO object
pipelines; each MLO executable was byte-identical to its monolithic counterpart
after rebuilding both from the same source. Python and self-hosted compilers
produced MinUX images for the graph fixture. No MinUX guest execution was run.

The Python test harness `python tests/run_tests.py --only memory_space` reported
four passes, zero failures and zero skips.

The stress fixture also passed on Windows with `--gc-concurrent` when compiled
by both compiler implementations.

## Windows lifecycle measurement

`benchmarks/memory_space_lifecycle.ml`, Python-compiler output, three local
samples per configuration. It copies 128 one-MiB byte assets. Values include a
16-byte MiniLang object header, so the preallocated case reserves 129 MiB.

| Metric | Automatic growth | Preallocated 129 MiB |
| --- | ---: | ---: |
| Payload | 128 MiB | 128 MiB |
| Native capacity | 142 MiB | 129 MiB |
| Load | 13.5–14.2 ms | 13.4–13.9 ms |
| `close()` | 4.4–5.0 ms | 4.7–5.7 ms |
| Private commit before | about 33.8 MiB | about 33.8 MiB |
| Private commit with region | about 176.1 MiB | about 163.1 MiB |
| Private commit after `close()` | baseline | baseline |

The managed comparison kept about 147.8 MiB committed after clearing its map
and forcing a GC under the default heap settings. Its short clearing time is
not a comparable OS memory release measurement.

## Graph and snapshot measurement

`benchmarks/memory_space_graph.ml` builds 4,096 cyclic entities with 1 MiB of
byte payload, clones the graph, writes a snapshot and restores it. Four local
Windows runs of the Python-compiler output gave the ranges below; one
self-hosted-compiler run is shown separately. Native blocks reserved 3 MiB and
the snapshot was 1,441,871 bytes.

| Operation | Python compiler output | Self-hosted compiler output |
| --- | ---: | ---: |
| Clone graph | 11.8–12.8 ms | 12.7 ms |
| Save snapshot | 62.5–71.4 ms | 65.2 ms |
| Release original region | 0.14–0.15 ms | 0.22 ms |
| Restore snapshot | 54.0–57.7 ms | 66.1 ms |

These are local wall-clock samples, not portable performance guarantees.
Snapshot time includes many small object records and file operations. A graph
loader temporarily holds both the original managed graph and its region copy;
direct `loadBytes` avoids that whole-file managed copy for binary assets.

## Limits

The GC does not trace region contents. After insertion, direct writes of new
managed references into a region object are unsafe; consumers should treat the
graph as immutable and call `seal()` after loading. A retained value is invalid
after `close()`. `remove()` does not reclaim an individual allocation. Native
GPU/audio handles, functions, closures and threads are outside the snapshot
format. Struct snapshots require matching runtime struct IDs and layouts, so
they should be restored by a compatible build. MinUX currently has a logical
seal without OS page protection.
