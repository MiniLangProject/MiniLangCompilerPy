# Named binary space evaluation — 2026-12-01

## Scope

The fixture `tests/memory_space.ml` covers global names, duplicate rejection,
empty assets, byte reads, direct file loading, stable data after growth, sealing,
snapshot round-trip, truncated snapshot rejection, invalid reads after close,
idempotent close and twenty repeated create/close cycles.

It passed on Windows and Linux when compiled by both the Python reference
compiler and the self-hosted compiler. The self-hosted Windows monolithic and
object-pipeline outputs were byte-identical for the fixture and both ran with
exit code zero; the same held for the self-hosted Linux pipelines. Both
compilers produced MinUX images, without guest execution.

## Windows lifecycle measurement

`benchmarks/memory_space_lifecycle.ml`, Python-compiler output, three runs per
configuration on
the local Windows host. It copies 128 one-MiB assets into a space, measures
private commit before/after `close()`, and compares the ordinary managed-heap
behavior with the default heap settings. Times are local wall-clock samples,
not a portable performance guarantee.

| Metric | Automatic growth | Preallocated 128 MiB |
| --- | ---: | ---: |
| Payload | 128 MiB | 128 MiB |
| Native block capacity | 143 MiB | 128 MiB |
| Load, observed | 13.1–13.5 ms | 12.4–12.7 ms |
| Close, observed | 4.5–4.9 ms | 3.6–4.8 ms |
| Private commit before | 33.8 MiB | 33.8 MiB |
| Private commit with region | 177.1 MiB | 162.0 MiB |
| Private commit after close | 33.8 MiB | 33.8 MiB |

The managed comparison's private commit stayed near 147.8 MiB after
`HashMap.clear()` plus `gc_collect()` under default heap settings, because
free managed heap pages remained committed. Its clearing time is not an
equivalent comparison to releasing OS pages: the region's `close()` performs
that release. Loading from a file uses direct reads into the region; the
benchmark above measures `addBytes` copies from one managed source buffer.

One self-hosted-compiler run of the same benchmark produced 13.0 ms load and
4.4 ms close with automatic growth, and 12.7 ms load and 4.4 ms close with
preallocation. Private commit returned to its pre-region value in both runs.

## Limitations

The implementation does not allocate general MiniLang object graphs in a
space. `Blob.toBytes()` copies into the managed heap, and native GPU/audio
handles are outside the space. The MinUX physical read-only path is not yet
implemented. No MinUX runtime execution was included in this evaluation.
