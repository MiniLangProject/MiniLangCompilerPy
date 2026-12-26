# Compiler parity and self-hosting

## 1.3.49 release verification - 26 December 2026

The Windows language-extensions fixture exposed a deterministic data-layout
mismatch in 1.3.48. The Python compiler allocated the executable callback TLS
slot while emitting entry code, before module initialization guards. The
self-hosted compiler had already reserved the guards while planning the entry
object. The two 607,744-byte PE images differed at 20 code bytes and eight data
bytes. Both images passed the fixture's runtime checks.

Both compilers now reserve the TLS slot during program planning. The fixture
passes on Windows with the reference compiler and both native pipelines. The
resulting 607,744-byte PE images share SHA-256
`5f635e62c37fa39662cc90c8a64da0abe7fea594cdd06d3807739710cbd6df6d`.
The code-generation context parity checker includes this source on Windows
and Linux so later changes exercise the same initialization ordering.

## 1.3.37 release verification - 20 December 2026

1.3.37 adds built-in packing for Linux x64 shared objects. Both compilers pack
the same `--emit library --target linux-x64` fixture to byte-identical images
(721.030 to 289.590 bytes), each host restores the packed file to the original
bytes, and a consumer program loads the packed library from `LD_LIBRARY_PATH`
and prints the same result as with the unpacked library. A corrupted payload is
rejected before any exported code runs. The shared-object support shares the
stub generator, the LZ4 encoder and the footer format with executable packing,
so the existing PE/ELF parity corpus remains byte-identical. Both compilers
report `MiniLang Compiler 1.3.37`.


## 1.3.36 release verification - 18 December 2026

1.3.36 fixes library metadata decoding. A library that exports functions using
the `std.bytes` float accessors can be imported by another library or program
again; binary struct field types stay fixed-width instead of being rewritten to
`__ml_native_number`. The Python unified suite adds the
`library imports keep binary struct field layouts` regression, and the existing
`std library consumer keeps a unique native copy ABI` gate still passes.

The parity corpus is unchanged: the same thirteen programs still build to
byte-identical images on both backends because the fix only touches library
metadata decoding. Both compilers report `MiniLang Compiler 1.3.36`.


## 1.3.35 release verification - 18 December 2026

1.3.35 collects the fixes that followed the 1.3.34 package: the Linux x64 double
formatter, the 1.3.34 library-ABI regression in the Windows `RtlMoveMemory`
bindings, the self-hosted `async` dead-function-pruning abort, and the last
backend differences that kept `async` programs from matching. The parity corpus
grew to thirteen programs:

| Program | Bytes |
| --- | ---: |
| `tests/language_suite.ml` | 1,407,488 |
| `tests/codegen_optimizations.ml` | 463,360 |
| `tests/crypto_modern.ml` | 2,356,736 |
| `tests/binary_memory_space.ml` | 2,237,952 |
| `tests/compression_codecs.ml` | 531,968 |
| `tests/array_equality.ml` | 246,784 |
| `tests/checksum_runtime.ml` | 193,536 |
| `tests/json_runtime.ml` | 2,682,880 |
| `tests/bytes_64bit.ml` | 2,477,056 |
| `tests/crypto_stream.ml` | 886,272 |
| `tests/crypto_keys.ml` | 2,133,504 |
| `tests/language_async_variadic.ml` | 492,032 |
| `tests/linear_algebra.ml2` | 1,939,456 |

All thirteen images matched byte for byte:

| Program | SHA-256 |
| --- | --- |
| `tests/language_suite.ml` | `d0bc42ae3926f3264f626823d6b200bf6add6474ec6ff4d462badc9cd5150547` |
| `tests/codegen_optimizations.ml` | `4c7b4bcadc736ce97baa425b57ec43834f787abb899634d425dac8a222bbe2e5` |
| `tests/crypto_modern.ml` | `acf65d9cfe1835db8739d58a700e2661d65c99fc613e81a028a8e5867a38023a` |
| `tests/binary_memory_space.ml` | `95a83b0d3aa796e82641e37e5940fa40a70af2321516308d34221301014eae18` |
| `tests/compression_codecs.ml` | `48e601299fbc8391247a472b748c0472004d1769f0feecd8012e500d85a9a9db` |
| `tests/array_equality.ml` | `be33c9e594654624ad73aa2a55dc7e3fda9b023c692a19737d44bec6d50dd3a2` |
| `tests/checksum_runtime.ml` | `e013a80b0917e4627b4b57370cc343da05dc2184a1bc6f3508e551fd59ef24f4` |
| `tests/json_runtime.ml` | `94d689efcd5be32ee097088f24eee15e07f9baad5c96a62c7cea227e3f835e16` |
| `tests/bytes_64bit.ml` | `1bb192ca5409d6c59621090d63bea1f395f090c784a806eac5a20f832a4aeaef` |
| `tests/crypto_stream.ml` | `218002ce009f7b91537387b37fbf367008fabbd40e29031e5b5002e3ac8e66b1` |
| `tests/crypto_keys.ml` | `456f496b98965e2351d4fc8f54ed7715648017dcd690368f4a6dfa30df8679f8` |
| `tests/language_async_variadic.ml` | `dccb99fd0a7a1fb2a3c926af2376e5ee2c3019af71217f4792771096fcc87d77` |
| `tests/linear_algebra.ml2` | `08a9637ddefd2c8fabe5ae1cb4cb61649705a366c63c44e0c01fc59bd8d20486` |

The Python reference suite reports 298 passes and the same six failures as
1.3.34. The native harness reports 196 passes and three failures
(`proven_check_elision`, `numeric_typeflow_boxing`,
`language_packed_array`); `language_extensions`,
`language_performance_features` and `language_async_variadic` now pass.

The remaining backend differences were internal:

- rewritten nodes (member-call dispatch, `synchronized` acquire/release and
  `defer` captures) carry a source position but no precomputed line, so the
  Python backend derives the callsite line from the position exactly like the
  self-hosted backend;
- `async` scaffolding (wrapper, entry, forwarding arguments and submit call)
  keeps the `__ml_generated__` identity in both front ends, so neither emits
  callsite-line stores for it and the debug metadata no longer stores a
  synthetic absolute path;
- `'<receiver>' has no function '<name>'` names the receiver instead of
  repeating the method name.

Programs that import `std.concurrent.thread_pool`, including
`tests/language_async_variadic.ml`, therefore build to identical images again.

The Linux formatter fix is covered by the 9,103-case corpus recorded on
Windows: the runtime `_gcvt` reproduces every result on `linux-x64`, and the
float and NaN probes build to identical ELF images in both backends.
`tests/std_library_abi.ml2` (library mode, Windows DLL and Linux shared
object) plus the 81-package library emit audit fail if a Windows
`RtlMoveMemory` binding is declared as `returns ptr` again.

`std/**/*.ml` is byte-identical in both repositories (85 files, zero
differences), including the reviewed linear-algebra additions.
`docs/api/` is unchanged from 1.3.34; the local MiniDoc is 0.4.7 while the
published reference came from 0.5.0.


## 1.3.34 release verification - 18 December 2026

Both compilers implement the 1.3.34 standard-library additions: 64-bit word and
IEEE-754 access in `std.bytes`, native memory copies in `std.memory`, the new
`std.json`, child-process capture in `std.process`, IPv6 parsing plus readiness
polling in `std.net`, AES-CTR, ChaCha20-Poly1305, Ed25519 key generation and
signing, and RSA key generation with PKCS#1 v1.5/PSS signing. The parity corpus
now contains eleven programs:

| Program | Bytes |
| --- | ---: |
| `tests/language_suite.ml` | 1,407,488 |
| `tests/codegen_optimizations.ml` | 463,360 |
| `tests/crypto_modern.ml` | 2,356,736 |
| `tests/binary_memory_space.ml` | 2,237,952 |
| `tests/compression_codecs.ml` | 531,968 |
| `tests/array_equality.ml` | 246,784 |
| `tests/checksum_runtime.ml` | 193,536 |
| `tests/json_runtime.ml` | 2,682,880 |
| `tests/bytes_64bit.ml` | 2,474,496 |
| `tests/crypto_stream.ml` | 886,272 |
| `tests/crypto_keys.ml` | 2,133,504 |

All eleven images matched byte for byte. The native harness reports 193 passes
plus the same six failures that already exist in 1.3.33
(`proven_check_elision`, `numeric_typeflow_boxing`, `language_packed_array`,
`language_extensions`, `language_performance_features`,
`language_async_variadic`); the 1.3.33 baseline reports 187 passes with those
six failures, and the six new fixtures account for the increase. The Python
reference suite reports 297 passes plus the same six failures (1.3.33 baseline:
291 passes, six failures).

`std/**/*.ml` is byte-identical in both repositories (82 files, zero
differences). Strict MiniDoc 0.5.0 validation reports no warnings for the
compiler profile (67 files, 4260 symbols). The standard-library profile reports
16 warnings, all of them class methods with a visibility modifier in
`std/reflect/_native_image.ml` and `std/reflect/shared.ml`: MiniDoc 0.5.0 does
not associate a comment block with `private` or `synchronized` methods, which a
minimal five-line class reproduces. The regenerated API reference under
`docs/api/` is identical in both repositories (537 files).

The crypto vectors stay unchanged: Ed25519 RFC 8032 vectors 1-3, the NIST
SP 800-38A F.5.1/F.5.3/F.5.5 AES-CTR blocks, RFC 8439 ChaCha20-Poly1305 section
2.8.2 and the RSA PKCS#1 v1.5 reference key all reproduce bit-exactly.


## 1.3.6 release verification — 14 November 2026

The [OOP dispatch evaluation](docs/reports/OOP_DISPATCH_2026-11-14.md)
covers checked direct calls, argument preservation and runtime measurements.
The [release matrix](docs/reports/release-1.3.6-version-matrix.json) records
the final compiler images and their source fingerprints.

Windows Python bootstrap and native MLO self-build are byte-identical
(63,625,216 bytes):

    SHA-256: d12b9dacc63a2affc9e4fb6a4bef61af16022789659531e0c048e2e2e4a9380b

Linux Python bootstrap, Windows-host crossbuild and Linux-native MLO self-build
are byte-identical (63,647,824 bytes):

    SHA-256: 8b1abb5375e315e49fd5e1bdb292e1293930106e334194806f76229e2b33fd64

Both version flags and `MINILANG_VERSION` report 1.3.6. The 228 Python
integration checks pass; 45 unit tests pass with one optional skip.
The native harness passes 144/144 tests with 382 additional successful steps;
the final OOP matrix contains 144 byte-identical images. Results are recorded
in the release matrix.

## 1.3.5 release verification — 13 November 2026

The [type-query optimization and repairs](docs/reports/TYPEOF_FOLDING_2026-11-13.md)
retain the 1.3.4 loop fix and add inline-error and namespace-shadowing regressions.
See the [release matrix](docs/reports/release-1.3.5-version-matrix.json).

Windows Python bootstrap, native MLO stage 2, monolithic stage 3 and Linux-host
crossbuild are byte-identical (63,586,816 bytes):

    SHA-256: 99d76b807a91d2b15fff2a564174dd7a43bbf475c04283d89e42bee304997f31

Linux Python bootstrap, Windows-host crossbuild and Linux-native selfbuild
are byte-identical (63,609,040 bytes):

    SHA-256: d58bf7cf2a6f5f50be062aaf45f54f768967744fa151e215b9774de518cf6539

Both version flags and MINILANG_VERSION report 1.3.5. Passed: 227 Python
integration checks, 45 unit tests (one optional NASM skip), 143 native harness
tests, 257 outer steps, 156 focused images, 132 OOP images and 192 incremental
checks. All 53 std sources and 351 generated std documents agree. MiniDoc
reports no warnings. Final Python rebootstrap checks reproduce both hashes.

## 1.3.4 release verification — 13 November 2026

The [conditional-loop repair and evaluation](docs/reports/LOOP_PARITY_2026-11-13.md)
restores the byte-parity failure introduced in the post-1.3.3 use-count gate.
The [release matrix](docs/reports/release-1.3.4-version-matrix.json) records
seven full compiler builds and the regression evidence.

Windows Python bootstrap, native MLO stage 2, monolithic stage 3 and
Linux-host crossbuild are byte-identical (65,873,408 bytes):

    SHA-256: f531d4aee1d2361ee45e92f016f6ed016dc39567969c847f680980b96bc2b9d0

Linux Python bootstrap, Windows-host crossbuild and Linux-native selfbuild
are byte-identical (65,890,480 bytes):

    SHA-256: c28bceee3c5d8d5730c133d7d0ab789848e7dd975cf20d88285e12d464b775c1

Both version flags and MINILANG_VERSION report 1.3.4. Validation passed:
222 Python integration tests, 45 unit tests (one optional NASM skip),
138 native harness tests, 249 outer steps, 84 focused runtime/parity images,
132 OOP images and 192 incremental checks. All 53 std sources and 351
generated std documentation files agree. MiniDoc produced no warnings.

## 1.3.3 release verification — 9 November 2026

Both compilers include the measured November allocation and generated-code
optimizations. The [release matrix](docs/reports/release-1.3.3-version-matrix.json)
records the version-stamped builds and checks; performance measurements remain
in the linked [evaluation](docs/reports/COMPILER_OPTIMIZATIONS_2026-11-06.md).

Windows Python bootstrap, native MLO stage 2, monolithic stage 3 and
Linux-host crossbuild are byte-identical (65,892,864 bytes):

    SHA-256: 67bcef26e3f96dead3c4a7ed49eb582a035b245a213f20c68dc4c6c0303b3a3a

Linux Python bootstrap, Windows-host crossbuild and Linux-native selfbuild
are byte-identical (65,910,960 bytes):

    SHA-256: b9f36f2277b8bf2680fc8c92233f6af958d342c337ebcc34e7bd1d02e6e0bb65

Both CLI version flags and the conditional-compilation constant report 1.3.3.
Release checks passed: 222 Python integration tests, 45 Python unit tests
(one optional NASM comparison skipped), 138 native harness tests and 249
outer steps; 84 focused runtime/parity images, 132 OOP parity images and
192 incremental-build checks across both targets. All 53 standard-library
sources and 351 generated standard-library documentation files are identical
between repositories. Compiler and standard-library MiniDoc generation
completed without warnings.

The development hashes below remain historical and differ from the
version-stamped release images.

## Development optimization verification — 6 November 2026

The 1.3.2 development worktrees evaluated on 6 November retained byte parity
after direct operand emission, bounded string-concatenation fusion,
typed-field scalar replacement and native MLO serialization improvements.
See the [evaluation](docs/reports/COMPILER_OPTIMIZATIONS_2026-11-06.md)
and [measurement manifest](docs/reports/COMPILER_OPTIMIZATIONS_2026-11-06.json)
for exact inputs, test results, timings and limitations.

Windows Python bootstrap, native MLO stage 2, native monolithic stage 3
and Linux-host Windows crossbuild produce the same 65,892,864-byte image:

    SHA-256: acd5f0144d82c37db1a695bdea37a9e02d13239423dbc0b17c74fbd3c293482b

Linux Python bootstrap, Windows-host Linux crossbuild and Linux-native
self-build produce the same 65,910,960-byte image:

    SHA-256: 91e639476492811ac62d7458167b0ecbf31fbe29f6e3d492a6ab0bb546d4ac9b

Validation includes 132 OOP parity images, 48 focused runtime/parity images,
192 incremental-build checks across both targets, and matching bytes in all
53 standard-library sources. These hashes describe development artifacts,
not replacement release downloads; historical release checksums below remain
unchanged.

## 1.2.24 incremental-build verification — 29 October 2026

Both compilers now cache native function fragments after source edits while
preserving the canonical clean-build instruction stream. The native compiler
supports this in monolithic and MLO modes on Windows and Linux. See the
[incremental guide](docs/INCREMENTAL_BUILDS.md) for invalidation rules and the
[release verification](docs/reports/release-1.2.24-version-matrix.json) for the
release-stamped compiler hashes and checked configurations.

The three full Windows builds (Python bootstrap, native MLO stage 2 and native
monolithic stage 3) are byte-identical. The three full Linux builds (Python
bootstrap, Linux-native monolithic selfbuild and Windows-native MLO crossbuild)
also match. Twelve version/runtime programs have six-way byte parity per
target and verify `MINILANG_VERSION = "1.2.24"`; all three compiler hosts also
report 1.2.24 through both CLI version flags.

The [development evaluation](docs/reports/INCREMENTAL_BUILDS_2026-10-29.md)
contains the earlier cache/runtime matrix and performance measurements. Its
1.2.23 development executable hashes remain historical evidence; use the
1.2.24 release manifest or release notes for download checksums. No new
full-game performance claim is made by the release qualification.

## 1.2.23 ordered-comparison parity fix — 23 October 2026

The native compiler now matches the reference lowering of dynamic `<`, `>`,
`<=` and `>=`. The final non-numeric error block falls through to its join.
Previously it emitted a redundant jump to that immediately following label.
Although the peephole pass removed the redundant instruction, it had already
replaced the earlier void-error skip as the assembler's only forward-branch
candidate. In a `try(...)` context the earlier edge consequently remained
`E9 1D 00 00 00` instead of the reference's `EB 1D`.

The fix removes only that redundant jump. The later, superficially similar
jump in the generic comparison fallback remains necessary and is unchanged.
The bounded assembler relaxation algorithm itself is unchanged. Python code
generation for ordered comparisons is unchanged apart from an explanatory
comment.

### MiniSQL backup verification

The original mismatch was reproduced exactly on the existing MiniSQL working
tree: Python `96B20B164074A12D6275FC399B15106E480503CBD5ECF6F5D16B2DEB09BAA6B5`
versus native `8C82B1FC71F0BB30CE581EC45132F83CBA726AE4849928D55BEA77D62FED8C9E`,
with 12,479 differing byte positions. Native monolithic and MLO output already
matched one another.

After the fix, **Python, native monolithic and native MLO** builds of
`MiniSQL/src/apps/minisql_backup/main.ml` are byte-identical, all at
**24,089,600 bytes**, with SHA-256:

```text
96B20B164074A12D6275FC399B15106E480503CBD5ECF6F5D16B2DEB09BAA6B5
```

All three pass `--version` and `--m0-self-test`. MiniSQL source fingerprints
were checked before and after; no MiniSQL workaround, source or database
change was made. This is not a new full MiniSQL test-suite or throughput run.

### Regression and bootstrap coverage

- Shared `tests/ordered_comparison.ml`: 320 assertions covering all four
  operators, integer/real/mixed comparisons, both operand positions for void
  and non-numeric errors, propagation, direct `try`, call-argument `try`
  and adjacent comparisons.
- The Python/native/Windows-host/Linux-host matrix executes 15 images with
  per-target/configuration byte equality, including Windows concurrent GC.
  The old compiler fails this regression for default Windows and Linux output.
- Actual generated-code checks require the 12 suppressed error joins to use
  short jumps. Mirrored assembler tests cover 29/126/127/128-byte spans,
  adjacent joins, labels, RIP/call relocation rebasing and a 64-KiB boundary.
- Python: 179 tests pass, none failed/skipped. ML: 138 core tests and 237 outer
  checks pass. The assembler suite has 13 passing checks plus one optional
  NASM skip; all 239 shared opcode vectors remain unchanged.
- Full Windows Python bootstrap/native MLO stage 2/native monolithic stage 3
  match; Python Linux/native Linux selfbuild/Windows MLO crossbuild also match.
- MiniDoc regeneration: 40 compiler files, 3,368 symbols, zero warnings.
  Both standard-library source and generated documentation trees are unchanged
  and still byte-identical.

See the [machine-readable evidence](docs/reports/ORDERED_COMPARISON_PARITY_2026-10-23.json).
That report records the pre-version-bump development checkpoint (1.2.22).
The fix is included in 1.2.23; see the separate
[release-stamped verification](docs/reports/release-1.2.23-version-matrix.json)
for rebuilt compiler hashes and repeated checks. Existing 1.2.22 release
assets remain unchanged. No runtime performance claim is made for the fix.

### Additional release qualification finding

The full 1.2.23 release matrix exposed a separate Python-only regression in
the earlier concurrent-GC dead-function fix: copying the call-tracking hook
into the temporary diagnostic assembler retained runtime helpers referenced
only by discarded code. The native compiler already discards that temporary
helper set.

Python now retains the expression-spill hook, including the concurrent-GC
leaf-call override, without forwarding helper reachability into live code.
The CRC fixture and unused concurrent-GC function again match native bytes.
The shared concurrent-GC matrix includes the latter fixture, and an explicit
Python code-shape test checks that dead calls cannot retain the array-fill
helper across Windows/default, Windows/concurrent and Linux/default builds,
in both pipelines. Full suites and release parity are repeated after this fix.

## 1.2.21 release verification 18 October 2026

The release-stamped Windows Python bootstrap, native MLO stage 2 and native
monolithic stage 3 are byte-identical at 56,576,512 bytes:
`68BC63C79F7CE5B50B750652BAAEFDFCB808EA1BD825280B927A143D8EA0BEBE`.
Python Linux output, Windows ML MLO crossbuild and Linux-native monolithic
selfbuild match at 56,586,912 bytes:
`6C28B63B871DCEC6263CE0102B049FD67E02CDC361809796421D8EBAA87005FD`.

See the [release notes](RELEASE_NOTES_1.2.21.md) and
[release validation manifest](docs/reports/release-1.2.21-version-matrix.json)
for version, suite and packing checks. Optional packing is off by default.
The performance measurements below predate the version bump; their hashes
remain historical development artifacts, not release-package checksums.

## Development compaction and packing verification 18 October 2026

The pre-release checkpoint implements bounded branch relaxation, measured ELF
loop alignment, conservative unused native bodies, cost-gated primitive
register reuse and rooted local struct scalar replacement in both backends.

Full Windows Python/MLO/monolithic selfbuilds are byte-identical at 56,576,512
bytes; full Linux Python/cross-MLO/native-monolithic builds match at 56,586,912
bytes. Optional UPX packing also matches between backends in the checked
Windows/Linux fixture matrix, and explicit unpacking restores original bytes.

See the [evaluation and full hashes](docs/reports/CODEGEN_COMPACTION_AND_PACKING_2026-10-18.md)
and [machine-readable manifest](docs/reports/codegen-compaction-and-packing-2026-10-18.json).
Python passes 177 tests; ML passes 138 core tests and 230 outer checks.
This is verified parity within each target/configuration, not PE/ELF equality
or a proof for every program. Release 1.2.21 includes these changes; the
pre-release hashes and older checkpoints remain historical records.

## 1.2.20 release verification 11 October 2026

Release 1.2.20 includes the concurrent allocator and full-game code-generation
fixes described in the historical development checkpoints below.

The release-stamped Windows Python bootstrap, native object-pipeline stage 2
and monolithic stage 3 are byte-identical:
`3AE28058916B6931DD4B13AF49A3306E3EEC7166128FDD7EAD7AE60FDEAD6426`
(57,280,512 bytes). Python Linux output, Linux-native monolithic selfbuild
and Windows ML object-pipeline crossbuild are also byte-identical:
`D458F61655B085566FF658B0CB1A9B17C5A404A38919E36A1A48927B11B78CD9`
(57,278,800 bytes).

See the [release notes](RELEASE_NOTES_1.2.20.md) and
[release validation manifest](docs/reports/release-1.2.20-version-matrix.json)
for version checks, regression coverage and the Defender-related exclusion
in the additional default-memory matrix. A partial matrix is not a full pass.
The older hashes below identify pre-version-bump checkpoints, not the packages.

## Full Hollowkeep parity restored 11 October 2026

The current development Python and Windows ML object-pipeline compilers produce
the same **86,633,472-byte** Hollowkeep executable from frozen source and identical
flags, including the Windows GUI subsystem and concurrent GC:
`C0EC23FB3780655405B7AC9FFB85813395CE0CE5C30EC4C534E49C83C0200499`.

Windows Python bootstrap and Windows ML object selfbuild match:
`90BDC48EA2F2980492093F3152C8EEE06D3A2A56D537707D4A29A37504D59C94`
(57,280,512 bytes). Windows ML Linux crossbuild and Linux-native monolithic
selfbuild match:
`033353EE91DBB595614B26645CE1DFE0D6081F0E020951976C93B0DFE8266437`
(57,278,800 bytes).

Python passes 175 tests; ML passes 136 core tests and 220 outer checks. The new
context/GUI matrix covers 60 images across three hosts and both pipeline flags.
The concurrent-GC matrix covers another 180 images without exclusions, and all
140 repeated stress runs pass. Five unroll-model and four native GC-helper tests
pass too. This is exact equality within each target/configuration, not PE/ELF
equality or a blanket proof for every source program.

See the [fixes and native memory evaluation](docs/reports/HOLLOWKEEP_PARITY_AND_NATIVE_MEMORY_2026-10-11.md).
These are unreleased development artifacts still reporting 1.2.19.

## Concurrent fragmentation follow-up 11 October 2026

Unreleased size classes and partial TLAB refills are implemented in both
backends. Windows Python bootstrap and ML object-pipeline selfbuild match
`C3335D4A31606697BC5034D0B3072B3441D5BB0A9A0434D575C9A4F3311E3C79`
(57,180,672 bytes). Windows ML Linux output and Linux-native monolithic
selfbuild match
`4871EC23116942F9414208411E4DE9805B3B4FB20B895BCB6B1F72E3B28096B3`
(57,180,480 bytes).

The complete concurrent matrix passes with 180 images across three hosts and
both pipeline modes, without exclusions. Eight default-collector before/after
pairs remain byte-identical. Python: 171 passes. ML: 136 core tests and 212
outer checks. Native helper tests and 140 repeated stress executions also pass.
Both compilers' Hollowkeep builds finish a full ten-minute fixture with zero
warm committed-heap growth.

At this earlier allocator checkpoint, full-game byte parity was not established:
frozen-source Hollowkeep builds differed already in the pre-bin comparison.
The later code-generation fixes above resolve that finding. The original
allocator measurements remain in the
[fragmentation report and measurements](docs/reports/CONCURRENT_GC_FRAGMENTATION_2026-10-11.md).

## Concurrent free-range reuse development check (10 October 2026)

The Windows Python bootstrap and native ML selfbuild are byte-identical:
`11A428DBFB817FC81E166D2605261DFDE910EB8F7C191171E667302C5E7843B1`
(56,737,792 bytes). The Python Linux crossbuild and Linux-native ML selfbuild
also match:
`D08D0A8C7DC7B6936D6C5FEFD0970BF15B8EDF9E1D170650D0F8C59D973C9206`
(56,742,160 bytes). These are unreleased development artifacts, not the
published 1.2.19 packages; their version string has not been bumped.

The completed portion of the memory/concurrent matrix covers 342 images across
three hosts and both pipelines, matching within each target/configuration.
Twelve additional qualified-type/global-member images execute and match too.
The full matrix is **not** a complete pass: Windows Defender blocked generated
fixtures; exclusions are explicit in the logs. Eight unchanged-default fixture
pairs also match the pre-fix release byte-for-byte on Windows and Linux.
See the [fix, measurements and validation limits](docs/reports/CONCURRENT_GC_REUSE_2026-10-10.md).

## 1.2.18 release verification 6 October 2026

The release-stamped Windows Python bootstrap, native stage 2 and stage 3 match:
`D2C03E5C02BFC5F455FE1078EDBCD6FD7A34A4C3130E6D4F1E570749719B30AA`
(55,379,968 bytes). Python Linux output, Windows ML crossbuild and Linux-native
selfbuild match:
`730F85B06CA42833B0C15560256607E97AC3D0BDE950273836C3357B47EB2F38`
(55,382,096 bytes).

Both version flags and compile-time `MINILANG_VERSION` report 1.2.18 on all
three hosts. The release-stamped 228-image memory matrix matches per target,
fixture and option set across three hosts and both pipeline modes. Version
and runtime fixtures execute on Windows and Linux with six-way byte parity.
Native `cstr` return code generation now matches too; the historical exception
below no longer applies to 1.2.18.

The full suites pass: Python 166 cases; ML 136 core cases plus outer checks.
All 53 std modules and 351 generated std reference files are byte-identical.
See [release notes](RELEASE_NOTES_1.2.18.md),
[version and self-host hashes](docs/reports/release-1.2.18-version-matrix.json)
and [memory hashes](docs/reports/release-1.2.18-memory-parity.json).

The following development checkpoints retain their original pre-version-bump
hashes and measurements; they are not the published 1.2.18 artifact hashes.


## Memory follow-up verification 6 October 2026

The current Windows Python bootstrap and ML selfbuild are byte-identical:
`F37B7EDCE0A3D379C9119A056A9D0E433E11FAEA01578A3E4AB186CDE735FF5F`
(55,379,968 bytes). Python Linux output, Windows-ML crossbuild and Linux-native
selfbuild are also byte-identical:
`2C5995975E261CF8F879086A9D7DF8EA470430CB5C09DBD1F4702A7F01F844A2`
(55,382,096 bytes).

The expanded matrix covers 228 images: 19 fixture/option combinations, two
targets, three compiler hosts and two CLI pipeline modes. Each six-image group
matches exactly. This includes concurrent native cstr returns, so the historical
cstr emitter exception below is resolved for the current development sources.
The native ML compiler exercises distinct monolithic/MLO backends; Python accepts
the object flag for CLI parity but emits its monolithic image.

Python passes 166 full-suite cases; ML passes 136 core cases and the complete
outer integration runner. Both target/pipeline memory matrices, all three host
CLI contracts, 146 stress executions and 24 benchmark-image comparisons pass.
All 53 std sources and 351 generated std reference files still match.

These remain **unreleased development artifacts**, reporting 1.2.17.
See the [follow-up evaluation and audit](docs/reports/MEMORY_FOLLOWUP_2026-10-06.md).

## Memory-lifecycle development verification (6 October 2026)

The final Python bootstrap and Windows native selfbuild match byte-for-byte:
`C04EC7312CE8A9B3877F15590AB02263F6877D1A276AF8526C8488769F790E16`
(55,367,168 bytes). The Python Linux bootstrap, Windows-ML crossbuild and
Linux-native selfbuild also match:
`EB8A70566220F3E72B28B4B6C4DC41BFBE34CBFBAAA51CA8FEE64D3A9B6C4920`
(55,365,616 bytes).

The expanded 192-image memory matrix is byte-identical per target/configuration
across three compiler hosts and both pipelines. Windows/Linux execution,
expected reserve-exhaustion failures, full suites (Python 164; ML 136 core
cases plus outer checks), and all ten benchmark-image comparisons pass.
All 53 std modules and 351 generated std reference files remain identical.

These are **unreleased development artifacts**, still reporting 1.2.17.
Published 1.2.17 hashes below are unchanged. The native `cstr` return exception
is unchanged. See the [audit/evaluation](docs/reports/MEMORY_LIFECYCLE_2026-10-06.md)
for ownership invariants, test scope, raw results and measured trade-offs.


## 1.2.17 release verification (4 October 2026)

Windows Python bootstrap and native selfbuild are byte-identical:
`0895874C84BBFFFDB060B784B99030903C663281D81F06D69EA5059941C78EAB`
(55,015,936 bytes). Python and Windows ML emit the same Linux compiler:
`69131667618014713A6D7107A92298F8196FE72169FAD2BB17BD600817CA84C8`
(55,017,456 bytes).

The 24-image random regression matrix executes successfully and matches per
target/fixture across Python, Windows ML and Linux ML with both pipeline
options. Coverage includes automatic secure seeding, deterministic vectors,
zero-state rejection, injected entropy failures and independent per-thread
state. The Linux deterministic-only fixture does not load OpenSSL.
Version/runtime fixtures pass with six-way per-target byte parity, and both
CLI flags and compile-time `MINILANG_VERSION` report 1.2.17.

Python passes 159/159 full-suite cases; ML passes 136/136 core cases and outer
checks. All 53 standard-library modules and their generated references match.
A full Linux-native compiler selfbuild was not repeated for this release;
the release-stamped Linux compiler passed the fixture matrices.
The native `cstr` return exception remains unchanged.

See [1.2.17 release notes](RELEASE_NOTES_1.2.17.md),
[random parity hashes](docs/reports/release-1.2.17-random-parity.json) and
[version/runtime hashes](docs/reports/release-1.2.17-version-matrix.json).

## 1.2.16 release verification (3 October 2026)

The release-stamped Windows Python bootstrap and native selfbuild share SHA-256
`0BB6AF2112F74DFF0E4EEC0584434B2174F5ACA45C852018875F711A891C959A`
(55,015,936 bytes). Python and Windows ML produce the same Linux compiler:
`986044376AD1BC6E625E5424607C876C5471991045A3E616D27672EED4BFE1C5`
(55,017,456 bytes).

The 96-image memory fixture matrix and version/runtime fixtures match per
target/configuration across Python, Windows ML and Linux ML hosts with both
pipeline options. Runtime checks pass on Windows and Linux/WSL. Both CLI
version flags and compile-time `MINILANG_VERSION` report 1.2.16. All 53
standard-library modules match. Python passes 158/158 full-suite cases; ML
passes 136/136 core cases and its outer checks. Structural checks pass.
The full Linux-native selfbuild below predates the version-only stamp and was
not repeated afterward; the release-stamped Linux compiler passed the fixture
checks. The native `cstr` return exception remains unchanged.

See [1.2.16 release notes](RELEASE_NOTES_1.2.16.md) for release checksums and
validation, and the [memory evaluation](docs/reports/MEMORY_MANAGEMENT_2026-10-03.md)
for pre-stamp benchmarks and their performance/memory trade-offs.

## Memory-runtime development verification (3 October 2026)

Both backends implement the same memory-runtime changes. Windows and Linux
native selfbuilds match their Python bootstrap when built with identical heap
options. The dedicated memory fixture matrix checks both pipelines and all
three compiler hosts. The 53 standard-library modules remain byte-identical.
Exact hashes, test scope and measured trade-offs are recorded in the
[memory-management evaluation](docs/reports/MEMORY_MANAGEMENT_2026-10-03.md).
These are pre-version-stamp development artifacts; the 1.2.16 release-stamped
checksums are listed above. The native `cstr` return exception is unchanged.

## 1.2.15 release verification (2 October 2026)

The release-stamped Windows Python bootstrap and native selfbuild share SHA-256
`4357346D79C3C3D9E3A2D8FB20CAE974C5B94D0A66830B95762B15EBC65AFBBA`
(54,494,720 bytes). Python and Windows ML produce the same Linux compiler:
`D0C73E7CD0CC83BCBB195F2D10E5FD4EAB271F6562452CFD7ADC36A6A9DF42B4`
(54,497,120 bytes).

The release version/runtime fixtures execute on their respective target and
match across Python, Windows ML and Linux ML hosts with both pipeline options
(six-way parity per target). Both CLI version flags and compile-time
`MINILANG_VERSION` report 1.2.15. All 53 standard-library modules match.
Python's full suite passes 156/156 cases; the self-hosted suite passes 136/136
core cases and its outer checks. Structural codegen checks pass in both.
A full Linux-native compiler selfbuild was not repeated in this round.
The native `cstr` return exception described below remains unchanged.

See [1.2.15 release notes](RELEASE_NOTES_1.2.15.md) and the
[bounded-codegen evaluation](docs/reports/BOUNDED_CODEGEN_2026-10-02.md)
for changes, pre-stamp performance measurements and trade-offs.

## 2 October 2026 development verification

The bounded-codegen development changes have byte-identical Windows Python
bootstrap/native-selfbuild images and matching Linux cross-builds. Expanded
runtime fixtures also match across Python, Windows ML and Linux ML, including
ML's normal and object pipelines. A full Linux-native compiler selfbuild was
not repeated in this round. Exact hashes, scope, regressions and measurements:
[bounded-codegen evaluation](docs/reports/BOUNDED_CODEGEN_2026-10-02.md).
Published 1.2.14 release artifacts/checksums below are unchanged.

## 1.2.14 release and local-codegen verification

The release-stamped Windows Python bootstrap and native selfbuild share SHA-256
`058924B6ABFF723908CF89F5659898D37E3C1A880E68623A6412B27727757158`
(64,587,264 bytes). Python and Windows ML produce the same Linux compiler:
`28236D138EEAA9BA79BE3B1C9593CA939927189582DC96201B71EEA19F4E77D1`
(64,589,648 bytes). The release Linux compiler passes version/runtime fixtures,
with six-way per-target parity across all three compiler hosts and both pipelines.
The full Linux-native selfbuild below predates the version-only stamp; it was
not repeated afterward. See [1.2.14 release notes](RELEASE_NOTES_1.2.14.md).

The development changes after 1.2.13 retain byte-identical output for the
expanded runtime regression fixture across Python, native ML and ML object
pipelines on Windows and Linux. Python-bootstrap and selfbuilt compiler
images are also identical on each target, including a full Linux-native
selfbuild. Exact hashes, test coverage, performance
measurements and the scope of these checks are recorded in the
[30 September local-codegen report](docs/reports/LOCAL_CODEGEN_OPTIMIZATIONS_2026-09-30.md).
The native `cstr` return exception below is unchanged.

## Released baseline

Verified through 30 September 2026 against the matching 1.2.13 revisions of:

- `MiniLangCompilerPy`, the Python bootstrap/reference compiler; and
- `MiniLangCompilerML`, the compiler implemented in MiniLang.

## Compatibility result

There are two compatibility claims:

Scope note retained from 1.2.8: native `cstr` return conversion is behaviorally tested in
both compilers, but its emitter sequences differ (helper calls in Python versus
an inline scan/copy in MiniLang). Programs using this path are an exception to
the byte-identity claim below. MiniGui Windows CLI/generator parity is tested;
Linux FFI correctness does not imply byte-identical Linux GUI executables.

1. **Target-output parity:** for the same sources, include-root order and
   compiler options, the Python compiler and the normal self-hosted path emit
   byte-identical Windows x64 PE or Linux x64 ELF files. The self-hosted `.mlo`
   path adds the same guarantee for Windows PE and Linux ELF.
2. **Compiler-image layout contract:** compiler sources use the same canonical
   entry/function/support and section layout as every other target. Historical
   full fixed-point measurements are listed separately from current automated
   and MiniQuake target-output measurements.

Python accepts `--object-pipeline` for project/CLI parity and emits its
equivalent monolithic image. The self-hosted compiler streams canonical `.mlo`
sections, labels and relocations into either PE or ELF. Dynamic-import order is
encoded explicitly, so Linux object builds retain the monolithic image's exact
bytes.

## 30 September 2026 runtime optimization verification

Release 1.2.13 specializes proven power-of-two integer floor division and
avoids redundant immutable-string copies. Repetition uses prefix doubling or
native byte fill. Large-integer scalar-array classification now matches across
the two backends without changing later GC promotion.

The runtime regression and benchmark images are byte-identical across Python
and MiniLang for each target; the regression also matches normal and MLO builds.
Coverage includes signed-61-bit limits, wrapped divisors, UTF-8/NUL data,
validation/error behavior, scalar/SIMD dispatch, GC and thread result lifetime.
The unchanged standard libraries contain 53 byte-identical modules.

See the [measurement report](docs/reports/RUNTIME_CODEGEN_REVIEW_2026-09-30.md)
for the pre-release evaluation and [1.2.13 release notes](RELEASE_NOTES_1.2.13.md)
for the versioned rebuilds, test results and compiler-image hashes.

## 28 September 2026 expression-inference verification

Release 1.2.12 removes repeated recursive unary/binary type inference when
operator overloads are present. The HollowKeep menu executable is byte-identical
before and after the fix; its isolated build falls from 73.969 s to 14.313 s.
The new mixed-concatenation regression passes on both targets, with matching
Python/ML and monolithic/object-option output. The 53 std modules remain
byte-identical between repositories.

The versioned Python suite passes 153/153. The self-hosted suite passes its
136/136 embedded tests plus its outer platform, CLI and pipeline checks.
Native Linux host regressions and extracted-package smoke tests also pass.
Both version flags and the compile-time constant report 1.2.12.

Python bootstrap and native self-hosted rebuilds produce identical images:

| Host/compiler image | Bytes | SHA-256 |
| --- | ---: | --- |
| Windows x64 | 65,327,616 | `DAF2419DECC054DF1DA04B86212C138670458CB93273BD6467C47CAD73329AEB` |
| Linux x64 | 65,335,104 | `58328CD3EAD5905A9AA95CBDB974F8E9D824455C6C0916381C5A68BFC1E96695` |

See the [HollowKeep measurement report](docs/reports/HOLLOWKEEP_STRING_CONCAT_FIX_2026-09-28.md)
for the pre-release A/B methodology and the [1.2.12 release notes](RELEASE_NOTES_1.2.12.md)
for the 1.2.12 compiler artifacts. Historical hashes below remain tied to their
original versions.

## 25 September 2026 native-media verification

Both compiler repositories now contain the same 53-module standard library and
the same version-1 native media bridge sources. `std.audio` adds typed WAV, MP3
and Standard MIDI File playback next to `std.video`. Windows uses Media
Foundation for WAV/MP3/video and WinMM for MIDI; Linux dynamically loads
GStreamer 1.x. The bridge builds cleanly with MSVC `/W4` and GCC
`-Wall -Wextra -Werror`.

The dedicated playback regressions validate option and URI policy, metadata,
stream discovery, pause, seek, resume, looping, end-of-stream, state, events
and idempotent cleanup. WAV, MP3, MIDI and video pass through both compilers on
both targets, including the self-hosted object pipeline. For the same source
and output path, all compiler paths produce byte-identical output:

| Program and target | Bytes | SHA-256 |
| --- | ---: | --- |
| Video, Windows x64 PE | 1,239,552 | `468BE58B8470AE3CBA758EA95526243948B1C9FF4097C34F46C037A83E9B5540` |
| Video, Linux x64 ELF | 1,308,272 | `163EE4AD5CAC23F9F90D3795C90324CFC9E430103745EE7B47ED2BCDF0A24194` |
| Audio, Windows x64 PE | 1,560,064 | `312E535332F262EB29F7E2FB79A760C834B1DE2278C56EC13F6E4E7C716EF9AE` |
| Audio, Linux x64 ELF | 1,612,288 | `847D47174C085C582AEBD9C8E65483F957F0146300A7E26727D88894D6984FFD` |

The general Python suite remains 151/151. The complete 1.2.11 self-hosted outer
suite passes in 179.570 seconds, with 136/136 tests in its embedded MiniLang
harness. Strict MiniDoc regeneration reports 53 files, 1,928 symbols and zero
warnings in each repository.

For release 1.2.11, Python bootstrap and two self-hosted Windows builds produce
one byte-identical 65,331,200-byte compiler image (SHA-256
`493965554B865B9666927551165D321D9338359CD4BFCF03AF01A344CA6B3F20`).
The native Linux build, the Windows-hosted self-hosted compiler and the Python
compiler also produce one byte-identical 65,335,104-byte Linux image (SHA-256
`3986392C43989A67C30DC70E2A3A8502E49F2BA66DB5C284C39372D24397F300`).
Measured compiler build times were 72.880 seconds for the Windows Python
bootstrap, 127.597 and 123.987 seconds for its two self-hosted rebuilds, 92
seconds for the Linux Python bootstrap, and 124 seconds for the native Linux
self-hosted rebuild.

## 20 September 2026 standard-library verification

Both compiler repositories contain the same 51 standard-library modules.
Focused Windows PE and Linux ELF executables for the compression/crypto
regressions are byte-identical between Python and self-hosted builds. The
`MLC1` compressed wire format also matches across compiler and host OS.
Raw LZ4 blocks passed upstream liblz4 interoperability tests. See the
[measurement report](docs/reports/CRYPTO_COMPRESSION_2026-09-20.md) for
correctness cases, throughput and methodology.

For release 1.2.9, the Python bootstrap and self-hosted rebuild produced one
byte-identical 65,331,200-byte Windows compiler image (SHA-256
`C1D0FD2895B5C853BA461C6BE3A67C6C2A21647D22C23DBBB22897B80A6D685E`).
The corresponding Linux images are byte-identical at 65,335,104 bytes (SHA-256
`84B474193973EC0FED41CB5711F1BDA05FEFA5C8849E3B5DC599F54E81C9C75B`).
The Python suite passes 151/151; the complete self-hosted outer suite passes
in 217.658 seconds.

## 13 September 2026 language-safety verification

The Python bootstrap and two consecutive self-hosted rebuilds converge to one
byte-identical Windows compiler image. Stages 1, 2 and 3 are **65,274,880
bytes**, SHA-256
`60DB15723F1D33AFCCBAF81657E91569811C38CF54A320117857C29027700E0B`.
Observed wall times were 85.825 s, 109.334 s and 108.689 s respectively.

Focused Windows and Linux parity checks cover `div`, exact integer conversion,
safe array access, stored `void`, struct defaults, static index/member
diagnostics and iterative long string-concatenation lowering. Python and
self-hosted output is byte-identical for both targets. The Python suite passes
149/149 tests, with the newly added long-chain regression verified separately.
The complete self-hosted outer suite, including both new positive regressions
and the three expected compile failures, passes in 231.947 seconds; its embedded
MiniLang test harness passes 136/136.

Published 1.2.8 self-hosted artifacts were verified after upload:

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Windows compiler (`mlc.exe`) | 65,274,880 | `60DB15723F1D33AFCCBAF81657E91569811C38CF54A320117857C29027700E0B` |
| Linux compiler (`mlc`) | 65,244,848 | `8BF4FDDDB7D68F2B5B3613D0FA715AA69A1B7FC68E7EC392F67B319141893DB8` |
| Windows x64 ZIP | 9,666,181 | `0CA1D2C37AB0D35FE123666C9A226DB3F43B4772FA913E9BDD01B84F08046E09` |
| Linux x64 tar.gz | 9,635,572 | `A30F590339D977A3B1ECDDCD1BFAA17DDF326F707689541AC268ED4CAF077B66` |

Both archive digests match their published `.sha256` sidecars. The package
manifests identify self-hosted source revision
`6ac0bd31a8055ba21495a01ebd1a7d1a305dd2eb` and record the executable digest
shown above.

## 1.2.7 patch verification

Both compilers expose the same ECDSA P-256/SHA-256 verification API backed by
Windows CNG and OpenSSL 3. The positive and mutated-message regressions pass on
Windows and Linux. For the ECDSA fixture, the Python compiler, self-hosted
monolithic pipeline and self-hosted object pipeline emit byte-identical PE and
ELF images. The complete Python suite passes 145/145 tests and the self-hosted
ported suite passes 136/136 tests. Rebuilding the Windows self-hosted compiler
from the matching source reaches the same fixed-point SHA-256.

## 1.2.6 patch verification

The Python native C-string return emitter now reloads its length after copying.
The self-hosted emitter already preserves this length. Both implementations
compile and run the Linux FFI regression covering Unicode, empty and null string
returns. The Windows and Linux self-hosted compilers are rebuilt for 1.2.6.
MiniGui's generator parity, control interaction and cross-platform startup tests
exercise the patched integration. The 1.2.5 full-suite and fixed-point figures
below are historical; they are not measurements of the 1.2.6 images.

## 1.2.5 release verification

The release-stamped Windows compiler was rebuilt with `build.ps1` from the
matching Python bootstrap, then rebuilt twice through the native MLO pipeline.
All three stages are **66,048,000 bytes** and have SHA-256
`B07A717E2D14B11F9AD8AC868E738B1DB6EA2493D272F6D4EC70E25E1DC759FE`.
Both `-version` and `--version` print `MiniLang Compiler 1.2.5`.

Observed build times were 85.176 s (Python Stage 1), 99.844 s (native Stage 2)
and 83.706 s (native Stage 3). These are verification-run wall times with
other checks running concurrently, not controlled performance comparisons.
The build scripts use the documented 8 GiB reserve, 512 MiB initial commit,
16 MiB shrink floor and 1,536 MiB GC limit; the earlier size experiment below
retains its own pre-release image hashes.

The native Linux compiler was independently bootstrapped and self-built with
`build.sh`. Both stages are **66,023,072 bytes**, SHA-256
`A637775EB294EDD357FC9D4EC68101D6DB82ADCD327A6CA5877AE0CC7AB66680`.
Observed verification wall times were 101 s for the bootstrap and 300 s for
the Linux self-build, including the build script's smoke checks. Native Linux
regressions pass executable-mode/umask handling, case-sensitive imports,
monolithic/object identity and incremental project-cache restoration and
invalidation. Both Linux version switches report 1.2.5; Linux-hosted MLO
compilation also reproduces the same Windows and Linux version-smoke hashes
listed below.

A release smoke source asserts `MINILANG_VERSION == "1.2.5"` at compile time.
Python, self-hosted monolithic and MLO builds of that same source are identical
for each target and execute successfully:

- Windows PE: `98E2FC67B684130FEE92F07EA67C5AA55AAE58147C08BECC59F51098C8EFB9CE`.
- Linux ELF: `D36AC267C682C191881660107195855C142D639EBEF8AC9F58BF0F0AB47BCF59`.

The release-stamped Python suite passes **144/144**, and the complete ML suite
passes **136/136** internal tests plus all outer Windows, WSL/Linux, FFI, GC,
threading, assembly-listing and monolithic/MLO gates. The full ML run completed
in 203.961 s. Eight independent assembler unit tests pass; only the optional,
not-enabled NASM cross-check is skipped. The source-documentation policy and
canonical Linux runtime-blob checks pass.

Strict MiniDoc regeneration identifies revision `v1.2.5` and reports 37 files,
3,269 symbols and zero warnings. All 47 shared standard-library files and all
305 generated standard-library documentation files are identical between
repositories. The standard-library sources are unchanged, so their existing
`shared-stdlib-1.2.4` documentation revision remains intentional.

These are source-only GitHub releases. The verified native artifacts are
local build outputs and are not committed or attached as release assets.

## Compact x64 experiment before the 1.2.5 version stamp (5 September 2026)

The compact-encoding experiment intentionally changes output bytes relative to
1.2.4; it does not change the language or the external ABI. Matching current
Python and self-hosted builds still agree. The Linux embedded runtime was
refreshed together with its labels and pthread relocation offsets.

Before the release version stamp, Python-built Stage 1 and self-built Stage 2
were byte-identical:
66,048,000 bytes, SHA-256
`B4820D24D59B267F842C020C5CBD6643B930F7D31662C65FD1060F94B5EADADD`.
The corresponding same-source image built with the released compiler is
67,133,952 bytes. This is a code-size comparison, not a compiler speed claim.

The Python and self-hosted MLO builds also match for:

| Target | Bytes | SHA-256 |
| --- | ---: | --- |
| MiniDoc, Windows | 15,223,296 | `0263BF3B01345560671828855F26223C6BC23BA7D13EC9CD30E083E47C015E9A` |
| Language optimizer with long-mode support, Windows | 1,540,608 | `F1A805A58008A451A5594A508A255CED42ABF0D2F8A82AF43D4504DE8A980625` |
| Language optimizer with long-mode support, Linux | 1,691,952 | `CF974FDC58348407BA73DFAC053A559C0D53E1E9F54AC52C9FDB9F841DB0BF17` |

A newly exposed, pre-existing MLO variadic-array escape bug is fixed as part of
this work. Its escape proof now survives early function-body release; the
regression covers escaped data after the creating call returns and GC runs.
The runtime-blob checker and regression suites protect the new encodings,
flags, label barriers, relocation/page boundaries and object-output identity.
See the [measurement report](docs/reports/CODE_SIZE_2026-09-05.md) for scope,
runtime results and reproduction details.

## 1.2.4 user-defined operator fixed point

Both frontends now parse and statically resolve the same struct-owned unary and
binary operator declarations. Resolution uses exact canonical operand types,
supports overload sets and inline declarations, and reports missing or
ambiguous matches at compile time. Variable compound assignments lower through
the corresponding binary operator without changing built-in behavior.

The shared `operator_overloading.ml` regression covers every supported symbol,
all ten compound assignments, multiple signatures, typed-parameter and typed-
return flow, single left-to-right operand evaluation, and Windows/Linux runtime
execution. Python, self-hosted monolithic and self-hosted `.mlo` Windows builds
are the same 316,416-byte PE with SHA-256
`A0BD75FA9668B96ABDF9CA239C3D31517E565C7DE678E319641A457D265302E4`.
Python and self-hosted Linux builds are the same 325,488-byte ELF with SHA-256
`0B28E34C9A2CB6BEFC7AFD67403D3B509A73DD9F45C18368311A49CCE36A1B07`.

The operator analysis has a whole-program fast gate, so sources without an
operator declaration do not pay per-expression resolution costs. The 1.2.4
release-script builds completed in 81.964 seconds for the Python bootstrap,
121.389 seconds for Stage 2 with the memory probe enabled, and 139.619 seconds
for Stage 3 without the probe. All three stages converge to the same
67,050,496-byte image with SHA-256
`DE7FAF4095146D466A8D7F0C17422D3EF0375647385DB36470792FDF72960F18`.

## 1.2.3 documentation and maintainability fixed point

Verified on 2 September 2026 after the declaration-documentation audit,
self-hosted code-generation refactoring and deterministic MiniDoc regeneration.
Every compiler reports `MiniLang Compiler 1.2.3`, and the
`MINILANG_VERSION` predefined value is `"1.2.3"`.

| Compiler image | Size | SHA-256 | Build time |
| --- | ---: | --- | ---: |
| Windows Stage 1, built by Python | 66,540,544 | `C34B0FE887A3138A55D729F13259288F6F6AE1E43BDCE5316BC25B81868FAADB` | 71.297 s |
| Windows Stage 2, built by Stage 1 | 66,540,544 | `C34B0FE887A3138A55D729F13259288F6F6AE1E43BDCE5316BC25B81868FAADB` | 111.040 s |
| Windows Stage 3, built by Stage 2 | 66,540,544 | `C34B0FE887A3138A55D729F13259288F6F6AE1E43BDCE5316BC25B81868FAADB` | 95.690 s |

The three byte-identical Windows images establish the 1.2.3 fixed point across
the Python and self-hosted compilers. The Python suite passes 133/133. The
self-hosted suite completes in 200.048 seconds with its embedded MiniLang
harness at 127/127 and all outer Windows, WSL/Linux, FFI, thread, GC, MLO
determinism and monolithic/MLO identity gates passing. MiniDoc 0.4.2 builds and
passes its complete suite as both Windows PE and Linux ELF. Strict MiniDoc
generation reports zero warnings for MiniDoc, the compiler and both standard
libraries. All 46 shared standard-library sources and all 289 generated
standard-library documentation files are byte-identical between repositories.

## 1.2.2 MiniDoc-profile fixed point

Verified on 2 September 2026 after the MiniDoc-guided self-host optimization,
focused cache regressions, compiler call-profile harness and dynamic-port test
hardening. Every compiler reports `MiniLang Compiler 1.2.2`, and the
`MINILANG_VERSION` predefined value is `"1.2.2"`.

| Compiler image | Size | SHA-256 | Build time |
| --- | ---: | --- | ---: |
| Windows Stage 1, built by Python | 66,487,808 | `5C4AF305EAB1D825E6304A628FF43C9D1D1B9AE0100300B1DEBD4A4C4837E61A` | 67.534 s |
| Windows Stage 2, built by Stage 1 | 66,487,808 | `5C4AF305EAB1D825E6304A628FF43C9D1D1B9AE0100300B1DEBD4A4C4837E61A` | 87.306 s |
| Windows Stage 3, built by Stage 2 | 66,487,808 | `5C4AF305EAB1D825E6304A628FF43C9D1D1B9AE0100300B1DEBD4A4C4837E61A` | 86.117 s |
| Linux cross-build by Python | 66,461,232 | `38259A7747C8389221461984237952C4D4492F6C1C0AD3AEF31223FA57426A88` | 69.760 s |
| Linux cross-build by Windows Stage 3 | 66,461,232 | `38259A7747C8389221461984237952C4D4492F6C1C0AD3AEF31223FA57426A88` | 98.641 s |

The three byte-identical Windows images establish the 1.2.2 fixed point. The
two Linux builders also emit the exact same ELF image. That Linux compiler
reports 1.2.2, successfully compiles the Linux target smoke test natively under
WSL and the resulting program passes its argv and `copyArray` checks. The
complete acceptance suites and strict MiniDoc regeneration are recorded with
the release commit. The Python suite passes 133/133, while the self-hosted
suite completes in 207.376 seconds with its embedded MiniLang harness at
127/127 and all outer Windows, WSL/Linux, FFI, thread, GC, MLO determinism and
monolithic/MLO identity gates passing. Strict MiniDoc generation reports zero
warnings. All 46 shared standard-library sources, both MiniDoc configurations
and all 289 generated standard-library documentation files are byte-identical
between the repositories.

## 1.2.1 release fixed point and MiniDoc contract

Verified on 2 September 2026 after making `///` an explicit compile-time-only
declaration comment and documenting the shared standard library and complete
self-hosted compiler with MiniDoc 0.4.1.

| Compiler image | Size | SHA-256 | Build time |
| --- | ---: | --- | ---: |
| Windows Stage 1, built by Python | 66,457,600 | `CD9FCF06C7F9FE97F3FEA8B0F7063566BB0F1C160452620826BD79279E2BE306` | 97.293 s |
| Windows Stage 2, built by Stage 1 | 66,457,600 | `CD9FCF06C7F9FE97F3FEA8B0F7063566BB0F1C160452620826BD79279E2BE306` | 154.506 s |
| Linux Stage 1, cross-built by Python | 66,428,464 | `F56371AEC2007B3CF2E872E16A1507512300CC2894723166E470E604569A7250` | 76.458 s |

The byte-identical Windows images establish the 1.2.1 self-host fixed point.
The Linux image reports 1.2.1 and successfully builds and runs MiniDoc plus its
complete native Linux test suite. The Python compiler suite passes 133/133 and
the self-hosted inner harness passes 127/127. All 46 standard-library source
files, both MiniDoc configurations and all 289 generated standard-library
documentation files are byte-identical between the compiler repositories.
Strict MiniDoc generation reports zero warnings for the compiler and both
standard-library trees.

## Post-release ownership and cache hardening fixed point

Verified on 1 September 2026 after the compiler, comment and documentation
audit and its follow-up concurrency/FFI hardening. Thread construction now
publishes `Running` only after the native handle exists, `SetLogicalId` is
atomic with respect to `Start`, `Stop` owns the startup-publication window,
concurrent Linux joins share one native `pthread_join`, and `Close` waits for
the native epilogue after atomically claiming a handle. Per-handle waiter
references make concurrent `Join`/`Close` safe, while blocking cleanup leaves
GC participation until it re-enters managed code. Thread contexts are packed
into synchronized 64-KiB arenas. Linux FFI treats every `out` parameter,
including `out double`, as a pointer-class argument, rejects conflicting ABI
aliases and preserves the exact declared library identity. Ordinary strings
whose text equals an internal conversion sentinel remain ordinary strings.
The self-hosted Linux runtime uses named, automatically checked blob boundaries
and relocation sites. Process-wide socket initialization is serialized and an
explicit Windows UDP reuse request now overrides the ordinary exclusive-bind
default. The self-hosted object cache validates every MLO's content identity,
while build and test cleanup is restricted to invocation-owned staging trees.

| Compiler image | Size | SHA-256 | Build time |
| --- | ---: | --- | ---: |
| Windows Stage 1, built by Python | 66,393,088 | `6000AAE0787F3A9B8C93B1206AEEE07D91B5F831ED11E0609A278BBD0212F780` | 92.286 s |
| Windows Stage 2, built by Stage 1 | 66,393,088 | `6000AAE0787F3A9B8C93B1206AEEE07D91B5F831ED11E0609A278BBD0212F780` | 187.630 s |
| Windows Stage 3, built by Stage 2 | 66,393,088 | `6000AAE0787F3A9B8C93B1206AEEE07D91B5F831ED11E0609A278BBD0212F780` | 188.809 s |

The three identical images establish the Windows self-host fixed point. The
Python suite passes 132/132. The self-hosted inner harness passes 126/126 in
89.167 seconds, while the complete Windows/WSL wrapper passes every outer
Linux, FFI, GC, object-pipeline, blob-layout and relink gate in 132.080 seconds.
All 46 standard-library files are byte-identical between repositories.

The current targeted cross-compiler matrix is also byte-identical:

| Regression / target | Size | SHA-256 |
| --- | ---: | --- |
| Thread lifecycle races, Windows PE | 230,912 | `FB4C00740E4D0D182C935A53F8FCE0F2F8A031068227D44675E50307182FAAA3` |
| Thread lifecycle races, Linux ELF | 235,280 | `0C6E2F9BC502CDA56377667DCE8F5EED680578A2469A33D9067EBE2A0ACF254C` |
| Linux `out double` FFI | 87,664 | `3735604564E7F6723DE85E1D477974A67BC0C11FF9AB816254394A1B754F6876` |
| Exact Linux library spelling | 87,664 | `A91C44BE93B14FB651625989402F772377F28A7FBBA0BEA2CB1FA3F15F22A9BD` |
| Language extensions, Windows PE | 655,360 | `FC740384B74B7064803E5C657F6B0BD68D12C6F33F0442B20F57E69231FD629E` |
| Language extensions, Linux ELF | 743,984 | `94B8DC43E546F7F8F72F28C1F154D15BEB1A8E668462085E56D242948CD9BA1E` |
| Standard-library suite, Windows PE | 4,528,128 | `87B1294EA0903BC42934220C01C4F2D622A0D8AB79B65D51A6925F9C864DE2E9` |
| Standard-library suite, Linux ELF | 4,493,296 | `AFA6384DF05A2C90C47C55EDFD825EFF85BD5C8F60DFE6EDC846826BD98192DB` |

The Linux monolithic/`.mlo` smoke gate retains exact object-pipeline parity at
SHA-256 `749A3483B6B711DF6DA0B6AF932EAD090F71542684435DCB7572F272E948544B`.


## 1.2.0 release fixed point

Verified on 1 September 2026 after the release version update, reusable
assembler hardening and bounded conservative GC object scans. Every compiler
reports `MiniLang Compiler 1.2.0`.

| Compiler image | Size | SHA-256 | Build time |
| --- | ---: | --- | ---: |
| Windows Stage 1, built by Python | 65,695,232 | `13D485D2FA64B97794BB30F0E25B093BAE84BF3EECF3C8FB07C034044CDF429A` | 94.399 s |
| Windows Stage 2, built by Stage 1 | 65,695,232 | `13D485D2FA64B97794BB30F0E25B093BAE84BF3EECF3C8FB07C034044CDF429A` | 231.758 s |
| Windows Stage 3, built by Stage 2 | 65,695,232 | `13D485D2FA64B97794BB30F0E25B093BAE84BF3EECF3C8FB07C034044CDF429A` | 218.076 s |
| Linux Stage 1, cross-built by Windows Stage 3 | 65,651,952 | `55F63603A034740ECD3C2C479A8DD550EB6F2594D4BD6F27DD084BC04750E784` | 122.282 s |
| Linux Stage 2, built natively by Linux Stage 1 | 65,651,952 | `55F63603A034740ECD3C2C479A8DD550EB6F2594D4BD6F27DD084BC04750E784` | 418 s |

All three Windows images are byte-identical. The cross-built and natively
self-hosted Linux images are also byte-identical. The Linux time includes WSL2
I/O against the mounted Windows checkout and the build script's monolithic,
object-pipeline and project-manifest smoke tests; it is not a compiler-only
performance baseline.

The release regression suite additionally constructs a conservative interior
heap pointer whose payload mimics an environment with an impossible slot
count. The previous scanner crashed with an access violation; both release
backends now reject the count against the candidate block size on Windows and
Linux.

## Modern language-extension parity

The combined gradual-types, richer-calls, lambda, `match`, iterator,
interface and async acceptance fixture has exact parity across the Python,
self-hosted monolithic and self-hosted `.mlo` paths:

| Target | Size | SHA-256 |
| --- | ---: | --- |
| Windows x64 PE | 216,064 | `7B5FB76064E5C7274A7F4E647C3BFA29388D092AC267DE191CBDEC1B55036E98` |
| Linux x64 ELF | 226,880 | `7837B2A4F75307A482F1E98C57E55139229FCEADF86FE9B08553EBB7A07C3BA3` |

The object-pipeline regression also verifies that typed struct-field contracts
survive fragment-state cloning. Invalid constructor values therefore retain
runtime error 1308 instead of silently bypassing their type guard.

The complete compiler was bootstrapped again after adding these constructs.
The Python-built Stage 1 and its self-hosted Stage 2 are byte-identical:

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 64,539,136 | `CF695355E7D4213FEB3DB751FEC9B4BD5F452E2533E7E49828AA23E0CC9F6BAB` |
| Stage 2, built by Stage 1 | 64,539,136 | `CF695355E7D4213FEB3DB751FEC9B4BD5F452E2533E7E49828AA23E0CC9F6BAB` |

The self-hosted Stage 2 build completed in 189.795 seconds. Since the two
compiler images are identical, this revision reaches its deterministic fixed
point after the bootstrap stage.

## Historical compact-index fixed point

Verified on 30 August 2026 after replacing the self-hosted compiler's tagged
`FastMap` generation arrays with byte buffers and allowing deterministic maps
to reach 80% occupancy before rehashing:

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 60,690,432 | `5E2518E16AC783F90F8E72E353338629088035D35A7870A15DEA283D7C605E20` |
| Stage 2, built by Stage 1 | 60,690,432 | `5E2518E16AC783F90F8E72E353338629088035D35A7870A15DEA283D7C605E20` |
| Stage 3, built by Stage 2 | 60,690,432 | `5E2518E16AC783F90F8E72E353338629088035D35A7870A15DEA283D7C605E20` |

The controlled object-emission comparison used the same source and options:

| Self-host build | Wall time | Private peak | Working-set peak |
| --- | ---: | ---: | ---: |
| Tagged generation arrays, 70% occupancy | 107.143 s | 1,944.2 MiB | 1,904.3 MiB |
| Byte generations, 80% occupancy | 104.266 s | 1,823.9 MiB | 1,792.1 MiB |
| Change | -2.68% | -120.3 MiB (-6.19%) | -112.2 MiB (-5.89%) |

A second final Stage-3 emission completed in 102.678 seconds at the same
1,823.9 MiB private peak. Python and self-hosted builds of the Windows language
suite are also byte-identical at 1,623,040 bytes with SHA-256
`93B7FEBC4DCF15D84E3A090FE3A0057E409ABCA6B77A8FA948C35F702EC9E01B`.
The ML harness explicitly covers the byte-generation wrap, stale-slot removal,
80% density and rehash behavior.

## TLAB allocator fixed point before compact indexes

Verified on 30 August 2026 after adding O(1) right-neighbor coalescing when a
thread retires its unused TLAB tail:

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| Compiler Stage 1, built by Python | 60,690,944 | `E508C72C4131CC5341656E473AA96E93EBBABDE3B11719F774D4BF7792F8B679` |
| Compiler Stage 2, built by Stage 1 | 60,690,944 | `E508C72C4131CC5341656E473AA96E93EBBABDE3B11719F774D4BF7792F8B679` |
| Windows `tlab_shared_heap.ml`, Python/self-hosted | 123,392 | `D155B97DF4D6E5F0085E3917B858A96CBEAC757AC79C5E1F32EE236764AB99DF` |

The targeted threaded fixture completed under both generated images. The
Python and MiniLang test harnesses additionally require the new
`tlab_retire_publish_*` block, so parity covers the coalescing path rather than
only the pre-existing TLAB fast path.

## Historical Windows/Linux target fixed point

The final cross-target compiler source was bootstrapped and self-compiled on
27 August 2026. The Windows compiler image is identical from the Python stage
onward:

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 59,691,520 | `35C5B77A752E2B53F1FC76F618D05A5F27B700A77E8636566A6CDA645AC1F199` |
| Stage 2, built by Stage 1 | 59,691,520 | `35C5B77A752E2B53F1FC76F618D05A5F27B700A77E8636566A6CDA645AC1F199` |

Stage 1 and Stage 2 are byte-identical, so the compiler is already at its fixed
point: Stage 2 is the same executable, and a deterministic Stage 3 invocation
therefore emits the same bytes.
Direct Python/self-hosted comparisons also
produced identical target files:

| Target fixture | Size | SHA-256 |
| --- | ---: | --- |
| Windows PE `language_suite.ml` | 1,623,040 | `8E1571FD5077ACF0F978B493A56A900F708BD50CDBB8F01D22BB4C77A8F50E08` |
| Static Linux ELF smoke | 87,008 | `DA98B53BE2E374B6B48283EB5CDA7BD11A421DF3C6F6C30442D93B1761B3E376` |
| Dynamic Linux ELF FFI | 87,440 | `BCAAA93565F5A20D52C7AFDF058D1AD1A017E5EE22B3CE3326E9A55C223418D0` |

The ELF tests ran under WSL and cover process arguments, managed allocation,
threads/GC, `libc` integer/pointer calls and `libm` floating-point calls. The
complete suites report Python 114/114 and MiniLang 104/104, with additional
self-hosted Linux static, FFI, thread/GC and object-flag compatibility gates.

On 26 August 2026 the Linux worker runtime moved from raw `clone(2)` to pthreads.
The Python compiler and a freshly Python-bootstrapped self-hosted compiler both
emitted the same `thread_pool.ml` Linux ELF with SHA-256
`A81E1715E563E9B9C15D6740E22B6F7A26C6D1FC8C600E13178DB149239FB3AE`.
That image completed 20 consecutive thread/GC/pool runs under WSL2.

## Native Linux `.mlo` fixed point and concurrency surface

Verified on 27 August 2026, the native Linux self-build now uses the canonical
ELF `.mlo` linker rather than redirecting to a monolithic build. The linker
combines section bytes first, then streams labels into public/per-object maps
and applies relocations one object at a time. The Python-bootstrap Stage 2 and
self-hosted Stage 3 results are byte-identical:

| Compiler image | Size | SHA-256 | Build time | Max RSS |
| --- | ---: | --- | ---: | ---: |
| Linux Stage 2 | 59,684,080 | `DF4BA2E90A73FFA222733742846EC16DC2D5CB5C217C484209E6178F74520BAA` | 203.41 s | 3,303,360 KiB |
| Linux Stage 3 | 59,684,080 | `DF4BA2E90A73FFA222733742846EC16DC2D5CB5C217C484209E6178F74520BAA` | 210.48 s | 3,303,360 KiB |

Threaded `synchronized(lock)` and task/channel fixtures are byte-identical
between the self-hosted monolithic and `.mlo` ELF paths. They cover exactly-once
lock evaluation, return/error cleanup, acquire failure, tasks/futures,
cooperative queued/running cancellation, `whenAll`/`whenAny`, bounded MPMC
backpressure, close/drain/dispose behavior and valid `void` messages.

The final Python, self-hosted monolithic and self-hosted `.mlo` builds produced
one identical hash per target for every new acceptance fixture:

| Fixture | Windows SHA-256 | Linux SHA-256 |
| --- | --- | --- |
| `synchronized(lock)` | `5C3D167EE6B6962875D65325AF6F29F6EDEFCF2EB883A918169C26234DD13E11` | `04EFF0595B9EA2BC59FA9AEEBEDA8137B4449340CB50EB46A029FBDFFA7E36FC` |
| tasks, cancellation and channel | `A1FFE4C64A800F44381E6F3A602D4F6B3FFFCEFBF6B00E99D0FE4BEBD6A6901C` | `86442515EE993FDA9551D13FAACFC62ACCAA3853B02A070CEC1029BA681F7738` |
| portable platform services | `4DA34EF30ADCF18B9430B57FDDF38D97BA0A0179A1872C74B1704F50BC31F9FA` | `94DA76CF24BD6F33FB58568D36BF699961D119E88E6D4081AA86C4AA1C4FC3EE` |

The same bootstrap smoke also compiles a project whose output contains a
parent-path component. This guards Linux path canonicalization and the
self-hosted compiler's explicit array-stack truncation helper.

The repeatable concurrency benchmark is byte-identical across Python and
self-hosted `.mlo` output: Windows SHA-256
`42ABE01A4F780735B2620FC750800E3B2C53BC5CAB7AF2C8C97D4F255D0B6B39`, Linux
SHA-256 `507CDA78FD30E0426B35DC8C8437EC2D89746A6CB91428D66D271B0363F67044`.
Five fresh-process runs on the same WSL2 host measured these medians:

| Workload | Windows | Linux |
| --- | ---: | ---: |
| 10,000 tasks | 94 ms | 282 ms |
| 250,000 bounded-channel messages | 5,766 ms | 1,441 ms |
| 400,000 `synchronized(lock)` updates | 1,750 ms | 312 ms |

These are platform comparisons, not pass/fail thresholds; the benchmark checks
all counts and checksums before reporting time.

## 1.1.0 release fixed point

The release compiler was rebuilt through the complete trust chain. All stages
report `MiniLang Compiler 1.1.0`.

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 55,712,256 | `3453273F217CBD24BC38777B4AF5255AC1117C6E00DB803DFC0C94654212A8EE` |
| Stage 2, built by Stage 1 | 55,712,256 | `431C7E74BB0A200EA17BB1831D726C8CB5755DB3008A07687916375E717AD71F` |
| Stage 3, built by Stage 2 | 55,712,256 | `431C7E74BB0A200EA17BB1831D726C8CB5755DB3008A07687916375E717AD71F` |

Stage 2 and Stage 3 are byte-identical, establishing the self-hosted fixed
point. The equally sized Python bootstrap image has a different layout; it is
the bootstrap input, not the fixed-point claim.

The representative `language_suite.ml` target was then built by Python, by the
Stage 3 monolithic path and by the Stage 3 `.mlo` path. All three files ran
successfully and were byte-identical: 1,620,480 bytes, SHA-256
`6E7BF4DCA93339C95B6EB4587613918053EE827A178A4055124599978FF94C67`.

## Historical TLAB and safepoint fixed-point verification

The post-release TLAB implementation and the back-to-back GC safepoint fix were
bootstrapped and self-compiled again on 24 August 2026. The compiler image
stabilized after the first self-hosted stage:

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 56,076,800 | `FF9ABB3004E780C7B0CF0295AB5F4CA02197CA508F2C87E51F76C5B0CE222BEE` |
| Stage 2, built by Stage 1 | 56,076,288 | `4CA9E4030FAC128DCFCDD3AAB6D885C1E29F04DBC9A9DCD006D48EC96682907B` |
| Stage 3, built by Stage 2 | 56,076,288 | `4CA9E4030FAC128DCFCDD3AAB6D885C1E29F04DBC9A9DCD006D48EC96682907B` |

The parallel short-lived-allocation target built by Python and Stage 2 is
byte-identical at 170,496 bytes with SHA-256
`191A6FA983B7F9E83236E9AE970DB1174927D7D98F9AAB061AD73B9BC07DC8FB`.
Its 24-thread, 48-million-allocation workload completed 50 consecutive runs
without a timeout after the fix. The dedicated back-to-back GC regression is
also byte-identical at 112,128 bytes with SHA-256
`F2AE65320F4A92C2EA5232B04F4CE8B83BC335DDF552870FD50DEBDD38468F82`.

## Historical optimizer-audit fixed point

The comment, optimizer-safety and code-hygiene audit was bootstrapped again on
24 August 2026. The compiler stabilized at the first self-hosted stage:

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 56,525,824 | `5429DF4838EE38CE8C21D401EADF06DA3E5727063AB5F9B3375F7D788DBA5FA9` |
| Stage 2, built by Stage 1 | 56,525,312 | `BA5286D04184C3C9BD74E8EAE44BD41B7FD4AF7777810B10757CDB39969E9AE6` |
| Stage 3, built by Stage 2 | 56,525,312 | `BA5286D04184C3C9BD74E8EAE44BD41B7FD4AF7777810B10757CDB39969E9AE6` |

The representative `language_suite.ml` target built by Python, by Stage 3's
monolithic path and by its `.mlo` path is byte-identical in all three cases:
1,622,016 bytes, SHA-256
`AC1C08B988A0B8A8987F487B2DFB2D95553733D8F0A41DBB86F597D29F4F6029`.

## Historical performance-hardening fixed point

The guarded fallible-bytes specialization, 16-byte user-function alignment,
package-aware integer flow and indexed self-hosted analyses were bootstrapped
on 25 August 2026:

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Stage 1, built by Python | 56,743,936 | `5E84848F01D6147C1EE0D7BA47FE610DBF9093E05299AF2EF029B34B594B26D2` |
| Stage 2, built by Stage 1 | 56,743,936 | `E85E3A6EE515DC8605A10752DA953E0FBF92C5992CC354179CA7A471E11AFFEF` |
| Stage 3, built by Stage 2 | 56,743,936 | `E85E3A6EE515DC8605A10752DA953E0FBF92C5992CC354179CA7A471E11AFFEF` |

Stages 2 and 3 are byte-identical. Their object-pipeline self-builds completed
in 283.065 and 304.742 seconds. The optimization fixture built by Python, by
Stage 3 monolithically and through `.mlo` is byte-identical in all three cases:
466,944 bytes, SHA-256
`99C21E99AC0A2BC194B2C49858CA04798FC52B4AA097C5CFADDC0DF1BE2CF565`.
The complete suites report Python 104/104 and MiniLang 97/97.

The MiniSQL 1 GiB offline checker is also byte-identical when built by Python
and by Stage 3: 23,589,888 bytes, SHA-256
`C0A226BB6E25427A9819A5F3056919515DFB1CADD99BDA577A0F2708B9E5C8E6`.
Seven interleaved runs measured a 3,749.1 ms median for the pre-optimization
compiler and 3,764.9 ms for this revision (+0.42%, within run-to-run noise),
removing the previously observed 3.5% regression.

The broader MiniSQL recheck also removed the reported storage regression and
substantially reduced the parallel-scan regression. Seven interleaved 64 MiB
writes measured 2,891 ms with the previous
compiler and 2,844 ms here (+1.7% throughput). At 4, 8 and 16 concurrent
`SUM(id)` clients the remaining deltas were -1.3%, +0.2% and -2.3%; a longer
two-client run retained a smaller -2.5% delta. The earlier consistent 5-8%
multi-client slowdown is therefore gone, while the residual low-concurrency
variance remains visible rather than being treated as a speedup.

## Historical regression binary record

The following exact hashes record the earlier broad parity pass. The programs
remain in the automated suites; the table is retained as a reproducible
historical record rather than relabelled with unmeasured release hashes.

| Program | Size | SHA-256 |
| --- | ---: | --- |
| `language_suite.ml` | 1,611,264 | `EFAB37BAE26C94D37F86251DF06A3C9C2BA8B5EFF783C036D4103F3134FAB39A` |
| `stdlib_unit_tests.ml` | 3,762,688 | `FCD7C73C89A485D248B7CAD91903BFEFDB8036E1A88705646A914DA12058FA3E` |
| `gc_periodic_test.ml` | 161,280 | `4876C18B4E367688A26090E6EC947921E1543EB60052618E063C794DACC78E99` |
| `gc_heap_stress.ml` | 83,456 | `F466A0EE8CE26C2BD71D365C600CECBF8F00152F655323A95FB02119BE51D718` |
| `gc_box_float_safepoint.ml` | 365,056 | `EF8DFCFB90DD57D2E9778DCFE6715DA1E6A0E1CBDE240F0BB8D891C68F062A72` |
| `gc_float_call_roots.ml` | 411,648 | `F505F887117B069766A88A1311C84F516B7005F7A3662E9999BA2288121C996B` |
| `gc_nested_graph_roots.ml` | 271,872 | `F2F7C04AD3E0F907EDBB25D4E0959FA8E314DD6CD0BFD1FA17B3CFED360DF07B` |
| `gc_reference_write_roots.ml` | 132,608 | `4C1AA70AA4501458C576AA6F619BBCDD41542FDC3AE1F2A8AD5F537D4ED25355` |
| `aes128_ecb_nist_kat.ml` | 331,776 | `D257F6F7F75036384DB08F6AA22C9D9CCDCAF9CA1E7146B245A799CA2B0A08F4` |
| `winapi_extern_smoke.ml` | 64,512 | `944BA64C4D8C5A27CCE8E17ADB0E0A7683D128D13D3EEC0F08526B255AA19564` |
| `native_bytes_ptr_smoke.ml` | 84,480 | `2F2D64A74A5258B6A633A9354D8D39AC825A8030E4C350C2471E9351AD60676C` |
| `native_raw_value_smoke.ml` | 82,944 | `1615B1278569E998597F4E2C2317513E9BA9ABE368846D7FB5FAEC7F4D6AE21F` |
| `native_callback_wndproc_smoke.ml` | 86,528 | `82FC4B0ECA563535841D8ED1EA1A2446E30E18A0FB52A11A09552BBC690419E3` |
| `global_function_rebind.ml` | 69,120 | `A3D4661966A7AC7E7E57DC11FD7C1C39E7499DD8C49D1B49489F225DB72B1891` |
| `thread_features.ml` | 239,104 | `AC62897033463B3E33BACC25B77E160A76ED71EFD74B1D9499742AAC16EF93C9` |
| `threading_stdlib.ml` | 908,800 | `89AFECFE6DF68134D54B7F914DB7275A466615F3A9ED0455C1FB025D2DB12D19` |
| `extern_abi_validation_valid.ml` | 70,656 | `05387489F45AEE34BF227E4965281A93137159AB84B7C4BA09565A32920EE6D8` |
| `codegen_optimizations.ml` | 331,776 | `34478CFA76A8B1493B92B99C099F7ED0A5939589FB5CC045C0E667059B38B6AF` |
| `thread_pool.ml` | 656,896 | `294AF95CD24BDD72DFBF0258F05C9B21A8542BB097531049F4E92571B601EBE2` |
| `type_checks.ml` | 135,680 | `CABA11CACCCC9A15946172085489C50D0452AD15E2EF20F5B4EC7A8C7F8A4BCA` |
| `member_callable_direct.ml` | 72,704 | `99EB4C4FD38EBBCB82A8EA994E9F815C31C59BED2C0B0117246DC032C69BD886` |
| `codegen_phase_gc.ml` | 404,480 | `70D9F9145CFAA29716E72160B760DDA31B992A56750D6A000AB87ED7A4622D03` |
| `compiler_gc_liveness.ml` (`--gc-limit 1m`) | 164,864 | `0A6617023A0EB39691AEAE6BB8CBF2749E2C745550FE431603B1B61578C3B3E4` |
| `defer_features.ml` | 83,456 | `D5ADFC76E2BD6FA08AE1313CBA75D38C77FD48FDA0A0D9A231C5EF23ABB069C7` |
| `extern_out_runtime.ml` | 74,240 | `A3317E95D46637027B7DBD6BCF493D6ED3CE1FBB84C618FD27E693371834168D` |

This coverage includes imports and the standard library, closures, inline
functions, structs, enums, GC, extern declarations, native interop, real Win32
threads, one process-wide managed heap, per-thread stacks and GC root chains,
cooperative stop-the-world collection, synchronization primitives and
thread-safe collections that preserve shared object identity, one-value thread
arguments, logical thread ids, 64 KiB thread-local allocation buffers and
managed worker pools with backpressure.
It also exhaustively covers every public `is` runtime category, including
case-insensitive `Thread`/`thread` checks and their negated forms.
Compiler-scale coverage crosses repeated phased collections and verifies that
target GC options cannot alter compiler-internal collection or target bytes.

All 46 files below `std/` also have matching relative paths and byte-for-byte
identical contents in both repositories. This includes `std.threading`, the
concurrent collection modules, CPU feature dispatch, CRC-32/CRC-32C checksum
modules and the CNG-backed cryptography modules.

## Historical pre-canonical bootstrap and self-build stages

The same `MiniLangCompilerML/mlc_win64.ml` source tree was compiled with the
same heap and GC options for this comparison.

| Compiler image | Size | SHA-256 |
| --- | ---: | --- |
| Python-built MiniLang compiler | 54,161,920 | `92363D1BC22A2B7EA648C189A563B6EC86B9BBCDF1D5861DA29D528593B1FC3C` |
| MiniLang self-build through `build.ps1` / `.mlo` | 54,650,368 | `C6365921E6112AEEEA7F32DFF9E846A1AD358448582C72A6579EFAB6F67E4B00` |

The table above records the last release artifact comparison before canonical
object layout was introduced. Current `.mlo` linking concatenates fragments in
the exact monolithic entry/function/support and section order, shares the
global constant pools, and therefore no longer introduces an image-layout
difference. The historical compiler-image rows are retained for comparison;
they are not presented as a fresh fixed-point measurement of this revision.

Both compilers report `MiniLang Compiler 1.2.0` for `-version` and
`--version`. The repositories and GitHub releases are source-only; generated
compiler and test executables are intentionally excluded.

Self-builds should use `MiniLangCompilerML/build.ps1` on Windows or `build.sh`
on Linux. Both keep the large assembler graph bounded by spilling canonical
`.mlo` fragments, and the memory-management strategy does not change the
resulting compiler image.

## Parity work included in this revision

No existing feature was removed. The synchronized surface includes:

- aliased explicit-file and relative imports;
- stricter extern ABI validation and positive/negative fixtures;
- native scalar/managed-struct marshaling for omitted trailing `out`
  parameters, including BOOL failure propagation;
- LIFO `defer` cleanup with call-time captures on return, fall-through and
  automatic error propagation;
- TOML project manifests with content-validated incremental artifact caching
  and optional self-hosted `.mlo` builds;
- typed conditional compilation with identical predefined target values,
  per-file options/constants, CLI/project overrides and cache identity;
- native bytes pointers, raw-value conversion and callback smoke coverage;
- `array(size[, fill])` construction;
- global function-value rebinding;
- inline-function lowering and eligibility checks;
- real Win32 threads with cooperative stop/join/status operations, optional
  one-value arguments/results and separate native/logical ids;
- one global, thread-safe managed heap with private thread stacks and
  cooperative GC safepoints;
- synchronized globals of any value type and synchronized functions;
- native locks, semaphores and events plus thread-safe list/hash-map types;
- reusable managed thread pools with bounded/unbounded queues, job lifecycle,
  backpressure and graceful/immediate shutdown;
- `Thread` as a first-class, case-insensitive `is` runtime category, verified
  together with every other public primitive, struct and enum category;
- closures, captures, boxed variables and environment hops;
- optimizer-backed type contracts, bounded automatic inline candidates for
  typed expression functions/lambdas, eager and lazy pull iterators,
  non-escaping variadic stack views, and pooled async jobs;
- `foreach`, `switch`, namespaces and module initialization;
- explicit-value enums, struct construction and constant folding;
- call profiling/tracing;
- deterministic constant/data layout and canonicalized debug paths; and
- synchronized assembler coverage with 229 golden opcode vectors.

Generated-code optimization is synchronized as part of the same parity
contract: both backends use the same inline expansion budget with unconditional
callable fallback bodies, local representation flow for integers, floats,
booleans, strings, arrays, bytes and concrete structs, constant-loop lowering,
known-struct method devirtualization and inline expansion, two ABI-preserved
XMM register homes for proven hot primitive locals, constant integer strength
reduction, guarded specialization of fallible byte-buffer results, 16-byte
user-function alignment, loop-invariant container-base hoisting, proven bounds-check
elimination, GC-root/prologue sizing and short-back-edge selection. Stack sizing also
accounts for calls hidden inside eligible inline bodies, so an expanded wide
call cannot overwrite caller locals, debug saves or the root-frame record. The shared
`tests/codegen_optimizations.ml` and
`tests/language_performance_features.ml` fixtures cover optimized behavior and
fallback semantics, including a narrow caller around a hidden ten-argument call. Listing
checks additionally verify float/bool/struct fast paths, specialized array and
bytes indexing, invariant hoists, eliminated in-range loop checks, retained
negative-index normalization, all inline fallback bodies and both the small and
expanded loop/root forms. Structural listing checks also assert direct known
method targets, removal of the polymorphic method cache in those paths,
XMM-backed hot-local loads, ABI save/restore across a promoted user-function
call and the absence of division/multiply/CL setup for the covered constant
integer cases.

Canonical object batches also carry the cumulative inline byte budget and call
accounting and the cumulative text offset for function alignment from one
fragment to the next. Local `fn_ret_*` and `fn_defer_*`
control-flow labels are excluded from runtime-helper discovery. The shared
optimization fixture crosses multiple object batches to guard this state.

The self-hosted compiler additionally retains `.mlo` production/linking,
`--object-pipeline`, assembly/PE/data listings and its direct encoder helpers.

## Self-host performance work

The MiniLang implementation was optimized without changing target bytes. The
main changes are native string/bytes hashing for compiler-internal fast maps,
paged byte/array builders, chunked/indexed `.rdata` and `.data` label tables,
chunked section-relocation records, direct 32/64-bit assembler emission,
pre-sized label maps and generational text-fixup resolution. Each bounded phase
scans only newly emitted patches; unresolved forward references are revisited
once after helper emission instead of after every function batch. The parsed
AST and active codegen graph are explicit roots through function emission and
are released before the support-helper tail. The compiler's internal periodic
GC limit is 3 GiB for large canonical builds and remains independent of the
target's `--gc-limit`. These are implementation details of the
self-hosted compiler, not additions to the language-level compatibility
contract.

The append optimization pass additionally replaces the growing
function, global, scope and local arrays with geometrically growing internal
vectors and builds the per-module function index once. The canonical object
writer isolates short-lived function-analysis batches while advancing shared,
append-only read-only/data/BSS builders and constant pools. Fragment boundaries
therefore cannot alter data order or deduplication, and prior section state is
never copied merely to append the next delta.
`--profile-compiler` exposes phase timings without affecting generated target
bytes.

The large-label throughput pass removes two remaining sources of avoidable
work. Codegen assemblers no longer retain the complete call-site list when
only runtime-helper discovery is needed, and helper uniqueness is maintained
by the existing fast map. For monolithic programs above 262,144 text labels,
relocation now consults the assembler's text-label map directly and builds a
small override map only for `.rdata`, `.data`, BSS and IAT labels. Label dumps
still select the historical fully materialized map and ordering. The `.mlo`
linker also preallocates its per-object patch-index arrays instead of repeatedly
copying growing arrays. None of these changes alter instruction selection,
section layout or relocation precedence.

On the compiler source graph used for profiling, the old fixed-point compiler
spent 805.000 seconds emitting the program and 700.828 seconds resolving
labels and patches, for 1,510.172 seconds total. The optimized compiler took
618.063 seconds for emission and 1.844 seconds for 1,007,242 deferred patches,
for 623.735 seconds total: 58.7% less wall time overall and 99.7% less time in
the former relocation bottleneck. Observed peak working set fell from about
3,286 MiB to 3,168 MiB.

On the same compiler source and heap flags, an instrumented object-pipeline
self-build improved from 336.073 seconds (286.172 seconds object emission) to
218.330 seconds (166.438 seconds object emission), a 35.0% total and 41.8%
object-emission reduction. A consecutive second self-build took 230.850
seconds; both 52,948,992-byte compiler images were byte-identical with SHA-256
`0325E633D03B2BBAACBEB47F503CB0E774580D3F9CB0F5F6E7047FD64387F9B3`.

After the earlier GC-root parity synchronization, that source revision was
validated through two consecutive self-host stages. They completed in
162.501 and 208.573 seconds and produced identical 53,514,752-byte compiler
images with SHA-256
`1C15CC446E1A15C16CE84938B6961A287245750FD4072501313409BEFC5E9F05`.

With the type-flow, invariant-hoisting and bounds-check pass included, the last
pre-canonical two stages took 181.644 and 470.513 seconds, emitted 301 objects each
and were byte-identical at 54,650,368 bytes with SHA-256
`C6365921E6112AEEEA7F32DFF9E846A1AD358448582C72A6579EFAB6F67E4B00`.

With method devirtualization, hot primitive register homes and integer strength
reduction included, consecutive self-host stages completed in 160.022 and
128.441 seconds. They produced byte-identical 56,409,600-byte compiler images
with SHA-256
`DB0DB8DB532F340DC4A126D4C64EC8E8D5AF7F1D3412F2DFA5155339F8FA07DB`.

## Tests

Latest complete runs for this revision:

```text
Python harness:    PASS 129, FAIL 0, SKIP 0
MiniLang harness:  PASS 125, FAIL 0
ML opcode smoke:   synchronized golden vectors and direct encoder passed
Outer ML gates:    CRC/SIMD/platform crypto/shared values, ABI, PE/ELF and Linux passed
```

The 2026-08-25 conditional-compilation bootstrap produced byte-identical
57,467,904-byte Stage 2 and Stage 3 compiler images with SHA-256
`F0300E7F1C542204974018DF56E97155EC0BDE6BF43E32DB927BEB9139280209`.
The shared nested-directive fixture compiled to identical Python, self-hosted
monolithic and `.mlo` target bytes.

The 2026-08-25 cross-platform platform-services acceptance covered the
byte-identical 41-module `std/` trees plus `stdlib_unit_tests`,
`threading_stdlib`, platform crypto, shared-value snapshots and the new durable
I/O/process/console/network/TLS-contract suite. Every program compiled and ran
on Windows x64 and Linux x64 with both compilers. The final platform-services
outputs were byte-identical between Python and Stage 3: the 2,022,912-byte PE
had SHA-256
`6D33E1751CF76C2DAE6932D09521FE06922CFBE911E106D60CF182CC51C2C3F5`;
the 1,857,872-byte ELF had SHA-256
`0F8257F85485D3FA1745845A8897E2E74620BC9C1CF29EE4231EB009A8F9ADD5`.
The complete Python harness remained at PASS 108/FAIL 0/SKIP 0, and the
complete self-hosted outer harness passed all Windows, Linux, `.mlo`, ABI and
runtime gates.

A fresh bootstrap after the platform-services work converged at Stage 2.
Stage 2 and Stage 3 were byte-identical 58,567,680-byte compiler images with
SHA-256
`6D209F144E38C99168976AD566B5EF40E096AF331E9F32623F3BB779486DBCF3`.
The resulting Stage 3 compiler emitted the Windows and Linux acceptance hashes
above, and both outputs ran successfully on their native targets.

Explicit target-GC settings are also cross-compiler identical. With
`--gc-limit 96m`, both compilers emitted the same 2,022,912-byte PE with
SHA-256 `CDB05600CC1B8BDF266B6D0FAD87C32FC60ADBD29D1567D8AB9AD63D4E03155E`.
With `--no-gc-periodic`, both emitted the same 1,857,872-byte ELF with SHA-256
`4659174CCB340B0DC6F2D6425C4751C96AD9C711B0224AFA68F183E5C6958EB5`.

The 2026-08-24 MiniQuake check used clean commit
`7e8d0f614f7ad33f423e88873c210b7f846bbced`. Python compiled the 142-source
target in 66.368 seconds and the self-hosted monolithic compiler in 932.680
seconds. Both produced the same 57,156,608-byte PE with SHA-256
`A2E36E0A572B394FCE4A531AED4C3574E4D21A83E0F9761238DA72A0B2200923`.
Both the previous and optimized PE passed a 120-frame retail E1M1 headless
smoke. In an alternating two-run A/B check with 300 warm-up and 10,000 measured
frames per run, average measured frame time fell from 12,665.0 to 12,262.5 ms,
approximately 790 to 815 frames/s (+3.3%). Individual runs varied, so this is a
local performance check rather than a release-grade statistical claim.

The 1.1.0 MiniQuake acceptance input was a frozen 142-file source snapshot from
commit `1036b1c3b551d00de777c67293d262a6cc5c2739` plus 18 dirty worktree
entries. Its source-tree SHA-256 was
`9EE5DD4ACC9DAAC7D6A810DA497D7DA385A80D2934A4EE2EC2DE0D897A44B285`.
Python compiled it in 67.528 seconds, the self-hosted monolithic path in
2,024.375 seconds and the canonical `.mlo` pipeline in 431.789 seconds. The
`.mlo` path is 4.69 times faster than the self-hosted monolith; Python remains
6.39 times faster than `.mlo` on this input.

All three outputs are byte-identical 57,005,568-byte PE files with SHA-256
`3071B78B6F2C72B8C3036E5D62010831758F6EA3E7FFA3F6AF908BB9756003B3`.
The `.mlo` run emitted 494 function fragments in 361.500 seconds, runtime
helpers in 3.781 seconds and completed its fresh-process link in 42.375
seconds. Retail Quake `id1` data passed a 120-frame runtime smoke and a
120-frame deterministic compatibility trace with rolling hash `74dc3dc9`.
The same target completed 1,000 E1M1 headless frames in 712 ms and 1,000
rendered frames in 5,995 ms, approximately 1,404.5 frames/s and 166.8 FPS.

The final 27 August 2026 large-project check used the clean MiniQuake commit
`b5fe23f17bd5e861f22afd72b2e83aa4b73b9bd5`. Python compiled it in 67.713
seconds, the self-hosted monolithic path in 1,687.367 seconds and the `.mlo`
path in 537.440 seconds. The object path was 3.14 times faster than the
self-hosted monolith; Python remained 7.94 times faster than `.mlo` on this
input. All three emitted the same 57,197,056-byte PE with SHA-256
`8E5D38689481FC7D0FC6CACD6FFD015EEBA3C2B875A9B19E0CC790A142970E63`, and
the self-hosted output passed the MiniQuake `--version` startup smoke.

The throughput-optimized remeasurement on the same clean commit used the same
source/include roots and heap/diagnostic flags. Python completed in 77.757
seconds, the self-hosted monolith in 874.519 seconds and `.mlo` in 351.937
seconds. Relative to the immediately preceding self-host figures above, that
is a 48.2% monolithic reduction and a 34.5% object-pipeline reduction; `.mlo`
is now 2.48 times faster than the optimized monolith. The monolithic profile
reported 1,234,125 text labels and 926,660 deferred patches: program emission
took 867.750 seconds while direct relocation took only 3.203 seconds. The
`.mlo` path emitted 495 function objects in 278.468 seconds and linked 497
objects in a fresh process in 54.875 seconds. All three outputs remained
byte-identical at 57,197,056 bytes with the same SHA-256 above, and all three
passed the MiniQuake `--version` startup smoke.

The resulting optimizer bootstrap converged at Stage 2. Stage 2 and Stage 3
completed in 357.656 and 258.750 seconds and are byte-identical 59,923,456-byte
compiler images with SHA-256
`FB6D921349BBE248A88726910CE72396651B2372179ADC36D7913FC7240ECF3D`.

The 2026-08-25 native-TLS acceptance exercised real localhost client/server
handshakes through Windows Schannel and Linux OpenSSL 3, including fail-closed
wrong-hostname cases. An initial comparison exposed three bounded Schannel ABI
buffer scans that the self-hosted optimizer unrolled while the Python optimizer
kept as loops. Expressing those scans as explicit `while` loops restored target
parity and avoided about 50 KiB of duplicated Windows code. The final Python
and self-hosted outputs are byte-identical:

- Windows server: 2,379,776 bytes, SHA-256
  `B6970220CFB4D2AC9B4E273F48E1D7E70482B33AE0C4164D9C1E857F29DEEFC6`
- Windows client: 2,378,752 bytes, SHA-256
  `AA9AA57E10DF3BFE33F5CF72D79997DF204C402B927FA7687D76550206907DCC`
- Linux server: 735,216 bytes, SHA-256
  `C86900C35931D38054F478C1CB77E72124ECFD872C04084A1D3F7FC69D6FB737`
- Linux client: 1,200,288 bytes, SHA-256
  `531D7D6880CAF897C8F493E5F1D22EDB41C09B40CA3F99529654E85934320EF2`

The final allocator-parity synchronization makes heap growth precede the one
emergency full collection at the reserved ceiling. Consecutive self-hosted
Stages 5 and 6 are byte-identical 58,552,832-byte compiler images with SHA-256
`082DD04118450A4FE2F3D746FF4D1FA96B9146279353F7CB8FFA5360149F7C4B`.
The four TLS artifacts above were rebuilt with this fixed-point compiler and
remain byte-identical to the corresponding current Python compiler outputs.

The counters differ because the Python runner counts host-side tests
individually while the MiniLang harness groups several checks into compiled
programs.

## Local MLO relocations and Python target parity

On 29 August 2026 the self-hosted compiler moved its retained object writer to
MLO version 2. Same-fragment text targets use direct U32 offsets, so local
control-flow labels no longer enter normal object symbol tables; cross-object
and cross-section targets remain named. Its readers continue to accept v1.
The Python compiler still treats `--object-pipeline` as a compatibility switch
and emits the equivalent canonical monolithic image.

An exact 296-object self-host comparison reduced the retained set from
223,663,521 to 158,547,517 bytes (29.11%). Two alternating v1/v2 relinks with
the same final compiler averaged 22.370 and 5.808 seconds respectively, while
one sampled linker peak fell from 1,471.0 to 835.5 MiB. Both object versions
linked to the same 60,421,120-byte compiler image with SHA-256
`933BB2B5EB1C1285860CC22DF4ADB99DB7FB62897760080BB446A95FF6143032`.

The final self-host Stages 2 and 3 are byte-identical. Direct Python versus
self-hosted MLO-v2 checks are also byte-identical for:

- Windows `language_suite.ml`: 1,623,040 bytes,
  `8E1571FD5077ACF0F978B493A56A900F708BD50CDBB8F01D22BB4C77A8F50E08`
- Windows `codegen_optimizations.ml`: 466,944 bytes,
  `C75143B7183C03578E6C63BC58A8E0DB1336062F25DE913D6707BDB5A2307F0C`
- Linux target smoke: 87,440 bytes,
  `731030F6885FFA88149A2D908E505C9D571EDFFC54B1979ECEE800DE581F4489`

The subsequent self-hosted writer pass folds same-fragment x64 `rel32` and
`rip32` fields directly into each materialized text buffer, so new MLO v2 files
retain only named cross-fragment/cross-section patches. Readers still accept v1
and the earlier numeric-target v2 encoding. On the exact same current compiler
source, retained objects fell from 158,603,878 to 107,016,076 bytes (32.53%).
Three alternating relinks averaged 5.753 seconds for numeric v2 and 2.617
seconds for folded v2, while mean sampled peak working set fell from 875.5 to
481.4 MiB. Both paths emitted the same 60,443,136-byte compiler with SHA-256
`101C11E9E17D19A58A01C8EABF5E6B4CB7971DC28FB3A66472C12BF8642D6A25`.

Folded self-hosted Stages 2 and 3 are byte-identical. The complete self-hosted
harness reports 107 passed and 0 failed, all Windows and WSL/Linux gates pass,
and the three Python/self-host target hashes listed above remain unchanged.

The following self-hosted writer pass removes the temporary flat array of all
patch records and folds directly from fixed-size assembler groups. It does not
change MLO v2 or Python code generation. The resulting 297-object self-hosted
Stages 2 and 3 are individually byte-identical and link to the same
60,513,792-byte compiler with SHA-256
`6D73F77D48BDD66D38A85C55312D42C1A166563F3938CAEB5901D2A8C49F4391`.
Mean self-build object serialization fell from 21.296 to 17.224 seconds and
sampled emitter peak working set from 3,316.6 to 3,286.5 MiB. The full
self-hosted harness still passes 107/107 plus all Windows/WSL host gates.

Direct parity checks remain byte-identical between Python, self-hosted
monolithic and self-hosted MLO output for Windows `codegen_optimizations.ml`
(`C75143B7183C03578E6C63BC58A8E0DB1336062F25DE913D6707BDB5A2307F0C`),
Linux static smoke
(`731030F6885FFA88149A2D908E505C9D571EDFFC54B1979ECEE800DE581F4489`)
and Linux FFI
(`15FE6BEDE63C96B41A8599143758D9DCFA43DF4C9A94F297D79139AC9448F633`).

## Reused self-hosted function-fragment state

The self-hosted object emitter now materializes its prepared semantic state
once and reuses it for every serial function batch. It resets the assembler,
batch-local lists/stacks and lexical binding ids at each boundary while
retaining stream-wide label, inline, call and section state. This is internal
to the sibling compiler; this Python compiler and the MLO v2 wire format are
unchanged.

On the exact same self-host source, the two-run object-emission median fell
from 171.633 to 135.993 seconds (20.77%) and a sampled private-memory peak fell
from 3,240.3 to 3,191.5 MiB. Stages 1-3 and all 297 MLO files are byte-identical
60,527,104-byte compiler images with SHA-256:

`E22718A62809CEED3919E723467A43E756237DA6B184B24246FC114D38B83810`

On clean MiniQuake commit
`59ac8cfc6c447c82b207100741512359f95e595c`, the two-run object median fell
from 239.610 to 215.477 seconds (10.07%). All 497 objects and the final
57,197,056-byte PE remain byte-identical with SHA-256:

`9AF2B206162B7BD2E632379CA4F6D2598FDD390F8177EDA801668B9EA35C66C8`

## Reusable analysis scratch and heap-shrink fixed point (2026-08-29)

The sibling self-hosted serial function analyzer now reuses one compiler-local
workspace across function fragments. Statement/depth/pending vectors retain
their high-water capacity, while integer facts, type facts, dependencies,
queue membership and promotion counts use epoch-cleared maps. This changes
self-hosted compiler allocation traffic only and does not alter Python target
generation or MLO v2.

A controlled same-configuration self-build comparison measured medians of
130.483 seconds before and 110.108 seconds after the change (15.61% less).
Sampled process-tree private peak fell from 5,363.0 to 5,330.8 MiB (32.3 MiB,
0.60%). A controlled MiniQuake build fell from 283.945 to 224.695 seconds
(20.87%) and retained the exact 57,197,056-byte PE with SHA-256
`9AF2B206162B7BD2E632379CA4F6D2598FDD390F8177EDA801668B9EA35C66C8`.

The review also synchronized the self-hosted `--heap-shrink` implementation
with this backend, including the post-GC decommit block and Python's 4 MiB
default threshold. The final Python bootstrap and self-hosted Stages 2 and 3
are byte-identical 60,660,224-byte compiler images with SHA-256:

`344CE78BB6C03307A594FB4843642669083432AD2FF744772CE6086BA4A7629E`

The dedicated fixture is byte-identical across compilers on Windows
(`FB3F0FFDADD6BF0CFFEF5C31077A1F625E64DC813116DC2CAC21707FDC094B36`)
and Linux
(`D391A8FEFB38FAD7A6F17EB6FF4960595B0BA2CC65D31F00BE999EF9A5410439`).
Both targets decommit unused pages without crossing the configured minimum.
The self-hosted harness passed 107/107 plus every Windows/WSL host gate; this
Python suite passed 115/115 with no skips.

## Reproducing target-output parity

From a workspace containing both repositories as siblings:

```powershell
cd MiniLangCompilerPy
python .\mlc_win64.py .\tests\language_suite.ml .\build\suite-py.exe -I .

cd ..\MiniLangCompilerML
.\build.ps1
.\build\mlc_win64.exe .\tests\language_suite.ml .\build\suite-ml.exe -I .

$pythonHash = (Get-FileHash ..\MiniLangCompilerPy\build\suite-py.exe -Algorithm SHA256).Hash
$miniLangHash = (Get-FileHash .\build\suite-ml.exe -Algorithm SHA256).Hash
.\build\mlc_win64.exe .\tests\language_suite.ml .\build\suite-mlo.exe -I . --object-pipeline
$objectHash = (Get-FileHash .\build\suite-mlo.exe -Algorithm SHA256).Hash
($pythonHash -eq $miniLangHash) -and ($miniLangHash -eq $objectHash)

cd ..\MiniLangCompilerPy
python .\mlc_win64.py .\tests\linux_ffi.ml .\build\ffi-py --target linux-x64 -I .
cd ..\MiniLangCompilerML
.\build\mlc_win64.exe .\tests\linux_ffi.ml .\build\ffi-ml --target linux-x64 -I .
(Get-FileHash ..\MiniLangCompilerPy\build\ffi-py -Algorithm SHA256).Hash -eq `
  (Get-FileHash .\build\ffi-ml -Algorithm SHA256).Hash
```

The final expression must be `True`. Equality is guaranteed only when source
contents, imported files, include-root order, compiler options and canonical
source names are equivalent.

## Synchronization and project-cache hardening (2026-09-01)

The cross-compiler audit closed a Linux semaphore handoff race, made all
portable millisecond timeouts reject values outside `0..2147483647`, and
hardened the self-hosted project walker against linked-directory recursion.
The standard-library trees are byte-identical (46/46 files), and both
compilers emit the same Linux threading test image with SHA-256
`6656188D58E0905494398EEA9F5F6ACCFDC7CD281D0F8ADE635A05ED69824683`.

The Python suite passes 132/132. The self-hosted wrapper passes its 126/126
inner tests plus every outer Windows/Linux, FFI, GC, SIMD, object-pipeline and
byte-identity gate in 152.314 seconds. A 20,000-handoff Linux semaphore stress
run completes without a lost or spurious release in 18.828 seconds.

Self-hosting remains a byte-for-byte fixed point:

| Compiler image | Build path | Seconds | Peak working set | Bytes | SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| Stage 1 | Python compiler | 74.771 | not sampled | 66,446,848 | `7B364F4BD511119CC5CA421449EAD9B80C9F7C647F83B7A581C208E90C8EE15A` |
| Stage 2 | Stage 1 | 148.891 | not sampled | 66,446,848 | `7B364F4BD511119CC5CA421449EAD9B80C9F7C647F83B7A581C208E90C8EE15A` |
| Stage 3 | Stage 2 | 147.133 | 881.7 MiB | 66,446,848 | `7B364F4BD511119CC5CA421449EAD9B80C9F7C647F83B7A581C208E90C8EE15A` |

The self-hosted MLO cache now reuses one 1 MiB hashing buffer. On a 49-object
restore benchmark, measured in-loop heap growth falls from 61,981,440 to
10,600,432 bytes, saving 51,381,008 bytes of transient allocation per pass.
