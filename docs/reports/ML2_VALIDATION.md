# MiniLang Modern implementation and local validation

Date: 2026-12-08. Host: Linux x86-64. Feature branch:
`feature/ml2-modern-syntax`, integrated into `main` for release 1.3.21.
No GitHub Actions workflow was added or required.

## Baseline and implementation

The implementation starts from these 1.3.20 source revisions:

| Repository | Original revision |
| --- | --- |
| MiniLangCompilerPy | `bf7dec4c9ef2993b37e02e3de82b21d42928d2e2` |
| MiniLangCompilerML | `a080a25ec4bd54e1a56e473745778dab7f45ce3d` |

Both original trees were retained separately. The original Python compiler
built an unchanged native Linux bootstrap compiler. Its SHA-256 is
`b5f3fb0cad8aa85130489b5090e5b6f063d9716a4fe40411a9aaa731dd7a94ce`.
That compiler and subsequent native generations were used for self-hosting and
Classic regression comparisons.

Both dialects produce the existing semantic AST. Python supplies separate
Modern lexer/parser modules that reuse Classic parsing and semantic helpers.
The native compiler exposes equivalent Modern modules over its existing parser
state and AST constructors. Neither implementation generates temporary Classic
source. Original Modern source is retained for diagnostics and runtime origins.

The lexer and grammar cover all existing AST families: assignments and all
three binding contracts, constants, fields/index writes, control flow, functions,
defaults/variadics, lambdas, classes/structs/interfaces/enums, binary layouts,
operators, namespaces/imports/packages, synchronization, async, iterators, defer,
FFI, symbolic ASM, error-value expressions and compile-time directives.

### Additional three-clause for syntax

Both Modern frontends also accept `for (initializer; condition; updates)` in
addition to the inclusive range form. Initializer declaration/statement lists,
ordered update lists and all three omitted clauses are supported. Variable-only
prefix/postfix `++` and `--` are statement sugar for the existing arithmetic and
assignment operations; they do not introduce value-producing expressions.

The frontend uses only existing scoped `If`, `While`, assignment and `Break`
nodes. Its loop-entry update selection preserves updates after `continue` and
skips them after `break`, `return` or propagated errors. A direct `If(condition)`
keeps ordinary MiniLang truthiness, without invoking an overloaded unary `not`.
Header and body scopes preserve existing MiniLang binding/contract rules.
The internal first-pass variable is unspellable in source and is captured
correctly by the existing lazy-iterator transformation.

## Verification completed

### Syntax and semantic ASTs

- `tests/test_modern_parser.py`: 16 Python test methods, including 40 complete
  AST comparisons from 20 language families with contract injection enabled and
  disabled. Also checks negative syntax, lexical escapes, type metadata,
  directives, original positions and constructor-only validation.
- `tests/test_modern_cfor.py`: 12 additional methods for core-AST parity,
  declaration contracts, clause ordering, empty headers, positions, hygienic
  names, 30 invalid syntax forms, scope and typed redeclaration rules, overloaded
  arithmetic/truthiness and nested lazy loops invoked more than once. All 28
  Modern-specific Python methods pass.
- `tests/ml2_native_parser.ml`: 17 complete Classic/Modern AST comparisons,
  existing syntax-negative cases plus 36 focused C-for negatives, increment
  parity, header parsing and hygiene reset, and assertions for standalone ASM,
  `>>` type delimiters, modifier order, trailing case commas, BOM/CRLF,
  multiline literals/directives, recovery and subsequent Classic parsing.
  The executable reports `native Modern parser failures=0`.
- `tests/ml2_native_constructors.py`: the same 20 compiler cases pass with the
  Python and final native implementations. They include imported, namespaced,
  escaped and default-expression constructors, shadowing, interfaces, ordinary
  functions, unused functions, dead branches and short-circuit operands.

AST comparisons retain semantic fields such as type/optional flags, persistent
binding markers, parameter defaults, modifiers and binary layout metadata. They
exclude source positions and temporary Modern syntax provenance only.

### Runnable program matrix

`tests/check_ml2.py` compiles independently maintained pairs in `tests/ml2/`:

| Pair | Coverage |
| --- | --- |
| `core` | For bounds evaluated once, descending/inclusive ranges, continue, while/do, switch, three binding forms, typed arrays, null/coalesce, lambdas, named/default/variadic calls, defer capture and LIFO order |
| `contracts` | Persistent checks, error code 1308, closures, block and iterator bindings, qualified writes, optional error values, inline functions |
| `objects` | Inheritance, overrides, interfaces, field defaults, named constructors, `new`, runtime type tests |
| `native` | Compile directives, binary layout size/offsets, enums, operator overloads, symbolic ASM and native FFI |
| `async` | Async calls, named arguments, await/select and eager iteration |
| `cfor` | 19 runtime result checks for initializer/condition/update order, `continue` including switch, nested range loops, `break 2`, return/error exits, defer, declaration/update lists, empty clauses, increments, header/body scopes, lazy iteration and truthiness despite overloaded `not` |
| Generated source-origin pair | Original script/line/function, CRLF and Unicode before an error, physical CRLF literal normalization and explicit escaped CRLF values |

The C-for Classic reference uses independent ordinary while loops and explicit
updates, rather than copying the new frontend's internal first-pass lowering.
It also runs successfully with the unchanged native baseline.

The final primary matrix contains **70 successful compilations**: both current
compilers in both dialects, plus the unchanged native Classic baseline, for Linux
and Windows. The 35 Linux outputs were executed successfully; all programs
checked their own results and matched independent stdout goldens. The 35 Windows
outputs were verified as PE images. Windows/Wine execution was unavailable.

An additional native MLO matrix passed for all six static pairs and source-origin
checks on both targets: 28 compilations, with 14 further Linux outputs executed.
The combined matrices therefore contain 98 successful builds and 49 Linux runs.
Mixed-module integration also exercises the object pipeline against the final
native compiler. MinUX Modern `hello.ml2`, now using a three-clause loop, was built by both
compilers; MinUX execution was not performed on this host.

Source metadata is checked against each original file's own expected location.
It is not stripped from output to manufacture parity, and different source
layouts are not expected to produce byte-identical debug metadata.

### Modules, caches, libraries and tools

`tests/check_ml2_integration.py` passes with the Python compiler and both native
monolithic and MLO pipelines. Coverage includes transitive mixed imports, aliases,
packages, cycles and initialization exactly once, explicit paths, ambiguity
across extensions/search roots, both entry overrides, implicit async modules,
keep-going and original CRLF/minus positions, warm/corrupt token caches,
Unicode diagnostic columns and carets (including four-byte UTF-8 characters),
project invalidation after Modern edits, explicitly selected `.txt` entry edits
and newly ambiguous imports, and
function-cache invalidation after define changes. Generated Modern shared-library
exports were loaded through `ctypes` and called successfully.
The mixed Modern module, cached directive-controlled functions and large token
cache input now contain three-clause loops and increments; cold/warm/corrupt
cache paths retain the expected results and exact cached/uncached image bytes.

The native generated AST cache projection passes
`python3 tools/generate_incremental_ast.py --check`.

`tests/check_ml2_formatter.py` passes with formatters built by both compilers.
It checks exact Allman layout, four-space default, literal bytes including CRLF,
comments/directives, idempotence, runtime output and mixed recursive discovery.
Three-clause headers keep their semicolons on the same line; a parenthesis/brace
depth stack still separates ASM instructions inside parenthesized expressions.
Header comments containing fake delimiters are included in the golden checks.
The existing Classic `tests/check_formatter.py` also passes its exact goldens,
idempotence, PE/ELF builds and Linux execution cases.

`tests/check_ml2_mltest.py` passes with tools and generated runners built by both
compilers. It covers multiline declaration headers, lexical protection of
strings/comments, original line numbers, documentation metadata, namespace and
type scopes, escaped Modern names, lifecycle validation and actual callback
execution through a Classic runner importing Modern modules.

### Self-hosting

Successive native compiler generations built the updated native compiler using
`build.sh`. Each successful build also compiled and ran the script's monolithic,
object-pipeline and project-manifest smoke programs. Native and Python sources
continue to be Classic; adding Modern does not require converting the compiler
itself or the standard library.

## Existing baseline findings

The full Python `test_*.py` suite has one existing failure:
`test_asm_opcodes.TestAsmOpcodeVectors.test_vectors_match_golden`. The golden
file lacks vectors for `mark_debug_location`, `mov_membase_disp_r16`,
`mov_r16_membase_disp`, `movss_membase_disp_xmm` and `movss_xmm_membase_disp`.
The same failure was reproduced with the unchanged original Python sources.
The final full run contains 93 tests: 89 pass, 3 are skipped and that one
baseline failure remains. All 28 Modern-specific test methods pass. Missing
platform-dependent checks are reported as skips rather than passed tests.

The existing backend rejects a callback reference to a class static method in
a nested imported namespace (`lib.Nested.More.second`), including with the
unchanged native bootstrap and Classic-only input. Modern test discovery records
that declaration correctly; its execution test uses the supported callback
forms. This change does not claim to repair that independent name-resolution
limitation.

## Scope and reproducibility

The delivered change implements the two compiler frontends and their existing
project/cache/tool integration. `mlfmt` formats both dialects; automatic
Classic/Modern migration is a separate tool feature and is not exposed as a
working `--to-modern`/`--to-classic` option here. The separate MiniDoc application is maintained in its own repository;
its Modern support is not part of the compiler packages.

The feature is released as 1.3.21 in both compiler repositories. The separate
release version matrix records the final images and host limitations.
Test commands and language examples are in
[the Modern guide](../ML2.md); the complete syntax reference is
[ML2_GRAMMAR.ebnf](../ML2_GRAMMAR.ebnf).

These are reproducible regression results for the covered inputs and targets,
not a mathematical proof over every possible MiniLang program or a claim that
Windows/MinUX runtime tests ran on this Linux host.
