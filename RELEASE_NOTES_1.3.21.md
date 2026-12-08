# MiniLang 1.3.21 — Classic and Modern source syntax

Released on 2026-12-08.

Both compilers now accept **MiniLang Classic (`.ml`)** and **MiniLang Modern
(`.ml2`)**. Modern adds C/Java-style spelling while retaining MiniLang's runtime,
type contracts, error values, closures, operator behavior and code generators.
The compiler CLI and the predefined `MINILANG_VERSION` report **1.3.21**.

## Modern syntax

```csharp
int add(int left, int right)
{
    return left + right;
}

dynamic main(dynamic args)
{
    int total = 0;
    for (int i = 0; i < 10; i++)
    {
        if (i == 3) { continue; }
        total += i;
    }
    print(add(total, 2));
    return 0;
}
```

Modern uses braces, mandatory semicolons, type-first function/variable
signatures, `&&` / `||` / `!`, `null`, named arguments with `:`, and constructor
spelling with `new`. It supports the existing function, OOP, synchronization,
async/iterator, defer, FFI, symbolic assembly and compile-time directive features.
Classic remains supported, including existing source and standard-library files.

The three binding operations stay distinct: `dynamic x = value` is ordinary
assignment, `checked<int> x = value` checks one assignment, and `int x = value`
creates a persistent typed binding. Modern does not introduce C/Java numeric,
exception, scope or object-model semantics.

See the [Modern guide](docs/ML2.md) and [complete grammar](docs/ML2_GRAMMAR.ebnf).

## Both for forms

The inclusive range form remains available:

```csharp
for (i in 0..=9) { print(i); }
```

The additional three-clause form supports initializer declaration/statement
lists, optional clauses and ordered update statements:

```csharp
for (int left = 0, right = 9; left < right; left++, --right)
{
    print(left + right);
}
```

Initialization runs once, the condition is checked before each iteration, and
updates run after the body or `continue`. `break`, `return` and propagated errors
skip updates. The range form keeps its once-evaluated, inclusive endpoints and
automatic descending iteration. Ordinary MiniLang binding and truthiness rules
apply to both forms.

`i++`, `++i`, `i--` and `--i` are variable-only statements equivalent to `+= 1`
and `-= 1`. They also work in initializer/update lists. They do not produce
expression values: `x = i++` is invalid. No comma expression is introduced.

## Mixed projects and tools

- Source extensions select the frontend. `--syntax auto|classic|modern` can
  override only the entry file; each imported file selects its own dialect.
- Classic and Modern modules can import one another. Ambiguous `.ml`/`.ml2`
  module matches produce a diagnostic rather than an implicit preference.
- Project builds, token/function caches, native MLO compilation, diagnostics,
  shared-library parsing and source-origin metadata include Modern sources.
- `mlfmt` handles both dialects and keeps three-clause loop headers together.
- `mltest` discovers Modern tests and generates runners that can import both
  source dialects. Windows/Linux packages include both tools. All native
  packages include the Modern guide and runnable `examples/hello.ml2` alongside
  the Classic example.

## Verification and platform limits

The covered Classic/Modern matrices passed 98 builds across the Python and
self-hosted compilers, the native monolithic/MLO paths and the unchanged Classic
baseline. All 49 Linux outputs ran successfully; the 49 Windows images have
valid PE32+ x64 headers. Mixed imports, warm/corrupt caches, source origins,
constructor validation, formatting and test discovery also passed. Loop cases
cover evaluation order, control flow, errors, contracts, overloaded arithmetic
and nested lazy iterators.

The native Linux compiler was rebuilt locally and passed its self-hosting,
monolithic/MLO and project smoke checks. Windows and MinUX compiler packages
were cross-built on Linux. **Windows/Wine and MinUX guest execution were not
available in this release environment.** The packed MinUX compiler remains
below the existing 16 MiB loader limit.

The full Python unit suite retains one pre-existing ASM golden-vector failure
also reproduced on the unchanged baseline: 89 passed, three skipped and one
failed. All 28 Modern-specific methods pass. This release does not claim that
unexecuted target-platform checks passed.

The unchanged native media and MinUX runtime libraries are reused from the
official 1.3.20 packages after archive and library hash verification. The
compiler executables and bundled formatter/test tools were built for this
release. No GitHub Actions workflow is required or added.

See [ML2 validation](docs/reports/ML2_VALIDATION.md) and the
[release image matrix](docs/reports/release-1.3.21-version-matrix.json) for
coverage, sizes, hashes and limits.

[Native compiler packages](https://github.com/MiniLangProject/MiniLangCompilerML/releases/tag/v1.3.21)
and [Python reference source](https://github.com/MiniLangProject/MiniLangCompilerPy/releases/tag/v1.3.21)
are published from their corresponding version tags.
