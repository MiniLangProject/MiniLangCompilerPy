# MiniLang Modern (`.ml2`)

MiniLang 1.3.21 and later accept two source dialects in both compilers:

| Source | Dialect | Block syntax |
| --- | --- | --- |
| `.ml` | MiniLang Classic | `if ... then` / `end if` |
| `.ml2` | MiniLang Modern | `if (...) { ... }` |

Modern is a second frontend for the existing MiniLang language. Both frontends
produce the existing AST, then use the same language lowering, name resolution,
type checks, optimizer and native code generation. Its C/Java-style spelling
does not introduce Java, C# or C runtime semantics. Classic remains supported.

Modern was introduced in 1.3.21. Both compilers support [method overloading](#method-overloads) starting with 1.3.47.

## First program

```csharp
int add(int left, int right)
{
    return left + right;
}

dynamic main(dynamic args)
{
    int total = 0;
    for (int i = 1; i <= 5; i++)
    {
        total += i;
    }
    if (total == 15)
    {
        print(add(total, 2));
    }
    return 0;
}
```

Compile `example.ml2` with either compiler:

```sh
python3 mlc_win64.py example.ml2 example --target linux-x64 -I .
./build/mlc_linux_x64 example.ml2 example --target linux-x64 -I .
```

Use `--target windows-x64` and an `.exe` output for Windows. The target default
remains Windows x64. No new backend or runtime is required for Modern.

## Syntax selection and mixed projects

`--syntax auto|classic|modern` defaults to `auto`. The extension selects the
frontend; extension comparisons are case-insensitive. An explicit override
applies only to the entry file. Every imported file selects its own dialect.

```sh
python3 mlc_win64.py source.txt app --syntax modern --target linux-x64
```

Classic and Modern modules can import one another in the same graph:

```csharp
package example.app;
import std.string as strings;
import "legacy_helpers.ml" as legacy;
import "modern_helpers.ml2" as modern;

namespace operations
{
    int doubleValue(int value) { return value * 2; }
}
```

Dotted imports search for both `.ml` and `.ml2`. If more than one candidate
exists across the search roots, compilation reports an ambiguous import; neither
dialect wins implicitly. An explicit quoted path selects exactly that file.
Package identity excludes either extension. Initialization order, cycles,
import aliases and restrictions on imported top-level statements are unchanged.
Project discovery, dependency fingerprints, incremental token/function caches,
the native object pipeline, keep-going diagnostics and shared-library entry
parsing all include the selected source dialect.

## Variables, types and contracts

These are three different existing MiniLang operations:

| Classic | Modern | Meaning |
| --- | --- | --- |
| `x = value` | `x = value;` or `dynamic x = value;` | Ordinary MiniLang assignment |
| `x as int = value` | `checked<int> x = value;` | Check this assignment |
| `var x as int = value` | `int x = value;` | Declare a binding with a persistent type contract |

`dynamic` means no explicit type contract; it is not a new runtime type.
`void` remains an explicit contract, and `null` spells Classic's `void` value.
For example, `typeof(null)` still returns `"void"`.

```csharp
checked<int> once = 1;
once = "allowed by the existing one-time check";

int fixed = 1;
// fixed = "text";  // fails the existing persistent int contract

string? optional = null;
array<int> values = array<int>([1, 2, 3]);
array<string?> names = array<string?>([null, "Ada"]);
```

Local declarations require an initializer. Field declarations can omit one
according to the existing type rules. `T?` and `array<T>` retain MiniLang's
existing supported types; they do not introduce general generics or C arrays.
Runtime integer/float representation, overflow, coercions, UTF-8 string indexing,
managed references and error propagation are unchanged.

## Statements and expressions

Simple statements end in `;`. Control/declaration bodies require `{ ... }`.
Newlines are whitespace except in line-based compile directives. Empty `;`
statements are allowed. There are no standalone blocks that introduce a new
C-style scope. Identifiers remain case-sensitive and use the Classic alphabet.

| Classic | Modern |
| --- | --- |
| `if value then ... else ... end if` | `if (value) { ... } else { ... }` |
| `else if value then` | `else if (value) { ... }` |
| `while value ... end while` | `while (value) { ... }` |
| `loop ... end loop while value` | `do { ... } while (value);` |
| `for i = first to last ... end for` | `for (i in first..=last) { ... }` |
| `for each item in values ... end for` | `foreach (item in values) { ... }` |
| `break 2` / `continue` | `break 2;` / `continue;` |
| `print value` | `print(value);` |
| `return value` / `return` | `return value;` / `return;` |
| `yield value` | `yield value;` |
| `defer close(handle)` | `defer close(handle);` |
| `global first, second` | `global first, second;` |
| `const LIMIT = 5` | `const LIMIT = 5;` |

Range-for remains inclusive in both directions. Its endpoints are evaluated
once; descending iteration is automatic. `0..=-1` therefore has two iterations.
The existing counter binding, `continue` target and multilevel `break` rules
remain in effect. The three-clause form below is available as an additional
spelling; it has an explicitly repeated condition and explicit updates.

### Three-clause for

```csharp
for (int i = 0; i < 10; i++)
{
    if (i == 3) { continue; }
    print(i);
}
```

The initializer runs once. The condition is evaluated before every iteration,
including the first. After the body, the update clause runs, then the condition
is evaluated again. `continue` reaches the update clause; `break`, `return` and
automatic error propagation leave the loop without running its updates. The
condition uses ordinary MiniLang `if`/`while` truthiness and error checks.

Each clause may be empty. An omitted condition is `true`:

```csharp
for (;;) { break; }
for (; ready(); step()) { work(); }
for (int left = 0, right = 9; left < right; left++, right--)
{
    print(left + right);
}
```

An initializer accepts `T name = value`, `dynamic name = value`,
`checked<T> name = value`, or assignments/calls/increment statements. A
declaration list shares its leading type/contract, as in `int i = 0, j = 9`.
An ordinary initializer list and the update list run left to right. Update
clauses do not accept declarations. Commas here separate statements; they do
not introduce a comma expression elsewhere in the language.

New header bindings are visible in the condition, updates and body, and leave
scope when the loop ends. Body-only bindings are unavailable to the header.
Existing MiniLang binding rules still apply: `int i = 0` requires a new binding
and does not shadow a visible `i`; `i = 0` or `dynamic i = 0` writes an existing
visible binding when there is one. Repeated body calls and captured variables
keep MiniLang's existing closure semantics.

`i++`, `++i`, `i--` and `--i` are also accepted as standalone statements and in
initializer/update lists. They mean `i += 1` or `i -= 1`, including existing type
contracts and overloaded arithmetic. Their target must be a simple variable.
They do not produce expression values: `print(i++)` and `x = ++i` remain invalid.

The frontend lowers this form directly to existing scoped `If`, `While` and
assignment nodes. The first-pass/update selection sits at the loop head, so
every existing `continue` path reaches updates once, including through switches
and synchronized blocks. No new runtime loop or C numeric semantics are added.

### Switch and match

```csharp
switch (value)
{
    case 1, 2: { print("small"); }
    case 3..=5: { print("range"); }
    default: { print("other"); }
}
```

`match` is an alias for the same switch node. Cases do not fall through. The
existing handling of repeated defaults and overlapping cases is preserved.

`&&`, `||` and `!` spell Classic's `and`, `or` and `not`. `is` and `is not`
remain type tests. Use `div` for integer floor division: `//` is a comment.
Other existing operators, `??`, `?.`, assignments and compound assignments keep
their existing precedence, associativity and target restrictions. In particular,
`??` keeps MiniLang's associativity. Increment/decrement are statement-only
forms as described above. Ternary expressions, assignment expressions and new
pointer operators remain unsupported.

Strings use the same decoder, including existing unknown-escape behavior and
multiline literal values. Physical CRLF in a literal has the same LF value as
Classic source loading; the explicit escape sequence `\r\n` retains both bytes.
The original source and token spans remain available for diagnostics.
`//`, `/* ... */` and `///` comments are supported.
Names that collide with **new** Modern keywords can be escaped: `@new`,
`@foreach`, `@dynamic`, `@checked`, `@null`, `@do`. The internal name excludes
`@`. Escapes do not make Classic keywords such as `if` legal identifiers.

## Functions, lambdas and concurrency

```csharp
int sum(int first, int second = 2, dynamic ...rest)
{
    dynamic result = first + second;
    foreach (item in rest) { result += item; }
    return result;
}

dynamic doubled = int (int value) => value * 2;
dynamic increment = (dynamic value) => value + 1;
dynamic result = sum(second: 4, first: 3);
```

Return types and parameter types precede names. Use `dynamic` for a missing
Classic contract, including untyped `main`, `init` and interface declarations.
Use `void` only for an existing explicit void contract. Named arguments use `:`.
Default evaluation, closures and nested functions retain their existing rules.
The variadic parameter is last; its type contract applies to the existing
collected parameter value, not to a newly invented per-element contract.

Function modifiers precede the return type: `inline`, `synchronized`, `async`,
`iterator`, and `lazy iterator`. For example:

```csharp
async int doubled(int value) { return value * 2; }

lazy iterator int numbers(int last)
{
    for (i in 0..=last) { yield i; }
}

synchronized counter = 0;
```

`await expression`, `select(...)`, and `synchronized (lock) { ... }` use the
existing implementations. `defer` runs at function exit in LIFO order and
captures its call arguments when registered. Closing a brace does not run it.
Existing restrictions on `defer` in loops and on iterator bodies still apply.
`try(expression)` remains MiniLang's error-value operation; there are no new
`throw`, `catch`, `finally` or Java exceptions.

## Types and interoperability

```csharp
interface Named { string name(); }

class Person implements Named
{
    private string text = "";
    dynamic init(string text) { this.text = text; }
    string name() { return this.text; }
}

class Employee extends Person { int number = 0; }
struct Pair { int left; int right; }
enum Color { Red = 4, Blue }
binary struct Record { u8 code; i32 amount; }

dynamic person = new Person("Ada");
```

`struct`, `class`, `interface`, inheritance, abstract/final/override methods,
visibility, static methods, binary layouts and enum values map to their existing
AST metadata and validators. `Type(...)` remains a valid call. `new Type(...)`
is an optional constructor spelling; the existing resolver must identify a
struct/class constructor. Ordinary functions, constructor variables and locally
shadowed type names cannot be called using `new`.

A [class-named constructor](OOP.md#class-named-constructors) omits its return
type. Overloads can differ by parameter count or type. The Classic equivalent
of `Person(string name) { ... }` is `function Person(name as string)` followed
by its body and `end function`. Use `: this(...)` or `: super(...)` in Modern
or a first-statement delegation call in either syntax.

### Method overloads

Public methods with fixed parameter lists can share a name when their
parameter signatures differ. This example overrides the integer overload and
inherits the string overload.

```csharp
class Formatter {
    string show(int value) { return "number: " + value; }
    string show(string value) { return "text: " + value; }
}

class LabelledFormatter extends Formatter {
    override string show(int value) { return super.show(value) + "!"; }
}

dynamic formatter = new LabelledFormatter();
print(formatter.show(42));       // number: 42!
print(formatter.show("Ada"));    // text: Ada
```

See the [OOP guide](OOP.md#method-overloads) for Classic syntax, static
overloads, default arguments and ambiguity rules.

### Operators and native interop

Operators keep their existing supported arity and type rules:

```csharp
struct Counter
{
    int value;
    inline Counter operator +(Counter left, Counter right)
    {
        return Counter(left.value + right.value);
    }
}
```

```csharp
extern u64 length(cstr text) from "libc.so.6" symbol "strlen";
extern struct Point { i32 x; i32 y; }
extern bool getPoint(out Point point) from "example.dll";

int compute(int value)
{
    return asm x64<int>(in int value)
    {
        mov result, value;
        and result, 15;
    };
}
```

FFI ABI types, marshaling, omitted trailing `out` arguments, layout and library
output limits stay unchanged. `out` does not mean C# reference parameters.
ASM accepts the existing symbolic instructions, operands, labels and memory
forms; each instruction ends in `;`. `and` inside ASM is still a mnemonic.
The optional `<ReturnType>` defaults to `void`; operand modes are `in`, `inout`
and `scratch`. `asm unsafe x64<...>` preserves existing unsafe checks.

## Compile-time directives

Directives remain line-based and have no trailing semicolon:

```csharp
#option bool ENABLE_LOG = false
#const LIMIT = 8
#if ENABLE_LOG && TARGET_OS == "linux"
print("enabled");
#elif !ENABLE_LOG
print("disabled");
#else
#error "unsupported configuration"
#endif
```

Only option declaration order and expression spelling change. The evaluator,
`--define`, predefined target values, `defined(...)` and inactive-branch rules
are shared. Strings/comments cannot activate directives. Blanking directives
and inactive source preserves original offsets, including CRLF source.

## Tools and diagnostics

`tools/mlfmt.ml` discovers both suffixes. Modern formatting uses Allman braces
and four spaces by default; Classic retains its existing default of two.
`--indent` overrides either. Modern's lexical layout pass preserves literal
bytes, comments and directive text, and keeps expression spacing conservative.
It is a formatter, not a `.ml`/`.ml2` migration converter.

`tools/mltest.ml` discovers annotated tests in both dialects and generates
ordinary MiniLang runners. Imports can remain mixed. Compiler diagnostics and
runtime error metadata refer to the original source file and its actual lines;
line numbers from differently laid-out Classic and Modern files naturally differ.

## Local verification

The tests are local commands; no GitHub Actions workflow is required. Run the
following commands from the **Python compiler checkout**, with the native
checkout beside it. The shared `check_ml2*.py` drivers are also present in the
native repository; its parser-specific test is described below.

```sh
# Python lexer/parser AST parity and negative syntax/constructor cases
python3 -m unittest discover -s tests -p 'test_modern*.py'

# Independent runnable pairs through both implementations
python3 tests/check_ml2.py --compiler mlc_win64.py \
  --compiler ../MiniLangCompilerML/build/mlc_linux_x64 \
  --target linux-x64 --target windows-x64

# Mixed imports, overrides, projects, caches, libraries and native MLO pipeline
python3 tests/check_ml2_integration.py --native ../MiniLangCompilerML/build/mlc_linux_x64

# Layout/literal/comment preservation and execution
python3 tests/check_ml2_formatter.py --compiler mlc_win64.py
```

The self-hosted repository also includes `tests/ml2_native_parser.ml` for native
AST comparisons, syntax negatives, directives and recovery. Windows images can
be built on Linux; executing them requires Windows or Wine. A successful build
alone is not recorded as Windows runtime verification.

See [ML2_GRAMMAR.ebnf](ML2_GRAMMAR.ebnf) for the complete syntax reference.
