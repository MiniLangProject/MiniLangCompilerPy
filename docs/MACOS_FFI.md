# macOS native interoperability

The ARM64 target emits its C bridges directly. These features require neither
libffi nor a compiler, assembler or executable-memory allocator at runtime.
They are available in both MiniLang compilers on `feature/macos-arm64`.

## Calls through native function pointers

```minilang
// `completion` is a valid native function pointer obtained from an API.
nativeCall(completion, "c:ptr,bool->void", blockPointer, accepted)
```

The second argument is a compile-time C signature. It uses the same scalar
spelling as `nativeCallback`: `i8/u8`, `i16/u16`, `i32/u32`, `i64/u64`, `int`,
`bool`, `ptr/pointer`, `f32`, `double` and a `void` return. Parameters beyond the
integer or floating register banks use the Apple stack convention. `f32` values
are narrowed to C float at the boundary, and return values are widened to the
language's Float representation. Native pointers keep all 64 bits.

Arguments are evaluated once, left to right, and their managed owners remain
rooted across the native call. Each invocation carries its function pointer in
its own frame, so parallel and nested calls do not overwrite a global dispatch
slot. Null pointers and argument type mismatches produce a MiniLang conversion
error. A non-null pointer must still identify executable code with exactly the
declared ABI; the compiler cannot validate a foreign address or prototype.

This explicit function-pointer form currently accepts fixed scalar signatures.
Typed variadic and aggregate calls use `extern function` declarations.

## C structs passed and returned by value

Ordinary `extern struct` declarations can be used as parameters and return types
on macOS ARM64. Fields may be scalar integer types, `bool`, pointers, `f32`,
`f64`/`double`, or another `extern struct`. Nested types may be declared later;
recursive by-value layouts are diagnosed. Managed binary classes are a separate
representation and are not implicitly treated as C structs by value.

```minilang
extern struct Point
  x as double
  y as double
end struct

extern struct Rect
  origin as Point
  size as Point
end struct

extern function inset(rect as Rect, amount as double) from "/path/to/library.dylib" symbol "inset_rect" returns Rect

value = inset(Rect(Point(1.0, 2.0), Point(20.0, 30.0)), 1.5)
print value.origin.x
```

MiniLang values remain normal objects. The call wrapper builds a naturally
aligned native copy in its stack frame, checks every field, and preserves a
precise root frame for the original values and partial results. A native callee
that modifies its by-value copy cannot modify the original MiniLang object.
Results are reconstructed as the declared MiniLang struct, including nested
fields. This also applies to first-class extern functions and to calls omitting
trailing `out` parameters.

The native bridge implements these Apple AArch64 cases:

- Homogeneous floating aggregates (one to four equal `float` or `double`
  members, including nested structs) use consecutive floating registers when
  available. If the required bank is exhausted, the whole aggregate goes on
  the stack.
- Other structs of at most 16 bytes use complete consecutive integer registers
  when available, or a stack copy; a struct is never split between those places.
- Larger non-homogeneous structs pass a pointer to a private native copy.
- Returned homogeneous floating aggregates use `v0` through `v3`; small other
  structs use `x0`/`x1`; larger results use the caller-provided address in `x8`.
- Variadic aggregates use the Apple variadic stack rules. Narrow scalar tail
  arguments still receive the existing C default promotions.

The Darwin layout uses a one-byte `bool`. Use `i32` for an explicitly 32-bit
Boolean field. `i32` represents C `int`; MiniLang's existing FFI spelling `int`
continues to mean a 64-bit native integer. Union, bit-field, fixed-array-member,
packed/alignment-adjusted, vector and nontrivial C++ object layouts are not
inferred from a plain `extern struct`; use an explicit byte buffer/pointer
interface or a C wrapper for those APIs. Native integer conversion retains the
language's existing signed 61-bit value range.

C++ integration uses exported C-compatible wrappers, or explicitly named native
functions whose ABI really matches the supported C declaration. This is not a
C++ compiler frontend: there is no generated C++ name mangling, construction or
destruction, virtual dispatch, RTTI, or cross-language C++ exception handling.

## Capturing closures with a C userdata parameter

C APIs that accept both a callback pointer and userdata can now call an ordinary
capturing MiniLang closure:

```minilang
function makeCounter(start)
  value = start
  function add(delta)
    value = value + delta
    gc_collect()
    return value
  end function
  return nativeCallbackWithContext(add, "c:ptr,i32->i32", 0)
end function

binding = makeCounter(10)
callbackPointer = binding[0]
contextOwner = binding[1]

// A real C registration receives callbackPointer and contextOwner as ptr args.
// This direct invocation demonstrates the same native ABI:
print nativeCall(callbackPointer, "c:ptr,i32->i32", contextOwner, 5)
```

The result is `[callbackPointer, contextOwner]`. The optional third argument is
the zero-based location of the userdata pointer in the **C** signature; its
default is zero. That slot must be `ptr`/`pointer`. The MiniLang callable receives
only the other arguments. Its exact arity is checked when the binding is made
and again at callback dispatch.

Every returned binding owns its own callable and captures. Instances created at
the same source location may share immutable callback code while keeping fully
independent captured state. No global mutable callback slot, finite trampoline
pool or executable heap allocation is needed. A callback arriving on a foreign
pthread temporarily attaches a managed thread/root context; nested callbacks
reuse the existing context.

**Lifetime:** Keep the entire binding (or at least `contextOwner`) reachable
until the native API has unregistered it and all in-flight callbacks have
returned. Passing an address to C does not make C a managed GC owner. After
unregistering and waiting, releasing the binding is sufficient for ordinary GC;
there is no permanently pinned registry entry to remove. Calls sharing mutable
captures across threads require the same synchronization as other MiniLang
shared state.

C APIs without a userdata parameter still use a statically named
`nativeCallback`. Objective-C Blocks have their separate copy/dispose ownership
contract. This API does not silently convert arbitrary closures to either form.
Unhandled callback errors and incompatible C return types keep the existing
explicit callback-failure behavior.

## Validation and sources

The Python compiler repository contains `tests/test_darwin_indirect.py`,
`tests/test_darwin_aggregate.py` and `tests/test_darwin_context_callbacks.py`.
They run generated A64 with independent register/stack expectations. Set
`MINILANG_MACOS_ML_COMPILER` to a current Linux or macOS self-hosted compiler
executable to run both compiler implementations. Tests cover
register exhaustion, HFA and `x8` results, native-copy isolation, native GC
reentry, high-bit pointers, foreign callbacks and independent mutable captures.
The layout diagnostic gate also preserves Windows/Linux/Minux rejection of
nested extern fields and rejects managed `string`, `array` and `bytes` fields
inside ordinary C structs on every target.

`tests/macos_ffi_smoke.ml` is the native acceptance fixture: real libSystem
`div`/`lldiv` struct results, `qsort_r` with independent capturing closures and
GC reentry, `nativeCall`, and CoreGraphics `CGRectUnion` with nested HFAs. Both
compilers compile it to Mach-O. Actual Apple loader/framework acceptance remains
a separate native-Mac gate; compiling this fixture is not a native execution
result.

ABI references:

- [Apple: Writing ARM64 code for Apple platforms](https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms)
- [Arm: Procedure Call Standard for AArch64, argument and result rules](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)
