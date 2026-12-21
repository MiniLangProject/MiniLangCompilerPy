# MiniLang 1.3.39

- Fix packed-array method dispatch in namespace-only files. A bare `len(...)`
  inside `Int32Array.len()` resolves as the builtin call, while
  `values.len()` still dispatches to the instance method.
- Keep compiler-inserted legacy type checks on the root validator. Explicit
  `typeof` calls still resolve within their namespace. Fixed `var` bindings
  continue to check the actual value type.
- Honor lexical callables named `toFloat`. Type flow applies builtin
  return facts only when the builtin resolves, so custom conversions and
  type queries keep their actual results.
- Exercise all three regressions in both compilers. The regression matrix
  checks generated code, byte parity and native execution on Windows and Linux.

`language_type_guard_object` still produces different bytes across backends.
Each backend matches its own 1.3.38 output and passes the runtime test on
Windows and Linux.

See the [changelog](CHANGELOG.md) for previous releases.
