# MiniLang 1.3.42

Windows x64 and Linux x64 support typed native calls through runtime addresses
and typed callbacks into MiniLang. Both features work in Classic and Modern.

- Use `nativeCall(address, "i32(ptr,u32)", ...)` to call a function obtained from
  a dynamic symbol or a native function table. The compiler marshals register
  and stack arguments and keeps managed buffers live during the call.
- Use `nativeCallback(handler, "i32(ptr,ptr,ptr)")` to obtain a callback address.
  Callbacks are supported in executables and loaded MiniLang modules. The
  existing `wndproc` mode is also supported.

See [typed native calls and callbacks](docs/NATIVE_LIBRARIES.md#typed-native-calls-and-callbacks)
for examples, types, and lifetime rules.
