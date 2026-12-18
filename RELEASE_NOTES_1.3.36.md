# MiniLang 1.3.36

## Fixes

- `--emit library` imports keep the fixed-width fields of binary structs.
  Decoding library metadata mapped every `field_types` entry through the managed
  type mapping, so the `f32`/`f64` carrier fields of `std.bytes` became
  `__ml_native_number` and the binary layout validation that runs afterwards
  rejected the importing module:

  ```
  CompileError: binary struct std.bytes._CarrierF32: unsupported or optional field type '__ml_native_number'
  ```

  The decoder now normalizes only function contracts, type guards and declared
  local types, exactly like the emit side and like the self-hosted compiler.
  A library that exports functions using `std.bytes` float accessors can be
  imported by another library or program again.

- Both compilers report `MiniLang Compiler 1.3.36`.

## Tests

- The Python unified suite gains the `library imports keep binary struct field
  layouts` case. A producer library exports a function that reads an `f32`
  through `std.bytes` and a second library imports it; the case fails on 1.3.35
  and passes on 1.3.36. The existing `std library consumer keeps a unique native
  copy ABI` gate still passes.
- The parity corpus is unchanged. The same thirteen programs still build to
  byte-identical images on both backends because the fix only touches library
  metadata decoding.

## Documentation

- `docs/api/` stays at the 1.3.34 reference. It is regenerated with MiniDoc
  0.5.0, which is not available in this environment.
