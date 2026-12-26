# MiniLang 1.3.43

- Keep floating-point results outside the signed 61-bit integer range in
  floating-point form. Folded and runtime expressions follow the same rule.
- Serialize compiler constants directly as IEEE-754 values. The maximum
  finite binary32 value and binary64 subnormals retain their exact bits.
- Accept decimal exponents in Classic and Modern, including `1.0e40`,
  `1.0e-10` and `2E+12`.

The compiler packages retain the native FFI introduced in 1.3.42.
