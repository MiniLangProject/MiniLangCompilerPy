# MiniLang 1.3.44

Fix direct floating-point output from `print` in Classic and Modern on Windows
and Linux x64. Both immediate values such as `1.25` and computed values such as
`3.0 / 7.0` use the same decimal formatting as `str()`.

The regression tests compare the exact output bytes.
