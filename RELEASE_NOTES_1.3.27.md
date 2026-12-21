# MiniLang 1.3.27 — embedded resources

Add a `[resources]` table to the project manifest and build with
`mlc --project minilang.toml`. Classic and Modern projects can embed text
and binary files in unpacked Windows x64 and Linux x64 executables and
libraries. The standard library can list and read resources before loading
the image. Resource changes invalidate cached project builds and preserve
the native library ABI.

This release also includes the relocation-safe method dispatch corrections
for native modules added since 1.3.26.

See the [native library and resource guide](docs/NATIVE_LIBRARIES.md) and
the [release verification matrix](docs/reports/release-1.3.27-version-matrix.json).
