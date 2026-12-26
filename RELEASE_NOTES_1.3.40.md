# MiniLang 1.3.40

- Align source locations across compilers so generated iterator code preserves
  the diagnostic location of the user's code.
- Preserve the source location of typed lazy `yield`, explicit `super` calls,
  and safe member access and calls.
- Verify identical executable bytes for 56 fixtures per target across the
  Python reference compiler and both self-hosted pipelines, with each
  compiler run on Windows and Linux. Run the generated programs on both targets.

See the [changelog](CHANGELOG.md) for previous releases.
