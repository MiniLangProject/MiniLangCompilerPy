# MiniLang 1.3.45

- Windows FFI gives every `wstr` argument its own UTF-16 buffer for the
  duration of the native call. This covers concurrent and nested calls,
  callbacks, and calls with multiple wide-string arguments.
- `std.string.isDigitAscii`, `isAlphaAscii` and `isAlnumAscii` correctly
  recognize ASCII digits and letters. Empty strings, multi-character strings,
  non-ASCII characters, and non-string values return false.
