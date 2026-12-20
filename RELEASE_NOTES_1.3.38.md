# MiniLang 1.3.38

- Validate the segment layout, dynamic table and relocation spans before packing
  a Linux x64 shared object. The packed file uses program headers for loading
  and restores the original section headers and bytes on unpack.
- Terminate the Linux process with status 127 if the shared-object startup stub
  cannot verify, decompress or protect its code, including loads from a worker
  thread.
- Bound the Linux float formatter's scan and handle multibyte locale radix
  characters while preserving the MiniLang decimal format.
- Index source line breaks once per file in the Python backend for debug
  locations on rewritten nodes.
- Keep shell scripts directly runnable from Windows checkouts mounted in WSL.
- Correct the expected output and diagnostic in three Python regression checks.

The regression suites still report three failures present in 1.3.37, covering
packed-array dispatch, proven type-check elision and numeric type flow.

See the [changelog](CHANGELOG.md) for previous releases.
