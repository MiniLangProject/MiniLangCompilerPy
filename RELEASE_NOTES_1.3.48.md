# MiniLang 1.3.48

This release expands the standard library shared by both compiler implementations.

- Create directory trees, inspect filesystem metadata and use exclusive
  temporary files. Buffered readers support sequential bytes and UTF-8 lines
  with explicit size limits.
- Start executables directly on Windows and Linux with argument arrays and
  separate stdout and stderr streams. The child handle provides polling,
  waiting and termination.
- Decode and encode DEFLATE, zlib and gzip, and read stored or compressed
  entries from classic ZIP archives.
- Parse HTTP URLs and use the HTTP/HTTPS client with streamed response
  bodies, native TLS verification and bounded collection.
- Validate and iterate UTF-8 scalars, parse CLI options, and use CSV, TOML,
  RFC 3339 timestamps and level-filtered logging.

See [platform services and standard-library utilities](docs/PLATFORM_SERVICES.md)
for API signatures and target support.
