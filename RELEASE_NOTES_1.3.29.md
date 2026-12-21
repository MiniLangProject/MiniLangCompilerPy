# MiniLang 1.3.29

Add an optional `[metadata]` table to a project manifest.

```toml
[metadata]
name = "Example App"
description = "A MiniLang desktop application"
version = "1.2.3"
copyright = "© Example Author"
```

Build with `--project minilang.toml` to see the fields under **Properties → Details**
in Windows Explorer. The version applies to both the file and product. Every
field is optional, and the Windows file version defaults to `0.0.0.0` when other
metadata is present. Use one to four decimal version components from `0` through
`65535`. Linux and MinUX output omits the metadata.

The Python and self-hosted compilers use the same DWARF source ranges and ELF
debug-section layout. Regression checks compare output bytes across the
compilers, both native build modes, and cached and uncached project builds.
