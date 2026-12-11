# MiniLang 1.3.26 — managed plugins and class declarations

Windows and Linux x64 hosts can load MiniLang plugins built after the host.
The loader matches compiled dependencies by module identity and ABI before
attaching a plugin to the host runtime. Plugin classes can be instantiated
through `TypeInfo` and passed through typed interface parameters. Ordinary
method-call syntax and `is` support interfaces inherited by the plugin class.
Rebuild plugins with 1.3.26 to enable direct host dispatch.

Classic and Modern now support typed auto-properties, events with
subscribe/unsubscribe methods, and inert function attributes. Native-library
discovery exposes property and event names and attributed functions without
initializing the library.

`shared.loadLibrary(path, true)` defers attachment. Closing before attachment
releases the operating system reference. After attachment, `close()` closes
the library and type handles. The image stays mapped until process exit so
objects, callbacks and other references on the shared heap remain valid.

Both compiler CLIs and the `MINILANG_VERSION` conditional-compilation constant
report 1.3.26. The [OOP and plugin guide](docs/OOP.md) documents the syntax
and lifecycle. The [verification matrix](docs/reports/release-1.3.26-version-matrix.json)
records compiler and package verification, including the scope of runtime
execution and byte comparisons.

## Downloads

The Python reference compiler is distributed as source with its standard
library and examples. Python 3.11 or newer is required.
