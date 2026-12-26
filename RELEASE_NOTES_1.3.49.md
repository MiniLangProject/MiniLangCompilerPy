# MiniLang 1.3.49

Both compilers now reserve the Windows executable callback TLS slot during
program planning, before the per-module initialization guards. Version 1.3.48
could place this slot on different sides of the guard slots, producing distinct
data offsets and RIP-relative references in otherwise equivalent executables.

The regression matrix now covers the language-extensions fixture with both
compilers and the monolithic and object-pipeline modes.
