---
layout: default
title: MiniLangCompilerPy
description: Python reference and bootstrap compiler for MiniLang.
---

[MiniLang 1.3.47 release](https://github.com/MiniLangProject/MiniLangCompilerPy/releases/tag/v1.3.47) · [Source repository](https://github.com/MiniLangProject/MiniLangCompilerPy)

## Get started

Download the [Python source archive](https://github.com/MiniLangProject/MiniLangCompilerPy/releases/tag/v1.3.47) and extract it. Run the reference compiler with Python 3 on Windows or Linux.

```text
python mlc_win64.py --version
python mlc_win64.py examples/hello.ml2 hello.exe --target windows-x64 -I .
python3 mlc_win64.py examples/hello.ml2 hello --target linux-x64 -I .
```

The [self-hosted compiler](https://minilangproject.github.io/MiniLangCompilerML/) provides ready-to-run native packages.

## Language guides

- [Language reference](LANGUAGE_REFERENCE.md)
- [Classic and Modern syntax](ML2.md)
- [Classes, method overloads, inheritance, `override` and `super`](OOP.md)
- [Platform services](PLATFORM_SERVICES.md)
- [Native libraries and FFI](NATIVE_LIBRARIES.md)
- [Incremental builds](INCREMENTAL_BUILDS.md)

## API reference

- [Standard library](api/std/html/index.html)
- [Self-hosted compiler API](https://minilangproject.github.io/MiniLangCompilerML/api/compiler/html/)
