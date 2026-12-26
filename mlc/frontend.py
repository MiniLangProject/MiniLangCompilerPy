"""Load Classic or Modern source into the shared MiniLang semantic AST.

The AST/Classic frontend is discovered beside the input file, in the historical
project root, or in the current directory; the packaged ``mlc.minilang_parser``
is the fallback. Modern adds its own lexer and parser without replacing the
selected AST classes. Each source file chooses its grammar independently.
"""

from __future__ import annotations

import importlib.util
import os
import marshal
import hashlib
import sys
import types
from typing import Any, List, Tuple

# Cache loaded frontend modules by their absolute file path.
_CACHE: dict[str, Any] = {}


def _load_module_from_path(py_path: str) -> Any:
    """Load a Python module from an explicit file path.

    The module is cached by its absolute path. To avoid name collisions, a
    deterministic-but-unique module name is generated from the file path hash.

    Args:
        py_path: Path to the ``minilang_parser.py`` frontend file.

    Returns:
        The loaded Python module object.

    Raises:
        ImportError: If the module cannot be loaded from the given path.
    """

    py_path_abs = os.path.abspath(py_path)
    cached = _CACHE.get(py_path_abs)
    if cached is not None:
        return cached

    mod_name = f"minilang_{abs(hash(py_path_abs))}"
    spec = importlib.util.spec_from_file_location(mod_name, py_path_abs)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load minilang frontend from: {py_path_abs}")

    module = importlib.util.module_from_spec(spec)
    # Current standalone parser overrides share the compiler support modules.
    module.__package__ = __package__

    # Ensure dataclasses / typing lookups can find the module under its generated name.
    sys.modules[mod_name] = module

    spec.loader.exec_module(module)  # type: ignore[attr-defined]
    _CACHE[py_path_abs] = module
    return module


def load_minilang_frontend(input_path: str) -> Any:
    """Resolve and load the MiniLang frontend module for a given input file.

    Args:
        input_path: Path to the ``.ml`` or ``.ml2`` file being compiled.

    Returns:
        The loaded ``minilang`` module (either from a discovered ``minilang_parser.py``
        file or via regular import as a last resort).
    """

    # 1) minilang_parser.py located one directory above the input file.
    ml_dir = os.path.dirname(os.path.abspath(input_path))
    cand1 = os.path.join(ml_dir, "minilang_parser.py")
    if os.path.isfile(cand1):
        return _load_module_from_path(cand1)

    # 2) project root relative to this file (historical layout support).
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, os.pardir))
    cand2 = os.path.join(root, "minilang_parser.py")
    if os.path.isfile(cand2):
        return _load_module_from_path(cand2)

    # 2b) fallback: cwd
    cand3 = os.path.join(os.getcwd(), "minilang_parser.py")
    if os.path.isfile(cand3):
        return _load_module_from_path(cand3)

    # 3) last resort: normal import (might come from site-packages)
    from mlc import minilang_parser

    return minilang_parser


def normalize_code_for_tokenizer(code: str) -> str:
    """Normalize source code for tokenization.

    Currently this only rewrites *binary minus* cases where a digit follows
    immediately, e.g. ``x-1`` becomes ``x - 1``.

    Constraints:
        - Never touches string literals.
        - Never touches ``//`` line comments.
        - Keeps unary negatives intact: ``-1``, ``2*-3``, ``(-4)``, etc.

    Args:
        code: Raw MiniLang source.

    Returns:
        A normalized source string.
    """

    out: list[str] = []
    n = len(code)
    i = 0

    in_string = False
    in_line_comment = False
    escape = False

    def prev_nonspace_char(out_list: list[str]) -> str:
        j = len(out_list) - 1
        while j >= 0 and out_list[j].isspace():
            j -= 1
        return out_list[j] if j >= 0 else ""

    def is_exponent_sign(pos: int) -> bool:
        if pos < 2 or code[pos - 1] not in "eE":
            return False
        j = pos - 2
        if not code[j].isdigit():
            return False
        while j >= 0 and (code[j].isdigit() or code[j] == "."):
            j -= 1
        return j < 0 or not (code[j].isalnum() or code[j] == "_")

    while i < n:
        c = code[i]

        # Handle line comments
        if in_line_comment:
            out.append(c)
            if c == "\n":
                in_line_comment = False
            i += 1
            continue

        # Enter line comment (only when not in string)
        if not in_string and c == "/" and i + 1 < n and code[i + 1] == "/":
            out.append(c)
            out.append(code[i + 1])
            i += 2
            in_line_comment = True
            continue

        # Handle string literals (double quotes)
        if in_string:
            out.append(c)
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == '"':
                in_string = False
            i += 1
            continue

        # Enter string
        if c == '"':
            out.append(c)
            in_string = True
            i += 1
            continue

        # Rewrite: "-" followed by digit, where the previous non-space char can end an expr.
        if c == "-" and i + 1 < n and code[i + 1].isdigit() and not is_exponent_sign(i):
            p = prev_nonspace_char(out)
            # Expression-ending chars: identifier/number (alnum/_), ')' or ']'
            if p.isalnum() or p == "_" or p in (")", "]"):
                # Ensure space before '-'
                if out and not out[-1].isspace():
                    out.append(" ")
                out.append("-")
                # Ensure space after '-'
                if i + 1 < n and not code[i + 1].isspace():
                    out.append(" ")
                i += 1
                continue

        # Default: copy char
        out.append(c)
        i += 1

    return "".join(out)


def source_syntax(input_path: str, syntax: str = "auto") -> str:
    """Select a surface grammar without changing the shared semantic frontend."""
    if syntax not in ("auto", "classic", "modern"):
        raise ValueError(f"unknown MiniLang syntax: {syntax!r}; expected auto, classic or modern")
    if syntax != "auto":
        return syntax
    return "modern" if os.path.splitext(input_path)[1].lower() == ".ml2" else "classic"


def read_source(input_path: str, *, syntax: str = "auto") -> str:
    """Read the exact Modern text, or retain Classic's established normalization."""
    dialect = source_syntax(input_path, syntax)
    with open(input_path, "r", encoding="utf-8", newline="" if dialect == "modern" else None) as source_file:
        source = source_file.read()
    return source if dialect == "modern" else normalize_code_for_tokenizer(source)


def _grammar(minilang_mod: Any, dialect: str) -> tuple[Any, Any, Any]:
    if dialect == "modern":
        from . import minilang_parser
        if minilang_mod is minilang_parser:
            from . import modern_lexer, modern_parser
        else:
            # Keep the documented external Classic frontend override usable in
            # mixed projects. Load our Modern grammar against that exact AST
            # module in an isolated package, without replacing global imports.
            package_name = f"_minilang_modern_{id(minilang_mod)}"
            if package_name not in sys.modules:
                package = types.ModuleType(package_name)
                package.__path__ = [os.path.dirname(__file__)]
                sys.modules[package_name] = package
                sys.modules[package_name + ".minilang_parser"] = minilang_mod
            modern_lexer = importlib.import_module(package_name + ".modern_lexer")
            modern_parser = importlib.import_module(package_name + ".modern_parser")
        return modern_parser, modern_lexer.tokenize, modern_parser.preprocess_compile_directives
    return minilang_mod, minilang_mod.tokenize, getattr(minilang_mod, "preprocess_compile_directives", None)


def _attach_source(error: BaseException, input_path: str, code: str) -> None:
    if getattr(error, "pos", None) is not None:
        try:
            error.filename = input_path
            error.source = code
        except (AttributeError, TypeError):
            pass


def _record_source(minilang_mod: Any, input_path: str, code: str, dialect: str) -> None:
    identities = getattr(minilang_mod, "_incremental_source_ids", None)
    if identities is not None:
        identities[input_path] = hashlib.sha256((dialect + "\0" + code).encode("utf-8")).hexdigest()


def _cached_tokens(minilang_mod: Any, parser_mod: Any, tokenize: Any, source: str, dialect: str) -> Any:
    cache_root = getattr(minilang_mod, "_incremental_cache_dir", None)
    # Small files are cheaper to tokenize than to read a persistent arena.
    if not cache_root or len(source) < 65536:
        return tokenize(source)
    directory = os.path.join(cache_root, "tokens-py-v3")
    path = ""
    try:
        # Modern uses the Classic AST and directive evaluator as well as its own
        # lexer/parser. Every one of those sources participates in the identity.
        paths = {getattr(minilang_mod, "__file__", ""), getattr(parser_mod, "__file__", "")}
        lexer_mod = sys.modules.get(tokenize.__module__)
        paths.add(getattr(lexer_mod, "__file__", ""))
        compiler = hashlib.sha256()
        for parser_path in sorted(paths):
            with open(parser_path, "rb") as parser_file:
                compiler.update(parser_path.encode("utf-8") + b"\0" + parser_file.read())
        key = hashlib.sha256((dialect + "\0" + compiler.hexdigest() + "\0" +
                              str(sys.version_info[:2]) + "\0" + source).encode("utf-8")).hexdigest()
        path = os.path.join(directory, key + ".mtok")
        if os.path.getsize(path) <= 64 * 1024 * 1024:
            with open(path, "rb") as cache_file:
                raw = cache_file.read()
            if raw[:8] == b"MLCPTOK3" and raw[8:40] == hashlib.sha256(raw[40:]).digest():
                rows = marshal.loads(raw[40:])
                if isinstance(rows, list) and rows and all(
                    isinstance(row, tuple) and len(row) == 6
                    and isinstance(row[0], str) and isinstance(row[1], str)
                    and type(row[2]) is int and 0 <= row[2] <= len(source)
                    and type(row[3]) is bool
                    and (row[4] is None or isinstance(row[4], str))
                    and type(row[5]) is int and row[2] <= row[5] <= len(source)
                    for row in rows
                ) and rows[-1][:3] == ("EOF", "", len(source)):
                    tokens = []
                    for kind, value, pos, escaped, spelling, end in rows:
                        token = minilang_mod.Token(kind, value, pos)
                        if dialect == "modern":
                            token.escaped, token.modern_spelling, token.end = escaped, spelling, end
                        tokens.append(token)
                    return tokens
    except (OSError, ValueError, TypeError, UnicodeError, EOFError):
        pass
    tokens = tokenize(source)
    try:
        if not path:
            return tokens
        os.makedirs(directory, exist_ok=True)
        temp_path = path + f".{os.getpid()}.tmp"
        payload = marshal.dumps([(tok.kind, tok.value, tok.pos,
                                  bool(getattr(tok, "escaped", False)),
                                  getattr(tok, "modern_spelling", None),
                                  tok.end if isinstance(getattr(tok, "end", None), int) else tok.pos) for tok in tokens])
        with open(temp_path, "wb") as cache_file:
            cache_file.write(b"MLCPTOK3" + hashlib.sha256(payload).digest() + payload)
        os.replace(temp_path, path)
    except OSError:
        pass
    return tokens


def parse_program(minilang_mod: Any, input_path: str, *, apply_function_contracts: bool = True,
                  syntax: str = "auto") -> tuple[str, Any]:
    """Parse one file with either grammar into the existing MiniLang AST.

    ``syntax`` is an explicit choice for this file only. Module loaders must
    pass ``auto`` for imports so a forced entry grammar cannot leak into them.
    Modern positions refer to the unmodified source, including CRLF pairs.
    """
    dialect = source_syntax(input_path, syntax)
    code = read_source(input_path, syntax=dialect)
    _record_source(minilang_mod, input_path, code, dialect)
    parser_mod, tokenize, preprocess = _grammar(minilang_mod, dialect)
    try:
        source_for_tokens = preprocess(code, input_path) if callable(preprocess) else code
        tokens = _cached_tokens(minilang_mod, parser_mod, tokenize, source_for_tokens, dialect)
        if not apply_function_contracts:
            parser = parser_mod.Parser(tokens, code, input_path, apply_function_contracts=False)
        elif dialect == "modern":
            parser = parser_mod.Parser(tokens, code, input_path)
        else:
            try:
                parser = parser_mod.Parser(tokens, code, input_path)
            except TypeError:
                # Preserve compatibility with externally supplied Classic frontends.
                parser = parser_mod.Parser(tokens)
        return code, parser.parse_program()
    except Exception as error:
        _attach_source(error, input_path, code)
        raise


def parse_program_keepgoing(minilang_mod: Any, input_path: str, *, max_errors: int = 50,
                            syntax: str = "auto") -> Tuple[str, Any, List[BaseException]]:
    """Parse one file and collect syntax diagnostics in its selected grammar."""
    dialect = source_syntax(input_path, syntax)
    code = read_source(input_path, syntax=dialect)
    _record_source(minilang_mod, input_path, code, dialect)
    parser_mod, tokenize, preprocess = _grammar(minilang_mod, dialect)
    try:
        source_for_tokens = preprocess(code, input_path) if callable(preprocess) else code
        tokens = _cached_tokens(minilang_mod, parser_mod, tokenize, source_for_tokens, dialect)
        if dialect == "modern":
            parser = parser_mod.Parser(tokens, code, input_path, collect_errors=True, max_errors=int(max_errors))
        else:
            try:
                parser = parser_mod.Parser(tokens, code, input_path, collect_errors=True, max_errors=int(max_errors))
            except TypeError:
                parser = parser_mod.Parser(tokens, code, input_path)
        program = parser.parse_program()
    except Exception as error:
        _attach_source(error, input_path, code)
        return code, [], [error]
    errors = list(getattr(parser, "errors", []) or [])
    for error in errors:
        _attach_source(error, input_path, code)
    return code, program, errors
