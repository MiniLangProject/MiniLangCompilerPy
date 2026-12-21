"""High-level module loading, ABI validation, PE compilation and CLI entrypoints."""

from __future__ import annotations

import argparse
import io
import re
import os
import stat
import struct
import sys
import ctypes
import tempfile
import copy
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from mlc.codegen import Codegen
from .errors import CompileError, Diagnostic, MultiCompileError
from .frontend import load_minilang_frontend, parse_program, parse_program_keepgoing, read_source
from .minilang_parser import ParseError, parse_compile_define_specs, typed_array_code
from .pe import PEBuilder, build_base_relocations, build_idata, KERNEL32, MSVCRT
from .resources import append_resources
from .project import ProjectError, expand_project_args, fingerprint as project_fingerprint, restore as project_restore, store as project_store
from .tools import u32, u64, extern_library_label_token
from . import library, packing


COMPILER_VERSION = "1.3.39"
COMPILER_VERSION_TEXT = f"MiniLang Compiler {COMPILER_VERSION}"


# Reserved identifiers cannot be used as `import ... as <alias>` (and are generally
# protected elsewhere in codegen).
_RESERVED_IDENTIFIERS = {"try", "error"}


# ---------------- CLI helpers ----------------

_SIZE_SUFFIXES = {
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024 ** 2,
    "mb": 1024 ** 2,
    "mib": 1024 ** 2,
    "g": 1024 ** 3,
    "gb": 1024 ** 3,
    "gib": 1024 ** 3,
    "t": 1024 ** 4,
    "tb": 1024 ** 4,
    "tib": 1024 ** 4,
}

# Shared with the self-hosted parser: leave room for 64-KiB rounding within
# MiniLang's positive signed-61-bit integer range. Never truncate CLI sizes
# when encoding native immediates, even if an OS would reject the reservation.
MAX_SIZE_BYTES = (1 << 60) - 65536

def parse_size(s: str) -> int:
    """Parse byte sizes like '256m', '16mb', '4096'.

    Uses binary units (KiB/MiB/GiB) for k/m/g/t suffixes.
    """
    raw = str(s).strip(" \t\r\n\v\f").replace("_", "")
    # Validate before case folding: Unicode Kelvin sign lowercases to ASCII k,
    # while the native parser deliberately accepts ASCII suffixes only.
    if not raw.isascii():
        raise argparse.ArgumentTypeError(f"invalid size: {s!r}")
    raw = raw.lower()
    m = re.fullmatch(r"([0-9]+)([a-z]+)?", raw)
    if not m:
        raise argparse.ArgumentTypeError(f"invalid size: {s!r}")
    # Bound the decimal text before int() as well (including Python's own
    # decimal-conversion limit); arbitrarily many leading zeroes are harmless.
    digits = m.group(1).lstrip("0") or "0"
    if len(digits) > len(str(MAX_SIZE_BYTES)):
        raise argparse.ArgumentTypeError(f"size exceeds maximum {MAX_SIZE_BYTES}: {s!r}")
    n = int(digits)
    suf = m.group(2) or "b"
    if suf not in _SIZE_SUFFIXES:
        raise argparse.ArgumentTypeError(
            f"invalid size suffix: {suf!r} (use k/m/g/t, kb/mb/gb/tb, or bytes)"
        )
    out = n * _SIZE_SUFFIXES[suf]
    if out <= 0:
        raise argparse.ArgumentTypeError(f"size must be > 0: {s!r}")
    if out > MAX_SIZE_BYTES:
        raise argparse.ArgumentTypeError(f"size exceeds maximum {MAX_SIZE_BYTES}: {s!r}")
    return out



def _parse_subsystem(value: str) -> int:
    raw = str(value).strip().lower()
    mapping = {
        "console": 3,
        "cui": 3,
        "windows": 2,
        "window": 2,
        "gui": 2,
    }
    if raw not in mapping:
        raise argparse.ArgumentTypeError(
            f"invalid subsystem: {value!r} (use console/cui or windows/window/gui)"
        )
    return mapping[raw]

# ---------------- imports / multi-file loader ----------------

def _flatten_program(program: Any) -> List[Any]:
    """Return a flat list of statements from the parser output."""
    if isinstance(program, list):
        return program
    for attr in ("stmts", "statements", "body"):
        if hasattr(program, attr):
            v = getattr(program, attr)
            if isinstance(v, list):
                return v
    return [program]


def _is_import_stmt(ml: Any, st: Any) -> bool:
    n = type(st).__name__
    if n in ("Import", "ImportStmt"):
        return True
    for tname in ("Import", "ImportStmt"):
        t = getattr(ml, tname, None)
        if t is not None and isinstance(st, t):
            return True
    return False


def _import_path(st: Any) -> str:
    for attr in ("path", "filename", "file", "value", "name"):
        if hasattr(st, attr):
            v = getattr(st, attr)
            if isinstance(v, str):
                return v
    raise CompileError("Import statement missing path")



def _node_pos(node: Any) -> Optional[int]:
    return getattr(node, 'pos', None) or getattr(node, '_pos', None)


def _node_filename(node: Any) -> Optional[str]:
    return getattr(node, 'filename', None) or getattr(node, '_filename', None)


def _pos_to_line_col(code: str, pos: int) -> tuple[int, int]:
    """Convert a byte/char offset (pos) into 1-based (line, col)."""
    if pos < 0:
        return 1, 1
    # Fast path: count newlines before pos.
    line = code.count("\n", 0, min(pos, len(code))) + 1
    last_nl = code.rfind("\n", 0, min(pos, len(code)))
    col = (pos - last_nl) if last_nl >= 0 else (pos + 1)
    return line, max(1, col)


def _pretty_path(p: str, root: str) -> str:
    """Prefer a short, stable display path (relative to entry root when possible)."""
    try:
        rp = os.path.realpath(os.path.abspath(p))
        rr = os.path.realpath(os.path.abspath(root))
        # Only relpath when it doesn't get weird.
        rel = os.path.relpath(rp, rr)
        if not rel.startswith('..' + os.sep) and rel != '..':
            return rel.replace('\\', '/')
        return rp.replace('\\', '/')
    except Exception:
        return str(p).replace('\\', '/')


@dataclass(frozen=True)
class _ImportEdge:
    """One module-graph edge retained for cycle and resolution diagnostics."""

    importer: str          # absolute path of importing file
    requested: str         # normalized requested path (e.g. "foo/bar.ml")
    resolved: str          # absolute resolved path
    pos: Optional[int]     # pos of the import statement in importer
    filename: str          # filename for diagnostics (usually importer)
    module: Optional[str] = None   # if module-style import, the dotted name (foo.bar)
    alias: Optional[str] = None    # optional `as alias`


def _is_abs_like(p: str) -> bool:
    # os.path.isabs doesn't treat 'C:\x' as absolute on POSIX.
    if os.path.isabs(p):
        return True
    if re.match(r"^[a-zA-Z]:[\\/]", p or ''):
        return True
    if p.startswith('\\\\') or p.startswith('//'):
        return True
    return False



def _resolve_import(requested: str, *, base_dir: str, include_dirs: List[str], module: Optional[str] = None,
                    target: str = "windows-x64", native_include_dirs=None) -> tuple[Optional[str], List[str], List[str], Optional[str], Optional[str]]:
    """Resolve an import to an absolute path.

    Search order:
      1) absolute path (if requested is absolute)
      2) <importer_dir>/<requested>
      3) each <include_dir>/<requested> in order

    Returns (resolved_abs_path_or_none, tried_paths, matching_paths, resolved_kind, resolved_root).

    resolved_kind is one of:
      - "abs"     : requested path was absolute (no stable package<->path mapping)
      - "rel"     : resolved via <importer_dir>/<requested>
      - "include" : resolved via one of the -I/--import-path roots
    resolved_root is the corresponding root directory for "rel"/"include", else None.
    """
    tried: List[str] = []
    origins: Dict[str, tuple[str, Optional[str]]] = {}

    def add_cand(p: str, *, kind: str, root: Optional[str]):
        ap = os.path.realpath(os.path.abspath(os.path.normpath(p)))
        if ap not in tried:
            tried.append(ap)
            origins[ap] = (kind, root)

    # A dotted module has no surface-language preference. Explicit quoted
    # filenames retain their exact spelling, including the requested suffix.
    candidates = [requested]
    if module:
        stem = module.replace(".", os.sep)
        candidates = [stem + ".ml", stem + ".ml2"]
        from .native_module import import_candidates
        candidates.extend(import_candidates(module, target))
    for candidate in candidates:
        if _is_abs_like(candidate):
            add_cand(candidate, kind="abs", root=None)
        else:
            base_abs = os.path.realpath(os.path.abspath(base_dir))
            add_cand(os.path.join(base_abs, candidate), kind="rel", root=base_abs)
            for inc in include_dirs:
                inc_abs = os.path.realpath(os.path.abspath(inc))
                add_cand(os.path.join(inc_abs, candidate), kind="include", root=inc_abs)

    matches = [ap for ap in tried if os.path.exists(ap)]
    # Explicit binary include roots take priority over deployed copies beside
    # the executable. Quoted library filenames retain importer-relative lookup.
    # Source/source and source/binary ambiguity remains an error as before.
    if matches and all(path.lower().endswith(('.dll', '.so')) for path in matches):
        if module:
            preferred = [os.path.realpath(os.path.abspath(path)) for path in (native_include_dirs or [])]
            def native_priority(path):
                kind, root = origins[path]
                return (preferred.index(root) if kind == 'include' and root in preferred else len(preferred), tried.index(path))
            matches.sort(key=native_priority)
        matches = matches[:1]
    resolved = matches[0] if matches else None
    if not resolved:
        return None, tried, matches, None, None
    kind, root = origins.get(resolved, (None, None))  # type: ignore[assignment]
    return resolved, tried, matches, kind, root


def _path_to_package(rel_path: str) -> Optional[str]:
    """Convert a relative filesystem path (like foo/bar.ml) into a dotted package name (foo.bar)."""
    rp = rel_path.replace('\\', '/').lstrip('./')
    # no stable mapping if parent traversal is involved
    if rp.startswith('../') or '/..' in rp:
        return None
    base, ext = os.path.splitext(rp)
    if ext.lower() in ('.ml', '.ml2', '.dll', '.so'):
        rp = base
        if ext.lower() == '.so':
            directory, name = os.path.split(rp)
            if name.startswith('lib') and len(name) > 3:
                rp = os.path.join(directory, name[3:]).replace('\\', '/')
    if not rp:
        return None
    parts = [p for p in rp.split('/') if p and p not in ('.', '..')]
    if not parts:
        return None
    return '.'.join(parts)


def _expected_package_for_file(abs_path: str, *, resolved_kind: Optional[str], resolved_root: Optional[str]) -> Optional[str]:
    """Best-effort expected package name derived from where the file was found.

    We only enforce this when the file was resolved via a stable root ("include" or "rel" without '..').
    """
    if resolved_kind not in ("rel", "include") or not resolved_root:
        return None
    try:
        rel = os.path.relpath(abs_path, resolved_root)
    except Exception:
        return None
    return _path_to_package(rel)

def _is_decl_stmt(ml: Any, st: Any) -> bool:
    """Return True if `st` is allowed at top-level of imported modules (declaration-only)."""
    n = type(st).__name__
    decl_names = (
        "FunctionDef", "StructDef", "InterfaceDef", "EnumDef",
        "NamespaceDef", "NamespaceDecl",
        # extern declarations (Step 4/5)
        "ExternFunctionDef", "ExternFunctionDecl",
        # const/global bindings in libraries (Step 10)
        'ConstDecl', 'Assign', 'SynchronizedDecl',
    )
    if n in decl_names:
        return True
    for tname in decl_names:
        t = getattr(ml, tname, None)
        if t is not None and isinstance(st, t):
            return True
    return False


# ---------------- constexpr helpers (Step 3) ----------------

_CONSTEXPR_BINOPS = {
    'or', 'and',
    '|', '^', '&',
    '==', '!=', '>', '<', '>=', '<=',
    '<<', '>>',
    '+', '-', '*', '/', '%', 'div',
}

_CONSTEXPR_UNOPS = {'-', '~', 'not'}


def _expr_to_qualname(ml: Any, expr: Any) -> Optional[str]:
    """Return dotted qualname if expr is a simple member chain (Var/Member), else None."""
    var_cls = getattr(ml, 'Var', None)
    mem_cls = getattr(ml, 'Member', None)
    if var_cls is not None and isinstance(expr, var_cls):
        nm = getattr(expr, 'name', None)
        return nm if isinstance(nm, str) else None
    if mem_cls is not None and isinstance(expr, mem_cls):
        tgt = getattr(expr, 'target', None)
        seg = getattr(expr, 'name', None)
        base = _expr_to_qualname(ml, tgt)
        if base is None or not isinstance(seg, str):
            return None
        return f"{base}.{seg}"
    return None


def _is_constexpr_expr(ml: Any, expr: Any) -> bool:
    """Syntactic constexpr check.

    Used to ensure imported modules remain declaration-only: we only allow
    side-effect free initializers at top-level / inside namespaces.
    """
    if expr is None:
        return False

    # literals
    for lit in ('Num', 'Str', 'Bool'):
        cls = getattr(ml, lit, None)
        if cls is not None and isinstance(expr, cls):
            return True

    # name references (resolved later)
    var_cls = getattr(ml, 'Var', None)
    if var_cls is not None and isinstance(expr, var_cls):
        return True

    # qualified member references like Foo.Bar.Baz
    if _expr_to_qualname(ml, expr) is not None:
        return True

    # unary
    un_cls = getattr(ml, 'Unary', None)
    if un_cls is not None and isinstance(expr, un_cls):
        op = getattr(expr, 'op', None)
        rhs = getattr(expr, 'right', None)
        return (op in _CONSTEXPR_UNOPS) and _is_constexpr_expr(ml, rhs)

    # binary
    bin_cls = getattr(ml, 'Bin', None)
    if bin_cls is not None and isinstance(expr, bin_cls):
        op = getattr(expr, 'op', None)
        if op not in _CONSTEXPR_BINOPS:
            return False
        return _is_constexpr_expr(ml, getattr(expr, 'left', None)) and _is_constexpr_expr(ml, getattr(expr, 'right', None))

    return False


def _check_decl_only_recursive(ml: Any, st: Any, *, module_path: str) -> None:
    """Raise CompileError if `st` (or any nested stmt in a namespace) violates declaration-only rules.

    Imported modules are libraries and must not contain executable statements at top-level.
    Namespace bodies are not functions, so they are treated like top-level as well.
    """
    if st is None:
        return

    # Namespace blocks may nest; their body must also be declaration-only.
    ns_cls = getattr(ml, "NamespaceDef", None)
    if type(st).__name__ == "NamespaceDef" or (ns_cls is not None and isinstance(st, ns_cls)):
        body = getattr(st, "body", None)
        if isinstance(body, list):
            for ch in body:
                _check_decl_only_recursive(ml, ch, module_path=module_path)
        return

    # Step 3: imported-module initializers must be constexpr
    const_cls = getattr(ml, 'ConstDecl', None)
    if const_cls is not None and isinstance(st, const_cls):
        ex = getattr(st, 'expr', None)
        if not _is_constexpr_expr(ml, ex):
            raise CompileError(
                f"Imported module const initializer must be constexpr: {module_path}",
                pos=_node_pos(st),
                filename=_node_filename(st) or module_path,
            )
        return

    assign_cls = getattr(ml, 'Assign', None)
    if assign_cls is not None and isinstance(st, assign_cls):
        # Imported-module globals are initialized at runtime before main(args).
        # Only `const`/enum values stay under constexpr rules here.
        return

    enum_cls = getattr(ml, 'EnumDef', None)
    if enum_cls is not None and isinstance(st, enum_cls):
        vals = list(getattr(st, 'values', []) or [])
        if any(v is not None for v in vals):
            for vx in vals:
                if vx is None:
                    # missing values are allowed (auto-fill happens later)
                    continue
                if not _is_constexpr_expr(ml, vx):
                    raise CompileError(
                        f"Imported module enum values must be constexpr: {module_path}",
                        pos=_node_pos(st),
                        filename=_node_filename(st) or module_path,
                    )
        return

    if _is_import_stmt(ml, st) or _is_decl_stmt(ml, st):
        return

    raise CompileError(
        f"Imported module must be declaration-only: {module_path}",
        pos=_node_pos(st),
        filename=_node_filename(st) or module_path,
    )


def load_modules_recursive(
    ml: Any,
    entry_path: str,
    *,
    include_dirs: Optional[List[str]] = None,
    keep_going: bool = False,
    max_errors: int = 20,
    syntax: str = "auto",
    target: str = "windows-x64",
) -> tuple[str, List[Any], Dict[str, Dict[str, str]], Dict[str, Optional[str]]]:
    """Load entry file + all transitive imports.

    - Imports resolved relative to importing file's directory.
    - Imported modules must be declaration-only (no top-level executable statements other than
      declarations and allowed global initializers).
    - Import cycles are tolerated during loading; a module already being loaded is treated as
      "known/in progress" and is not recursively re-entered.
    - Import statements are removed from the merged statement list.

    When ``keep_going`` is enabled, the loader attempts to continue after an error
    and collects up to ``max_errors`` diagnostics. In that mode a
    :class:`~mlc.errors.MultiCompileError` is raised at the end.

    Returns:
      (entry_source, merged_program_stmts, import_aliases_by_file, packages_by_file)

    ``import_aliases_by_file`` maps each loaded file (absolute real path) to the
    aliases that file's own import statements declare. Aliases are file-local:
    equal alias names in unrelated files denote different packages without
    conflicting, and an alias never leaks into a file that merely imports the
    declaring module.
    """

    if not isinstance(max_errors, int) or max_errors <= 0:
        max_errors = 1

    cache: Dict[str, List[Any]] = {}
    sources: Dict[str, str] = {}
    failed: set[str] = set()
    from . import native_imports
    native_records = {}
    source_records = {}
    native_libraries = {}
    ml._native_imports = []

    def source_content(statements, filename, module_id):
        from . import native_module_ast
        return native_imports.identity(native_module_ast.project(
            [statement for statement in statements if not _is_import_stmt(ml, statement)],
            filenames={filename: native_imports.canonical_filename(module_id)}, omit_positions=True))

    entry_abs = os.path.realpath(os.path.abspath(entry_path))
    entry_root = os.path.dirname(entry_abs)

    # Normalize include roots.
    # IMPORTANT: Always add the entry file's directory as an implicit include root.
    # Otherwise, nested imports inside subdirectories (e.g. std/time.ml importing
    # std/result.ml) would only search relative to the importer directory and fail
    # with paths like std/std/result.ml.
    include_dirs_norm: List[str] = []
    entry_root_abs = os.path.realpath(os.path.abspath(entry_root))
    include_dirs_norm.append(entry_root_abs)
    for d in (include_dirs or []):
        if not d:
            continue
        dd = os.path.realpath(os.path.abspath(d))
        if dd not in include_dirs_norm:
            include_dirs_norm.append(dd)

    visiting: List[str] = []
    visiting_edges: List[Optional[_ImportEdge]] = []
    order: List[str] = []
    packages: Dict[str, Optional[str]] = {}
    import_aliases_by_file: Dict[str, Dict[str, str]] = {}

    diags: List[Diagnostic] = []
    stop_now = False

    def _record_diag(diag: Diagnostic) -> None:
        nonlocal stop_now
        if stop_now:
            return
        if len(diags) < max_errors:
            diags.append(diag)
        if len(diags) >= max_errors:
            stop_now = True

    def _record_exc(e: Exception, *, default_filename: str, default_source: Optional[str] = None) -> None:
        # Convert an exception into a Diagnostic.
        fn = getattr(e, 'filename', None) or default_filename
        pos = getattr(e, 'pos', None)
        src = getattr(e, 'source', None)
        if not isinstance(src, str):
            src = sources.get(fn) or default_source
        _record_diag(Diagnostic(
            kind=type(e).__name__,
            message=str(e),
            filename=fn,
            pos=pos if isinstance(pos, int) else None,
            source=src if isinstance(src, str) else None,
        ))


    def _attach_filename_recursive(node: Any, filename: str, code0: str, *, _seen: Optional[set[int]] = None) -> None:
        """Attach origin metadata to AST nodes.

        In addition to ``_filename`` (used for diagnostics and package/extern
        resolution), we also attach source locations for runtime error origins:

          - _line: 1-based line number
          - _col:  1-based column number

        The native backend can then expose these as part of the built-in
        ``error`` value when an error is created (including inside builtins).
        """
        if node is None:
            return

        if _seen is None:
            _seen = set()
        nid = id(node)
        if nid in _seen:
            return
        _seen.add(nid)

        # Elif clauses and a few other compound AST fields are represented as
        # tuples containing statement lists. Traverse both container kinds so
        # their child expressions and statements receive the same source
        # metadata as ordinary object fields.
        if isinstance(node, (tuple, list)):
            for ch in node:
                _attach_filename_recursive(ch, filename, code0, _seen=_seen)
            return

        try:
            setattr(node, "_filename", filename)
        except Exception:
            pass

        # Attach line/col if possible.
        try:
            pos0 = _node_pos(node)
            if isinstance(pos0, int) and code0:
                ln, col = _pos_to_line_col(code0, pos0)
                setattr(node, "_line", ln)
                setattr(node, "_col", col)
        except Exception:
            pass

        # Recurse into child nodes.
        # The parser's node classes are simple dataclasses-like objects.
        # We iterate over __dict__ when available.
        try:
            d = getattr(node, "__dict__", None)
            if isinstance(d, dict):
                for v in d.values():
                    if isinstance(v, list):
                        for ch in v:
                            _attach_filename_recursive(ch, filename, code0, _seen=_seen)
                    else:
                        _attach_filename_recursive(v, filename, code0, _seen=_seen)
        except Exception:
            return

    def _format_edge(edge: _ImportEdge) -> str:
        imp_disp = _pretty_path(edge.importer, entry_root)
        res_disp = _pretty_path(edge.resolved, entry_root)
        loc = imp_disp
        if edge.pos is not None:
            code0 = sources.get(edge.importer, "")
            if code0:
                ln, col = _pos_to_line_col(code0, edge.pos)
                loc = f"{imp_disp}:{ln}:{col}"

        req = edge.module if edge.module else f"\"{edge.requested}\""
        as_part = f" as {edge.alias}" if edge.alias else ""
        return f"  {loc}: import {req}{as_part} -> {res_disp}"

    def load_one(path: str, *, is_main: bool, edge: Optional[_ImportEdge] = None) -> None:
        """Load, validate and recursively merge one canonical import node."""
        nonlocal stop_now

        if stop_now:
            return

        ap = os.path.realpath(os.path.abspath(path))

        if ap in cache or ap in failed:
            return
        # Import cycles are allowed at loader level. If a module is already in progress,
        # treat it as known and keep going without recursively re-entering it.
        # This covers both self-imports and broader A <-> B style cycles.
        if ap in visiting:
            return

        if not os.path.exists(ap):
            ce = CompileError(f"Import file not found: {ap}", filename=ap)
            if keep_going:
                _record_exc(ce, default_filename=ap)
                failed.add(ap)
                return
            raise ce

        visiting.append(ap)
        visiting_edges.append(edge)

        try:
            if native_imports.is_native_path(ap):
                imported = native_imports.read(ap, target)
                previous = native_libraries.get(imported.entry_id)
                if previous is not None:
                    if previous.path != imported.path:
                        raise CompileError(f"Multiple native libraries provide {imported.entry_id}: {previous.path} and {imported.path}", filename=ap)
                    return
                native_libraries[imported.entry_id] = imported
                # Binary dependencies remain separate artifacts. Resolve them
                # next to their owner before consulting explicit include roots.
                for dependency, dependency_id, crc, castagnoli in imported.dependencies:
                    child, tried, matches, _, _ = _resolve_import(
                        dependency, base_dir=os.path.dirname(ap), include_dirs=include_dirs_norm, target=target)
                    if not child or len(matches) != 1:
                        raise CompileError(f"Missing or ambiguous native dependency {dependency} of {ap}", filename=ap)
                    load_one(child, is_main=False)
                    actual = native_libraries.get(dependency_id)
                    if actual is None or actual.api != [crc, castagnoli]:
                        raise CompileError(f"Incompatible native dependency {dependency} of {ap}", filename=ap)
                for record in imported.records:
                    module_id, package, interface, content = record
                    canonical = native_imports.canonical_filename(module_id)
                    known = native_records.get(module_id)
                    if known is not None:
                        if known[0] != content:
                            raise CompileError(f"Conflicting native definitions of {module_id}: {known[1]} and {ap}", filename=ap)
                        continue
                    source_known = source_records.get(module_id)
                    if source_known is not None:
                        if source_content(source_known[1], source_known[0], module_id) != content:
                            raise CompileError(f"Conflicting source and native definitions of {module_id}: {source_known[0]} and {ap}", filename=ap)
                        # The compiled source provider is already in this build;
                        # the library binds its identical dependency to it.
                        native_records[module_id] = (content, ap)
                        continue
                    statements = native_imports.declarations(ml, record, imported)
                    for statement in statements:
                        _check_decl_only_recursive(ml, statement, module_path=canonical)
                    native_records[module_id] = (content, ap)
                    cache[canonical] = statements
                    sources[canonical] = ''
                    packages[canonical] = package
                    order.append(canonical)
                native_file_aliases = import_aliases_by_file.setdefault(ap, {})
                for alias, package in imported.aliases:
                    previous_alias = native_file_aliases.get(alias)
                    if previous_alias is not None and previous_alias != package:
                        raise CompileError(f"Import alias {alias} refers to multiple packages in this file: {previous_alias} and {package}", filename=ap)
                    native_file_aliases[alias] = package
                entry_record = next(record for record in imported.records if record[0] == imported.entry_id)
                packages[ap] = entry_record[1]
                cache[ap] = []
                sources[ap] = ''
                ml._native_imports.append(imported)
                return
            try:
                module_syntax = syntax if ap == entry_abs else "auto"
                if keep_going:
                    code, prog, parse_errors = parse_program_keepgoing(
                        ml, ap, max_errors=max_errors - len(diags), syntax=module_syntax)
                    if parse_errors:
                        for parse_error in parse_errors:
                            _record_exc(parse_error, default_filename=ap, default_source=code)
                        failed.add(ap)
                        cache[ap] = []
                        order.append(ap)
                        return
                else:
                    code, prog = parse_program(ml, ap, syntax=module_syntax)
            except Exception as e:
                if keep_going:
                    _record_exc(e, default_filename=ap)
                    failed.add(ap)
                    cache[ap] = []
                    order.append(ap)
                    return
                raise

            sources[ap] = code
            stmts = _flatten_program(prog)

            # Ensure every node in this module carries its origin filename.
            for st_ in stmts:
                _attach_filename_recursive(st_, ap, code)

            # Extract `package` directive if present (NamespaceDecl).
            pkg_name: Optional[str] = None
            for st0 in stmts:
                if type(st0).__name__ == "NamespaceDecl":
                    nm = getattr(st0, "name", None)
                    if isinstance(nm, str) and nm:
                        pkg_name = nm
                    break
            packages[ap] = pkg_name
            # Aliases declared by *this* file. Files never share alias scopes,
            # so equal names in unrelated modules cannot conflict.
            file_aliases: Dict[str, str] = import_aliases_by_file.setdefault(ap, {})
            module_id = native_imports.source_id(ap, entry_root, pkg_name)
            source_records[module_id] = (ap, stmts)
            known_native = native_records.get(module_id)
            if known_native is not None:
                content = source_content(stmts, ap, module_id)
                if known_native[0] != content:
                    raise CompileError(f"Conflicting source and native definitions of {module_id}: {ap} and {known_native[1]}", filename=ap)
                cache[ap] = []
                order.append(ap)
                return
            # Imported modules are libraries and must be declaration-only.
            if ap != entry_abs:
                for st in stmts:
                    try:
                        _check_decl_only_recursive(ml, st, module_path=ap)
                    except CompileError as e:
                        if keep_going:
                            _record_exc(e, default_filename=ap, default_source=code)
                            failed.add(ap)
                            cache[ap] = []
                            order.append(ap)
                            return
                        raise

            module_failed = False

            # Recurse into imports for ALL modules (needed for cycle detection)
            base_dir = os.path.dirname(ap)
            for st in stmts:
                if stop_now:
                    break
                if not _is_import_stmt(ml, st):
                    continue

                rel = _import_path(st)
                resolved, tried, matches, res_kind, res_root = _resolve_import(
                    rel,
                    base_dir=base_dir,
                    include_dirs=include_dirs_norm,
                    module=getattr(st, "module", None),
                    target=target,
                    native_include_dirs=include_dirs,
                )

                if not resolved:
                    tried_s = "\n".join("  - " + t for t in tried)
                    ce = CompileError(
                        f"Import file not found: {rel}\nSearched:\n{tried_s}",
                        pos=_node_pos(st),
                        filename=_node_filename(st) or ap,
                    )
                    if keep_going:
                        _record_exc(ce, default_filename=ap, default_source=code)
                        module_failed = True
                        continue
                    raise ce

                if len(matches) > 1:
                    matches_s = "\n".join("  - " + p for p in matches)
                    tried_s = "\n".join("  - " + t for t in tried)
                    ce = CompileError(
                        f"Ambiguous import: {rel}\nMatches:\n{matches_s}\nSearched:\n{tried_s}",
                        pos=_node_pos(st),
                        filename=_node_filename(st) or ap,
                    )
                    if keep_going:
                        _record_exc(ce, default_filename=ap, default_source=code)
                        module_failed = True
                        continue
                    raise ce

                child = resolved
                edge2 = _ImportEdge(
                    importer=ap,
                    requested=rel,
                    resolved=child,
                    pos=_node_pos(st),
                    filename=_node_filename(st) or ap,
                    module=getattr(st, "module", None),
                    alias=getattr(st, "alias", None),
                )

                load_one(child, is_main=False, edge=edge2)

                if stop_now:
                    break

                # If the imported file declares a package, enforce that its *location* matches that package
                # when the file was resolved via a stable root (importer-dir or -I include root).
                declared_pkg = packages.get(child)
                expected_pkg = _expected_package_for_file(child, resolved_kind=res_kind, resolved_root=res_root)
                # Explicit file imports with an alias are commonly used as implementation/code-behind
                # imports. In that mode the alias names the package for the importer, so the file is
                # allowed to live outside a package-shaped folder tree.
                alias_for_file_import = bool(getattr(st, "alias", None)) and not isinstance(getattr(st, "module", None), str)
                if declared_pkg and expected_pkg and declared_pkg != expected_pkg and not alias_for_file_import:
                    root_disp = _pretty_path(res_root, entry_root) if res_root else str(res_root)
                    ce = CompileError(
                        f"File declares package {declared_pkg}, but was found as {expected_pkg} (root: {root_disp}): {child}",
                        pos=_node_pos(st),
                        filename=_node_filename(st) or ap,
                    )
                    if keep_going:
                        _record_exc(ce, default_filename=ap, default_source=code)
                        module_failed = True
                    else:
                        raise ce

                # If this was a module-style import (`import foo.bar`), and the imported file declares
                # a package, enforce that it matches the module name.
                expected_mod = getattr(st, "module", None)
                if isinstance(expected_mod, str) and expected_mod:
                    declared_pkg2 = packages.get(child)
                    if declared_pkg2 and declared_pkg2 != expected_mod:
                        ce = CompileError(
                            f"Module import {expected_mod} points to file declaring package {declared_pkg2}: {child}",
                            pos=_node_pos(st),
                            filename=_node_filename(st) or ap,
                        )
                        if keep_going:
                            _record_exc(ce, default_filename=ap, default_source=code)
                            module_failed = True
                        else:
                            raise ce

                # Handle optional import alias: `import ... as <alias>`
                alias = getattr(st, "alias", None)
                if isinstance(alias, str) and alias:
                    if alias in _RESERVED_IDENTIFIERS:
                        ce = CompileError(
                            f"import alias '{alias}' is reserved",
                            pos=_node_pos(st),
                            filename=_node_filename(st) or ap,
                        )
                        if keep_going:
                            _record_exc(ce, default_filename=ap, default_source=code)
                            module_failed = True
                            continue
                        raise ce
                    target_pkg = packages.get(child)
                    if not target_pkg:
                        ce = CompileError(
                            f"import ... as {alias} requires imported file to declare `package`: {child}",
                            pos=_node_pos(st),
                            filename=_node_filename(st) or ap,
                        )
                        if keep_going:
                            _record_exc(ce, default_filename=ap, default_source=code)
                            module_failed = True
                            continue
                        raise ce
                    prev = file_aliases.get(alias)
                    if prev is not None and prev != target_pkg:
                        ce = CompileError(
                            f"import alias {alias} refers to multiple packages in this file: {prev} and {target_pkg}",
                            pos=_node_pos(st),
                            filename=_node_filename(st) or ap,
                        )
                        if keep_going:
                            _record_exc(ce, default_filename=ap, default_source=code)
                            module_failed = True
                            continue
                        raise ce
                    file_aliases[alias] = target_pkg

                # Implicit aliasing (quality-of-life): import std.fs => fs.delete(...)
                if not (isinstance(alias, str) and alias):
                    target_pkg = packages.get(child)
                    if isinstance(target_pkg, str) and '.' in target_pkg:
                        implicit = target_pkg.rsplit('.', 1)[1]
                        if implicit in _RESERVED_IDENTIFIERS:
                            pass
                        else:
                            prev = file_aliases.get(implicit)
                            if prev is None:
                                file_aliases[implicit] = target_pkg
                            elif prev != target_pkg:
                                ce = CompileError(
                                    f"Implicit import alias '{implicit}' is ambiguous between packages {prev} and {target_pkg} "
                                    f"in this file. Use 'import ... as <alias>' to disambiguate.",
                                    pos=_node_pos(st),
                                    filename=_node_filename(st) or ap,
                                )
                                if keep_going:
                                    _record_exc(ce, default_filename=ap, default_source=code)
                                    module_failed = True
                                else:
                                    raise ce

            filtered = [st for st in stmts if not _is_import_stmt(ml, st)]

            if module_failed:
                failed.add(ap)
                cache[ap] = []
                order.append(ap)
                return

            cache[ap] = filtered
            order.append(ap)

        finally:
            visiting.pop()
            visiting_edges.pop()

    load_one(entry_abs, is_main=True)

    # Async functions lower to the shared standard-library worker pool. Load
    # that module and its transitive threading dependency implicitly so async
    # remains a language feature rather than requiring a boilerplate import in
    # every source file.
    def _contains_async(node: Any) -> bool:
        if node is None:
            return False
        if bool(getattr(node, "is_async", False)):
            return True
        for attr in ("body", "methods", "then_body", "else_body", "default_body"):
            for child in list(getattr(node, attr, []) or []):
                if _contains_async(child):
                    return True
        for _, branch in list(getattr(node, "elifs", []) or []):
            if any(_contains_async(child) for child in list(branch or [])):
                return True
        for case in list(getattr(node, "cases", []) or []):
            if any(_contains_async(child) for child in list(getattr(case, "body", []) or [])):
                return True
        return False

    if any(_contains_async(st) for stmts in cache.values() for st in stmts):
        async_module = os.path.join("std", "concurrent", "thread_pool.ml")
        resolved, tried, matches, _, _ = _resolve_import(
            async_module, base_dir=entry_root, include_dirs=include_dirs_norm,
            module="std.concurrent.thread_pool", target=target, native_include_dirs=include_dirs)
        if not resolved:
            tried_s = "\n".join("  - " + path for path in tried)
            raise CompileError(
                f"Async support module not found: {async_module}\nSearched:\n{tried_s}",
                filename=entry_abs,
            )
        if len(matches) > 1:
            matches_s = "\n".join("  - " + path for path in matches)
            raise CompileError(
                f"Ambiguous async support module: std.concurrent.thread_pool\nMatches:\n{matches_s}",
                filename=entry_abs,
            )
        load_one(resolved, is_main=False)

    if keep_going and diags:
        raise MultiCompileError(diags)

    merged: List[Any] = []
    for ap in order:
        merged.extend(cache.get(ap, []))

    return sources.get(entry_abs, ""), merged, import_aliases_by_file, packages

@dataclass(frozen=True)
class ExternSig:
    """Normalized native ABI signature used by validation and code generation."""

    qname: str
    dll: str
    symbol: str
    params: List[str]
    ret_ty: str


# ------------------------------------------------------------
# Extern validation (Step 3)
# ------------------------------------------------------------


# Keep in sync with CodegenExpr._emit_extern_arg_to_native / _emit_extern_ret_from_native.
_EXTERN_ABI_TYPES = {
    "int", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
    "double", "f32",
    "bool",
    "ptr", "pointer",
    "cstr", "cstring",
    "wstr", "wstring",
    "void", "none",
    "bytes", "buffer", "bytebuffer",
}

_EXTERN_RET_TYPES = {
    "void", "none",
    "bool",
    "int", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
    "double", "f32",
    "ptr", "pointer",
    "cstr", "wstr",
}



# Extern struct field types (used for out-params / ABI structs).
_EXTERN_STRUCT_FIELD_TYPES = {
    "i8", "u8",
    "i16", "u16",
    "i32", "u32",
    "i64", "u64",
    "int",
    "bool",   # Win32 BOOL; Darwin bool uses its target-specific byte layout
    "f32", "f64", "double",
    "ptr", "pointer",
}

_BINARY_FIELD_TYPES = {"i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64", "bytes", "string", "array"}

_EXTERN_STRUCT_FIELD_SIZE = {
    "i8": 1, "u8": 1,
    "i16": 2, "u16": 2,
    "i32": 4, "u32": 4,
    "bool": 4,
    "i64": 8, "u64": 8,
    "int": 8,
    "ptr": 8, "pointer": 8,
    "f32": 4, "f64": 8, "double": 8,
    "bytes": 8, "string": 8, "array": 8,
}

def _extern_struct_layout(fields: list[tuple[str, str]], target="windows-x64") -> dict[str, object]:
    """Compute a Win64 C-like struct layout (sequential, natural alignment, max 8)."""
    offs: list[int] = []
    types: list[str] = []
    names: list[str] = []
    offset = 0
    align = 1
    for (nm, ty) in fields:
        t = _norm_abi_ty(ty)
        sz = int(_EXTERN_STRUCT_FIELD_SIZE.get(t, 0) or (8 if typed_array_code(t) else 0))
        if sz <= 0:
            raise ValueError(f"invalid extern struct field type: {ty}")
        if t == "bool" and target == "macos-arm64":
            sz = 1
        fa = min(sz, 8)
        if fa > align:
            align = fa
        # align offset
        if offset % fa:
            offset += (fa - (offset % fa))
        offs.append(offset)
        names.append(str(nm))
        types.append(str(ty))
        offset += sz
    # final padding
    if offset % align:
        offset += (align - (offset % align))
    return {"fields": names, "types": types, "offsets": offs, "size": offset, "align": align}

def _norm_abi_ty(t: Any) -> str:
    return str(t or "").strip().lower()


def _extern_physical_abi_class(t: Any, *, is_out: bool = False) -> str:
    """Return the native register class relevant to a shared import thunk.

    Partially populated declarations from inactive platform branches are kept
    deterministic here; their user-facing validation happens separately.
    """
    if is_out:
        return "gpr"
    nt = _norm_abi_ty(t)
    if nt in ("void", "none"):
        return "void"
    return "xmm" if nt in ("double", "f32") else "gpr"


def _resolve_dll_candidates(dll: str, *, out_dir: str, src_dir: str, include_dirs: List[str]) -> List[str]:
    """Best-effort DLL path candidates.

    Notes:
      - The Windows loader will use its own search order when given a bare name.
      - For nicer diagnostics we try the most likely project locations first.
    """
    dll_s = str(dll or "").strip()
    if not dll_s:
        return []

    # If caller provided any directory component, treat it as a path.
    has_sep = ("/" in dll_s) or ("\\" in dll_s)
    if has_sep or _is_abs_like(dll_s):
        ap = os.path.realpath(os.path.abspath(os.path.normpath(dll_s)))
        return [ap]

    cands: List[str] = []
    for d in [out_dir, src_dir] + list(include_dirs or []):
        if not d:
            continue
        ap = os.path.realpath(os.path.abspath(os.path.join(d, dll_s)))
        if ap not in cands:
            cands.append(ap)
    # Finally, the raw name (lets LoadLibrary apply its default search order).
    cands.append(dll_s)
    return cands


def validate_extern_sigs(
    extern_sigs: Dict[str, Dict[str, Any]],
    *,
    extern_structs: Optional[Dict[str, Dict[str, Any]]] = None,
    output_exe: str,
    input_ml: str,
    include_dirs: Optional[List[str]] = None,
    target: str = "windows-x64",
) -> None:
    """Validate extern declarations:

    1) ABI types must be supported (compile-time error at declaration).
    2) On Windows, try to resolve DLL + symbol using LoadLibrary/GetProcAddress
       (via ctypes) for friendlier diagnostics.
    """

    inc = list(include_dirs or [])
    out_dir = os.path.dirname(os.path.realpath(os.path.abspath(output_exe)))
    src_dir = os.path.dirname(os.path.realpath(os.path.abspath(input_ml)))

    # Type validation (always; independent of OS). Every physical native target
    # owns one import slot/thunk, so ABI-incompatible source aliases are rejected.
    physical_targets: Dict[tuple[str, str], tuple[tuple[str, ...], str, str]] = {}
    for qn, sig in (extern_sigs or {}).items():
        if not isinstance(sig, dict):
            continue
        pos = sig.get("pos")
        fn = sig.get("filename")
        native_library = str(sig.get("dll", "") or "").strip()
        if not native_library:
            raise CompileError(f"extern function {qn} missing native library name", pos=pos, filename=fn)
        if str(target).lower() in ("linux-x64", "minux-x64", "macos-arm64") and native_library.lower().endswith(".dll"):
            raise CompileError(
                f"extern function {qn}: Windows DLL '{native_library}' cannot be imported by the {target} target; "
                "guard the declaration with TARGET_OS or use a target-native shared library",
                pos=pos,
                filename=fn,
            )

        params = list(sig.get("params", []) or [])
        ext_structs = extern_structs or {}

        # Normalize params: accept legacy list[str] and new list[dict{ty,out}]
        norm_params: list[tuple[str, bool]] = []
        for i, p in enumerate(params):
            if isinstance(p, dict):
                ty = str(p.get("ty", "") or "")
                is_out = bool(p.get("out", False))
            else:
                ty = str(p or "")
                is_out = False
            nt = _norm_abi_ty(ty)
            if not nt:
                raise CompileError(
                    f"extern function {qn}: missing ABI type for parameter #{i+1}",
                    pos=pos,
                    filename=fn,
                )
            norm_params.append((ty, is_out))
            if nt == 'f32' and str(target).lower() != 'macos-arm64':
                raise CompileError('extern f32 currently requires macos-arm64; use double on this target', pos=pos, filename=fn)

        # out-params must be trailing (for implicit omission at call sites)
        seen_out = False
        for i, (ty, is_out) in enumerate(norm_params):
            nt = _norm_abi_ty(ty)
            if is_out:
                seen_out = True
            elif seen_out:
                raise CompileError(
                    f"extern function {qn}: out-parameters must appear at the end of the parameter list",
                    pos=pos,
                    filename=fn,
                )

            if is_out:
                # out-params: allow scalar ABI types or extern struct types
                if nt in _EXTERN_ABI_TYPES:
                    continue
                if ty in ext_structs:
                    if ext_structs[ty].get('binary'):
                        raise CompileError(
                            f"extern function {qn}: binary struct '{ty}' cannot be an out parameter; "
                            "use ptr and nativeBinaryPtr(value)", pos=pos, filename=fn)
                    continue
                raise CompileError(
                    f"extern function {qn}: unsupported out parameter type '{ty}' (expected scalar ABI type or extern struct)",
                    pos=pos,
                    filename=fn,
                )
            else:
                # Darwin additionally marshals complete C structs by value.
                aggregate = target == "macos-arm64" and ty in ext_structs and not ext_structs[ty].get("binary")
                if nt not in _EXTERN_ABI_TYPES and not aggregate:
                    raise CompileError(
                        f"extern function {qn}: unsupported ABI type '{ty}' (supported: {', '.join(sorted(_EXTERN_ABI_TYPES))})",
                        pos=pos,
                        filename=fn,
                    )

        rt = _norm_abi_ty(sig.get("ret_ty", "")) or "void"
        if rt == 'f32' and str(target).lower() != 'macos-arm64':
            raise CompileError('extern f32 currently requires macos-arm64; use double on this target', pos=pos, filename=fn)
        aggregate_return = target == "macos-arm64" and sig.get("ret_ty") in ext_structs and not ext_structs[sig["ret_ty"]].get("binary")
        if rt not in _EXTERN_RET_TYPES and not aggregate_return:
            raise CompileError(
                f"extern function {qn}: unsupported return type '{sig.get('ret_ty')}' (supported: {', '.join(sorted(_EXTERN_RET_TYPES))})",
                pos=pos,
                filename=fn,
            )

        fixed = sig.get("variadic_fixed", -1)
        if not isinstance(fixed, int) or fixed < -1 or fixed > len(params):
            raise CompileError(f"extern function {qn}: invalid variadic fixed-argument count", pos=pos, filename=fn)

        param_classes = tuple(
            _extern_physical_abi_class(ty, is_out=is_out)
            for ty, is_out in norm_params
        )
        ret_class = _extern_physical_abi_class(rt)
        raw_symbol = str(sig.get("symbol", "") or str(qn).split(".")[-1])
        if str(target).lower() in ("linux-x64", "minux-x64", "macos-arm64"):
            target_key = (str(sig.get("dll", "") or ""), raw_symbol)
        else:
            target_key = (native_library.lower(), raw_symbol)
        if str(target).lower() == "macos-arm64":
            from .darwin_abi import signature_key
            target_key = (*target_key, signature_key(sig))
        physical = (param_classes + ("variadic=" + str(fixed),), ret_class, str(qn))
        previous = physical_targets.get(target_key)
        if previous is not None and previous[:2] != physical[:2]:
            raise CompileError(
                f"extern function {qn}: incompatible ABI signature for native target "
                f"'{target_key[0]}' symbol '{target_key[1]}' (already declared by {previous[2]})",
                pos=pos,
                filename=fn,
            )
        physical_targets[target_key] = physical

    # DLL/symbol validation is meaningful only when both compiler host and
    # output target are Windows. Linux .so names are resolved by the ELF
    # loader on the target machine, which may not match the build host.
    if os.name != "nt" or str(target).lower() != "windows-x64":
        return

    loaded: Dict[str, Any] = {}

    for qn, sig in (extern_sigs or {}).items():
        if not isinstance(sig, dict):
            continue
        dll = str(sig.get("dll", "") or "").strip()
        sym = str(sig.get("symbol", "") or "").strip() or str(qn).split(".")[-1]
        pos = sig.get("pos")
        fn = sig.get("filename")

        if not dll:
            raise CompileError(f"extern function {qn} missing DLL name", pos=pos, filename=fn)

        # Try candidates (project-local first), then raw name.
        cands = _resolve_dll_candidates(dll, out_dir=out_dir, src_dir=src_dir, include_dirs=inc)
        last_err: Optional[BaseException] = None
        lib = None
        used_dll = None

        for cand in cands:
            try:
                if cand in loaded:
                    lib = loaded[cand]
                else:
                    # WinDLL uses LoadLibrary under the hood.
                    lib = ctypes.WinDLL(cand)
                    loaded[cand] = lib
                used_dll = cand
                break
            except Exception as e:
                last_err = e
                lib = None

        if lib is None:
            tried = "\n  - " + "\n  - ".join([str(x) for x in cands]) if cands else ""
            hint = (
                "Hint: use an absolute path in `from \"...\"`, or place the DLL next to the produced .exe, "
                "or make sure it is discoverable via PATH/System32 search order."
            )
            msg = f"extern function {qn}: cannot load DLL '{dll}'. Tried:{tried}\n{hint}"
            if last_err is not None:
                msg += f"\nLoad error: {last_err}"
            raise CompileError(msg, pos=pos, filename=fn)

        # Symbol check.
        try:
            getattr(lib, sym)
        except AttributeError:
            used = used_dll or dll
            hint = (
                "Hint: verify the exported name (e.g. `dumpbin /exports <dll>`), "
                "and set `symbol \"...\"` if the export name differs (decorated C/C++ names, A/W suffix, etc.)."
            )
            raise CompileError(
                f"extern function {qn}: symbol '{sym}' not found in '{used}'.\n{hint}",
                pos=pos,
                filename=fn,
            )



def collect_extern_structs(ml: Any, program: List[Any], packages_by_file: Dict[str, Optional[str]], target="windows-x64") -> Dict[str, Dict[str, Any]]:
    """Collect `extern struct` declarations.

    `extern struct` is parsed as a normal StructDef node with an extra attribute
    `_extern_field_types` holding ABI field type names.

    Returns: qname -> {layout..., pos, filename}
    """
    out: Dict[str, Dict[str, Any]] = {}

    def _pkg_parts_for(node: Any) -> List[str]:
        fn = _node_filename(node)
        if not fn:
            return []
        # Native declarations use canonical module identities, not disk paths.
        ap = fn if fn.startswith("<native:") else os.path.realpath(os.path.abspath(fn))
        pkg = packages_by_file.get(ap)
        if not pkg:
            return []
        return [p for p in str(pkg).split('.') if p]

    def _join(parts: List[str]) -> str:
        return ".".join([p for p in parts if p])

    def walk_stmt(st: Any, ns_parts: List[str], pkg_parts: List[str]) -> None:
        if st is None:
            return
        n = type(st).__name__

        ns_cls = getattr(ml, "NamespaceDef", None)
        if n == "NamespaceDef" or (ns_cls is not None and isinstance(st, ns_cls)):
            nm = getattr(st, "name", None)
            parts = [p for p in str(nm).split(".") if p] if nm else []
            for ch in (getattr(st, "body", None) or []):
                walk_stmt(ch, ns_parts + parts, pkg_parts)
            return

        st_cls = getattr(ml, "StructDef", None)
        if n == "StructDef" or (st_cls is not None and isinstance(st, st_cls)):
            binary = bool(getattr(st, "is_binary", False))
            tys = list(getattr(st, "field_types", []) or []) if binary else getattr(st, "_extern_field_types", None)
            if not isinstance(tys, list) or (not tys and not binary):
                return
            nm = getattr(st, "name", None)
            if not isinstance(nm, str) or not nm:
                return
            qn = _join(pkg_parts + ns_parts + [nm])
            fields = list(getattr(st, "fields", []) or [])
            if len(fields) != len(tys):
                raise CompileError(f"extern struct {qn}: field/type count mismatch", pos=_node_pos(st), filename=_node_filename(st))
            if binary and getattr(st, "base", None):
                raise CompileError(f"binary class {qn}: inheritance is not supported", pos=_node_pos(st), filename=_node_filename(st))

            # Validate field types + compute layout.
            ft: list[tuple[str, str]] = []
            for f, t in zip(fields, tys):
                nt = _norm_abi_ty(t)
                allowed = _BINARY_FIELD_TYPES if binary else _EXTERN_STRUCT_FIELD_TYPES
                optionals = list(getattr(st, "field_optional", []) or [])
                unsupported = nt not in allowed and not (binary and typed_array_code(nt))
                # Only Darwin's aggregate wrappers support nested by-value fields.
                if (unsupported and (binary or target != "macos-arm64")) or (binary and len(ft) < len(optionals) and bool(optionals[len(ft)])):
                    raise CompileError(
                        f"{'binary' if binary else 'extern'} struct {qn}: unsupported or optional field type '{t}' (supported: {', '.join(sorted(allowed))})",
                        pos=_node_pos(st),
                        filename=_node_filename(st),
                    )
                field_type = str(t)
                if not binary and nt not in allowed and "." not in field_type:
                    field_type = _join(pkg_parts + ns_parts + [field_type])
                ft.append((str(f), field_type))

            layout = {"fields": [f for f, _ in ft], "types": [ty for _, ty in ft],
                      "offsets": [], "size": 0, "align": 1}

            if qn in out:
                raise CompileError(f"Duplicate extern struct declaration: {qn}", pos=_node_pos(st), filename=_node_filename(st))

            out[qn] = {
                **layout,
                "binary": binary,
                "pos": _node_pos(st),
                "filename": _node_filename(st),
            }
            return

        # Recurse into other statement containers.
        for attr in ("body", "then_body", "else_body", "default_body"):
            v = getattr(st, attr, None)
            if isinstance(v, list):
                for ch in v:
                    walk_stmt(ch, ns_parts, pkg_parts)

        elifs = getattr(st, "elifs", None)
        if isinstance(elifs, list):
            for item in elifs:
                if isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], list):
                    for ch in item[1]:
                        walk_stmt(ch, ns_parts, pkg_parts)

        cases = getattr(st, "cases", None)
        if isinstance(cases, list):
            for c in cases:
                b = getattr(c, "body", None)
                if isinstance(b, list):
                    for ch in b:
                        walk_stmt(ch, ns_parts, pkg_parts)

    for st in program:
        walk_stmt(st, [], _pkg_parts_for(st))

    from .tools import align_up
    resolved = set()
    visiting = set()
    def resolve(name):
        if name in resolved:
            return out[name]
        if name in visiting:
            raise CompileError('Recursive extern struct by-value layout: ' + name)
        visiting.add(name)
        layout = out[name]
        offsets, offset, alignment = [], 0, 1
        for ty in layout['types']:
            nt = _norm_abi_ty(ty)
            # Binary-only managed field kinds are not C pointer fields. Unknown
            # extern types must resolve to an explicitly declared nested struct.
            size = 0
            if layout.get('binary') or nt in _EXTERN_STRUCT_FIELD_TYPES:
                size = int(_EXTERN_STRUCT_FIELD_SIZE.get(nt, 0) or (8 if typed_array_code(nt) else 0))
            if nt == 'bool' and target == 'macos-arm64':
                size = 1
            field_alignment = min(size, 8)
            if size == 0:
                if target != 'macos-arm64' or ty not in out or out[ty].get('binary') or layout.get('binary'):
                    raise CompileError(f"extern struct {name}: unsupported field type '{ty}'", pos=layout['pos'], filename=layout['filename'])
                nested = resolve(ty)
                size, field_alignment = nested['size'], nested['align']
            alignment = max(alignment, field_alignment)
            offset = align_up(offset, max(1, field_alignment))
            offsets.append(offset)
            offset += size
        layout.update(offsets=offsets, size=align_up(offset, alignment), align=alignment)
        visiting.remove(name)
        resolved.add(name)
        return layout
    for name in out:
        resolve(name)
    return out

def collect_extern_sigs(ml: Any, program: List[Any], packages_by_file: Dict[str, Optional[str]]) -> Dict[str, Dict[str, Any]]:
    """Collect `extern function` declarations into a dict keyed by qualified name.

    Key format:
      <package>.<namespace>.<name>

    Returns a plain-JSON-able mapping:
      qname -> {dll, symbol, params, ret_ty}
    """
    externs: Dict[str, Dict[str, Any]] = {}
    user_funcs: set[str] = set()

    def _pkg_parts_for(node: Any) -> List[str]:
        fn = _node_filename(node)
        if not fn:
            return []
        # Native declarations use canonical module identities, not disk paths.
        ap = fn if fn.startswith("<native:") else os.path.realpath(os.path.abspath(fn))
        pkg = packages_by_file.get(ap)
        if not pkg:
            return []
        return [p for p in str(pkg).split('.') if p]

    def _join(parts: List[str]) -> str:
        return ".".join([p for p in parts if p])

    def walk_stmt(st: Any, ns_parts: List[str], pkg_parts: List[str]) -> None:
        if st is None:
            return
        n = type(st).__name__

        # Namespace blocks
        ns_cls = getattr(ml, "NamespaceDef", None)
        if n == "NamespaceDef" or (ns_cls is not None and isinstance(st, ns_cls)):
            nm = getattr(st, "name", None)
            parts = [p for p in str(nm).split(".") if p] if nm else []
            for ch in (getattr(st, "body", None) or []):
                walk_stmt(ch, ns_parts + parts, pkg_parts)
            return

        # Function defs (for conflict checking)
        fn_cls = getattr(ml, "FunctionDef", None)
        if n == "FunctionDef" or (fn_cls is not None and isinstance(st, fn_cls)):
            nm = getattr(st, "name", None)
            if isinstance(nm, str) and nm:
                user_funcs.add(_join(pkg_parts + ns_parts + [nm]))
            return

        # Extern function defs
        ex_cls = getattr(ml, "ExternFunctionDef", None)
        if n in ("ExternFunctionDef", "ExternFunctionDecl") or (ex_cls is not None and isinstance(st, ex_cls)):
            nm = getattr(st, "name", None)
            if not isinstance(nm, str) or not nm:
                return
            qn = _join(pkg_parts + ns_parts + [nm])

            dll = getattr(st, "dll", None)
            if not isinstance(dll, str) or not dll:
                raise CompileError(f"extern function {qn} missing DLL name", pos=_node_pos(st), filename=_node_filename(st))

            sym = getattr(st, "symbol", None)
            if not isinstance(sym, str) or not sym:
                sym = nm

            params0 = getattr(st, "params", None) or []
            params: List[Dict[str, Any]] = []
            for p in params0:
                ty0 = getattr(p, "ty", None)
                ty_s = str(ty0) if ty0 is not None else ""
                is_out = bool(getattr(p, "is_out", False))

                # If this is not a known scalar ABI type and not already qualified,
                # treat it as a struct type reference in the current namespace/package.
                nt = _norm_abi_ty(ty_s)
                if nt and nt not in _EXTERN_ABI_TYPES and "." not in ty_s:
                    ty_s = _join(pkg_parts + ns_parts + [ty_s])

                params.append({"ty": ty_s, "out": is_out})

            ret_ty = getattr(st, "ret_ty", None)
            ret_ty = ret_ty if isinstance(ret_ty, str) and ret_ty else "int"
            if _norm_abi_ty(ret_ty) not in _EXTERN_RET_TYPES and "." not in ret_ty:
                ret_ty = _join(pkg_parts + ns_parts + [ret_ty])

            if qn in externs:
                raise CompileError(f"Duplicate extern function declaration: {qn}", pos=_node_pos(st), filename=_node_filename(st))

            externs[qn] = {
                "dll": dll,
                "symbol": sym,
                "params": params,
                "ret_ty": ret_ty,
                "variadic_fixed": getattr(st, "variadic_fixed", -1),
                # for better diagnostics (Step 3)
                "pos": _node_pos(st),
                "filename": _node_filename(st),
            }
            return

        # Recurse into other statement containers (future-proof)
        for attr in ("body", "then_body", "else_body", "default_body"):
            v = getattr(st, attr, None)
            if isinstance(v, list):
                for ch in v:
                    walk_stmt(ch, ns_parts, pkg_parts)

        elifs = getattr(st, "elifs", None)
        if isinstance(elifs, list):
            for item in elifs:
                if isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], list):
                    for ch in item[1]:
                        walk_stmt(ch, ns_parts, pkg_parts)

        cases = getattr(st, "cases", None)
        if isinstance(cases, list):
            for c in cases:
                b = getattr(c, "body", None)
                if isinstance(b, list):
                    for ch in b:
                        walk_stmt(ch, ns_parts, pkg_parts)

    for st in program:
        walk_stmt(st, [], _pkg_parts_for(st))

    for qn in externs.keys():
        if qn in user_funcs:
            raise CompileError(f"Name conflict: {qn} is declared as both a function and an extern function")

    return externs

def compile_to_exe(
    input_ml: str,
    output_exe: str,
    *,
    include_dirs: Optional[List[str]] = None,
    keep_going: bool = False,
    max_errors: int = 20,
    # Default: no listing unless explicitly enabled on the CLI.
    asm_listing: bool = False,
    asm_out: Optional[str] = None,
    asm_show_addr: bool = True,
    asm_show_bytes: bool = True,
    asm_show_text: bool = True,
    asm_dump_data: bool = False,
    asm_dump_pe: bool = False,
    dump_labels_out: Optional[str] = None,
    heap_config: Optional[Dict[str, Any]] = None,
    call_profile: bool = False,
    trace_calls: bool = False,
    debug_info: bool = False,
    pdb: bool = False,
    pdb_reference: Optional[str] = None,
    subsystem: int = 3,
    target: str = "windows-x64",
    compile_defines: Optional[Dict[str, bool | int | str]] = None,
    incremental_cache: Optional[str] = None,
    syntax: str = "auto",
    object_pipeline: bool = False,
    object_emit_only: bool = False,
    link_obj_dir: Optional[str] = None,
    emit: str = "program",
    version_metadata: tuple[tuple[str, str], ...] = (),
) -> None:
    """Compile one MiniLang entry file and its imports to a native image."""

    if target == 'macos-arm64':
        unsupported = []
        for enabled, option in (
            (asm_dump_pe, 'PE header dumps'),
            (pdb or pdb_reference, 'Windows PDB information'),
            (debug_info and (object_pipeline or object_emit_only or link_obj_dir), 'DWARF in the object pipeline'),
        ):
            if enabled:
                unsupported.append(option)
        if unsupported:
            raise CompileError('macos-arm64: not implemented yet: ' + ', '.join(unsupported))
        if link_obj_dir:
            from .darwin_objects import link_objects
            from .macos_output import read_objects, publish_image, write_diagnostics
            image, linked = link_objects(read_objects(link_obj_dir))
            publish_image(image, output_exe)
            write_diagnostics(linked, output_exe,
                              listing=(asm_out or os.path.splitext(output_exe)[0] + '.asm') if asm_listing else None,
                              labels=dump_labels_out, show_addr=asm_show_addr,
                              show_bytes=asm_show_bytes, show_text=asm_show_text, dump_data=asm_dump_data)
            return
    elif object_emit_only or link_obj_dir:
        raise CompileError('Python object emission/linking currently requires macos-arm64')

    ml = load_minilang_frontend(input_ml)
    ml._incremental_cache_dir = incremental_cache
    # Keys must identify the text actually parsed, not a later disk read while
    # an editor may already have saved the next revision.
    ml._incremental_source_ids = {} if incremental_cache else None
    configure_target = getattr(ml, "set_compile_target", None)
    if callable(configure_target):
        configure_target(target)
    configure_defines = getattr(ml, "set_compile_defines", None)
    if callable(configure_defines):
        configure_defines(compile_defines or {})
    source, program, import_aliases_by_file, packages_by_file = load_modules_recursive(ml, input_ml, include_dirs=include_dirs, keep_going=keep_going, max_errors=max_errors, syntax=syntax, target=target)
    # Aliases are file-local, so consumers that need a single flat map for
    # identity purposes get one keyed by `<file>::<alias>`.
    import_alias_identity = {f"{path}::{alias}": pkg
                             for path, scope in import_aliases_by_file.items()
                             for alias, pkg in scope.items()}
    library_mode = emit == 'library'
    from . import native_imports, native_link, native_module, native_semantics, shared_runtime
    native_dependencies = list(getattr(ml, '_native_imports', []))
    native_enabled = target in ('windows-x64', 'linux-x64') and (library_mode or bool(native_dependencies))
    module_snapshot = (native_imports.snapshot(ml, program, packages_by_file, import_alias_identity,
                        input_ml, target, native_dependencies) if library_mode and native_enabled else None)
    if native_dependencies:
        incremental_cache = None
    library_specs = []
    if library_mode:
        heap_config = dict(heap_config or {}, library_mode=True)
        incremental_cache = None
        program, library_specs = library.prepare_program(ml, program, input_ml, target)
    # Validate interface contracts and lower lambdas, iterators and async sugar
    # only after imports have been combined, so cross-module declarations work.
    if hasattr(ml, "prepare_language_features"):
        program = ml.prepare_language_features(program, import_aliases_by_file)
    if native_enabled:
        # A private/protected method's native symbol includes the mangled
        # declaration name. Preserve the defining class on inherited methods.
        for node in library._nodes(program):
            key = getattr(node, '_ml_native_key', None)
            if key and isinstance(node, ml.FunctionDef) and '.' in key:
                node._ml_native_key = key.rsplit('.', 1)[0] + '.' + node.name
        requested = sorted({key for item in native_dependencies for key in item.semantic_keys})
        program, semantic_catalog = native_semantics.prepare(program, requested)
    else:
        semantic_catalog = {}

    extern_sigs = collect_extern_sigs(ml, program, packages_by_file)

    extern_structs = collect_extern_structs(ml, program, packages_by_file, target)

    # Step 3: validate extern declarations early (friendly diagnostics)
    validate_extern_sigs(extern_sigs, extern_structs=extern_structs, output_exe=output_exe,
                         input_ml=input_ml, include_dirs=include_dirs, target=target)
    if target == 'minux-x64':
        from .minux_runtime import validate_externs
        validate_externs(extern_sigs)

    def make_codegen(probe=None):
        result = Codegen(
        ml,
        source,
        input_ml,
        heap_config=copy.deepcopy(heap_config),
        # Entry-file aliases double as the fallback scope for synthesized nodes
        # that carry no origin file; every parsed node resolves its own file.
        import_aliases=import_aliases_by_file.get(os.path.realpath(os.path.abspath(input_ml)), {}),
        import_aliases_by_file=import_aliases_by_file,
        extern_sigs=extern_sigs,
        extern_structs=extern_structs,
        call_profile=bool(call_profile),
        trace_calls=bool(trace_calls),
        debug_info=bool(debug_info),
        # Runtime helpers must use the same subsystem as the PE header.
        subsystem='windows' if int(subsystem) == 2 and target == 'windows-x64' else 'console',
        target=target,
        )
        result.library_specs = library_specs
        result.library_exports = []
        if module_snapshot:
            shared_runtime.prepare_module(result, module_snapshot.config, probe)
        if native_enabled:
            native_link.prepare(result, native_dependencies, packages_by_file, input_ml)
            result.native_semantic_host = not library_mode
            for key in semantic_catalog:
                native_semantics.request(result, key)
        if library_mode:
            from . import library_boundary
            library_boundary.prepare(result)
        return result

    probe = None
    if module_snapshot:
        # The first pass plans complete stable symbol names. The second emits
        # the same program with data/call indirection before any bytes exist.
        probe = make_codegen()
        probe.emit_program(copy.deepcopy(program))
        if target == 'linux-x64':
            from . import linux_runtime
            linux_runtime.emit_runtime(probe)
        native_link.finalize(probe)
        module_snapshot.enrich_globals(probe)
    cg = make_codegen(probe)

    if incremental_cache and not asm_listing and not dump_labels_out and not debug_info:
        from .incremental import FunctionCache
        cg._incremental_cache = FunctionCache(incremental_cache,
            (target, subsystem, heap_config, call_profile, trace_calls, compile_defines, include_dirs, syntax),
            source_ids=ml._incremental_source_ids, frontend_path=ml.__file__)

    asm_listing_path: Optional[str] = None
    if asm_listing:
        asm_listing_path = asm_out or (os.path.splitext(output_exe)[0] + '.asm')
        cg.asm.enable_listing(
            asm_listing_path,
            show_addr=asm_show_addr,
            show_bytes=asm_show_bytes,
            show_text=asm_show_text,
        )

    if target == 'macos-arm64':
        from . import darwin_runtime
        darwin_runtime.emit_startup(cg)

    if target in ('linux-x64', 'minux-x64'):
        from . import linux_runtime, minux_runtime
        runtime = minux_runtime if target == 'minux-x64' else linux_runtime
        if not library_mode:
            runtime.emit_startup(cg)
    cg.emit_program(program)
    if getattr(cg, '_incremental_cache', None) is not None:
        cg._incremental_cache.report()

    if target == 'macos-arm64':
        darwin_runtime.emit_runtime(cg)
        from .macos_output import publish_image, write_diagnostics, write_objects, read_objects
        if object_pipeline or object_emit_only:
            from .darwin_objects import from_codegen, link_objects
            objects = from_codegen(cg)
            paths = write_objects(objects, output_exe)
            print(f'OK: wrote {len(paths)} ARM64 object files to {paths[0].parent}')
            if object_emit_only:
                return
            # Use serialized files for the same link contract as --link-obj-dir.
            image, cg = link_objects(read_objects(paths[0].parent))
        else:
            image = darwin_runtime.build_image(cg)
        publish_image(image, output_exe)
        write_diagnostics(cg, output_exe, listing=asm_listing_path, labels=dump_labels_out,
                          show_addr=asm_show_addr, show_bytes=asm_show_bytes,
                          show_text=asm_show_text, dump_data=asm_dump_data)
        return
    native_manifest = None
    runpath = '$ORIGIN' if native_dependencies else None
    if target == 'windows-x64':
        native_link.finalize(cg)
        if module_snapshot:
            native_manifest = shared_runtime.finalize_module(cg)

    if target in ('linux-x64', 'minux-x64'):
        from .elf import (build_elf64, dynamic_size, plan_elf64,
                          build_runtime_shared_elf64, shared_dynamic_size,
                          plan_shared_elf64)
        runtime.emit_runtime(cg)
        native_link.finalize(cg)
        if module_snapshot:
            native_manifest = shared_runtime.finalize_module(cg)
        dynamic_imports = runtime.dynamic_imports(cg)
        exports = [(name, cg.asm.labels[label], size) for name, label, size in cg.library_exports]
        if library_mode:
            relative_count = len(cg.rdata.patches) + len(cg.data.patches)
            layout = plan_shared_elf64(len(cg.asm.buf), len(cg.rdata.data), len(cg.data.data),
                shared_dynamic_size(os.path.basename(output_exe), exports, dynamic_imports, relative_count, runpath=runpath))
        else:
            layout = plan_elf64(len(cg.asm.buf), len(cg.rdata.data), len(cg.data.data),
                                dynamic_size(dynamic_imports, target=target, runpath=runpath), target=target)
        text_rva = layout.text_off
        rdata_rva = layout.rdata_off
        data_rva = layout.data_off
        bss_rva = layout.bss_off
        label_rva_map: Dict[str, int] = {}
        label_rva_map.update((name, text_rva + int(off)) for name, off in cg.asm.labels.items())
        label_rva_map.update((name, rdata_rva + int(off)) for name, (off, _ln) in cg.rdata.labels.items())
        label_rva_map.update((name, data_rva + int(off)) for name, off in cg.data.labels.items())
        if getattr(cg, 'bss', None) is not None:
            label_rva_map.update((name, bss_rva + int(off)) for name, off in cg.bss.labels.items())

        for pos, patch_target, kind in cg.asm.patches:
            if patch_target not in label_rva_map:
                raise RuntimeError(f"Unknown ELF patch target: {patch_target}")
            target_rva = label_rva_map[patch_target]
            patch_end = int(pos) + 4
            if kind == 'rip32':
                disp = (target_rva - (text_rva + patch_end)) & 0xFFFFFFFF
            elif kind == 'rel32':
                disp = (target_rva - (text_rva + patch_end)) & 0xFFFFFFFF
            else:
                raise RuntimeError(f"Unknown ELF patch kind: {kind}")
            cg.asm.buf[pos:pos + 4] = u32(disp)

        relative_relocations = []
        for blob, patches, section_rva in (
            (cg.rdata.data, getattr(cg.rdata, 'patches', []) or [], rdata_rva),
            (cg.data.data, getattr(cg.data, 'patches', []) or [], data_rva),
        ):
            for pos, patch_target, kind in patches:
                if patch_target not in label_rva_map:
                    raise RuntimeError(f"Unknown ELF data patch target: {patch_target}")
                if kind != 'abs64':
                    raise RuntimeError(f"Unknown ELF data patch kind: {kind}")
                blob[pos:pos + 8] = u64(layout.base + label_rva_map[patch_target])
                if library_mode:
                    relative_relocations.append((section_rva + pos, label_rva_map[patch_target]))

        debug_sections = {}
        debug_functions = []
        if debug_info:
            from .debug_info import build_dwarf
            debug_sections, debug_functions = build_dwarf(cg.asm, layout.base + layout.text_off)
        if library_mode:
            image = build_runtime_shared_elf64(bytes(cg.asm.buf), bytes(cg.rdata.data),
                bytes(cg.data.data), int(cg.bss.size if getattr(cg, 'bss', None) else 0),
                os.path.basename(output_exe), exports, dynamic_imports, relative_relocations, runpath=runpath)
        else:
            image = build_elf64(
                bytes(cg.asm.buf), bytes(cg.rdata.data), bytes(cg.data.data),
                int(getattr(cg, 'bss', None).size if getattr(cg, 'bss', None) is not None else 0),
                entry_offset=int(cg.asm.labels.get('_start', 0)),
                imports=dynamic_imports, target=target,
                debug_sections=debug_sections, debug_functions=debug_functions, runpath=runpath,
            )
        if module_snapshot:
            image = native_module.append_module(image, module_snapshot.envelope(native_manifest))
        with open(output_exe, 'wb') as f:
            f.write(image)
        native_imports.deploy(native_dependencies, output_exe)
        if library_mode:
            library.write_header(library_specs, output_exe)
        # Native Unix hosts require the executable permission bit in addition to
        # a valid ELF image.  Windows cross-builds cannot represent that bit and
        # leave it to the copy/deployment step (WSL tests invoke chmod there).
        if os.name != 'nt':
            current_mode = stat.S_IMODE(os.stat(output_exe).st_mode)
            # Add execute permission only for identities which may read the
            # file. This retains the caller's umask instead of broadening a
            # private 0600 output to a group/world-readable executable.
            os.chmod(output_exe, current_mode | ((current_mode & 0o444) >> 2))

        if isinstance(dump_labels_out, str) and dump_labels_out:
            with open(dump_labels_out, 'w', encoding='utf-8', newline='\n') as f:
                f.write(f'[section] .text raw={len(cg.asm.buf)}\n')
                f.write(f'[section] .rdata raw={len(cg.rdata.data)}\n')
                f.write(f'[section] .data raw={len(cg.data.data)}\n')
                for name, rva in sorted(label_rva_map.items(), key=lambda item: (item[1], item[0])):
                    f.write(f'[label] {name} {rva}\n')
        if asm_listing and asm_listing_path:
            cg.asm.write_listing(
                asm_listing_path,
                base_addr=layout.base + text_rva,
                label_addr_map={name: layout.base + rva for name, rva in label_rva_map.items()},
                addr_label='VA',
                show_addr=asm_show_addr,
                show_bytes=asm_show_bytes,
                show_text=asm_show_text,
            )
            # ELF listings use loaded virtual addresses and honor --asm-data
            # just like PE listings. Section headers also identify empty data.
            with open(asm_listing_path, 'a', encoding='utf-8') as listing:
                listing.write(f'\n; section .text (ELF64 {target})\n')
                if asm_dump_data:
                    for title, blob, offset in (
                        ('.rdata', cg.rdata.data, rdata_rva),
                        ('.data', cg.data.data, data_rva),
                    ):
                        _append_blob_dump(listing, title=title, blob=bytes(blob),
                                          base_addr=layout.base + offset, addr_label='VA',
                                          show_addr=asm_show_addr, show_bytes=asm_show_bytes,
                                          show_text=asm_show_text)
        return

    # Build PE with 2-pass layout (important!)
    pe = PEBuilder()
    pe.subsystem = int(subsystem or 3)
    if library_mode:
        pe.is_dll = True
        pe.image_base = 0x180000000

    text_sec = pe.add_section('.text', bytes(cg.asm.buf), 0x60000020)
    rdata_sec = pe.add_section('.rdata', bytes(cg.rdata.data), 0x40000040)
    data_sec = pe.add_section('.data', bytes(cg.data.data), 0xC0000040)

    # Uninitialized scratch space (keeps EXE size small; loader zero-fills).
    # Typical flags: UNINITIALIZED_DATA | READ | WRITE
    bss_sec = pe.add_section('.bss', b'', 0xC0000080)
    bss_sec.virt_size = int(getattr(cg, 'bss', None).size) if getattr(cg, 'bss', None) is not None else 0

    idata_sec = pe.add_section('.idata', b'', 0xC0000040)
    if library_mode:
        from .pe import build_exports
        exports = [(name, cg.asm.labels[label], size) for name, label, size in cg.library_exports]
        edata_sec = pe.add_section('.edata', build_exports(os.path.basename(output_exe), exports, 0, 0), 0x40000040)

    # First layout
    pe.layout()

    # Build .idata with base RVA
    idata_base_rva = idata_sec.virt_addr
    idata_bytes, import_dir_rva, import_size, iat_symbol_rva = build_idata(cg.imports, idata_base_rva)
    idata_sec.data = bytearray(idata_bytes)
    pe.import_rva = import_dir_rva
    pe.import_size = import_size

    # Re-layout after idata size known
    pe.layout()

    text_rva = text_sec.virt_addr
    rdata_rva = rdata_sec.virt_addr
    data_rva = data_sec.virt_addr
    bss_rva = bss_sec.virt_addr

    # Entry is start of .text
    pe.entry_rva = 0 if library_mode else text_rva

    # Patch labels (rip32 + rel32)
    label_rva_map: Dict[str, int] = {}

    # .text internal labels
    for name, off in cg.asm.labels.items():
        label_rva_map[name] = text_rva + off

    # rdata labels
    for name, (off, ln) in cg.rdata.labels.items():
        label_rva_map[name] = rdata_rva + off

    # data labels
    for name, off in cg.data.labels.items():
        label_rva_map[name] = data_rva + off

    # bss labels (uninitialized data)
    if getattr(cg, 'bss', None) is not None:
        for name, off in cg.bss.labels.items():
            label_rva_map[name] = bss_rva + off

    # IAT symbols (generalized)
    #
    # build_idata() returns a mapping (dll, symbol) -> IAT entry RVA.
    #
    # We expose two label spellings:
    #   iat_<symbol>                 (backwards compatible with existing codegen)
    #   iat_<dllbase>_<symbol>       (disambiguated; recommended for extern calls)
    def _dll_base(dll: str) -> str:
        return extern_library_label_token(str(dll).strip().lower())

    for (dll, sym), rva in iat_symbol_rva.items():
        # Back-compat label
        label_rva_map.setdefault(f'iat_{sym}', rva)
        # Disambiguated label
        label_rva_map[f'iat_{_dll_base(dll)}_{sym}'] = rva
    # apply patches
    for pos, target, kind in cg.asm.patches:
        if target not in label_rva_map:
            raise RuntimeError(f"Unknown patch target: {target}")
        target_rva = label_rva_map[target]

        if kind == 'rip32':
            patch_end = pos + 4
            rip_at = text_rva + patch_end
            disp = (target_rva - rip_at) & 0xFFFFFFFF
            cg.asm.buf[pos:pos + 4] = u32(disp)

        elif kind == 'rel32':
            patch_end = pos + 4
            src_next = text_rva + patch_end
            disp = (target_rva - src_next) & 0xFFFFFFFF
            cg.asm.buf[pos:pos + 4] = u32(disp)

        else:
            raise RuntimeError(f"Unknown patch kind: {kind}")

    # apply .rdata / .data absolute-address patches
    base_relocations = []
    for blob, patches, section_rva in (
        (cg.rdata.data, getattr(cg.rdata, 'patches', []) or [], rdata_rva),
        (cg.data.data, getattr(cg.data, 'patches', []) or [], data_rva),
    ):
        for pos, target, kind in patches:
            if target not in label_rva_map:
                raise RuntimeError(f"Unknown data patch target: {target}")
            if kind != 'abs64':
                raise RuntimeError(f"Unknown data patch kind: {kind}")
            target_va = pe.image_base + label_rva_map[target]
            blob[pos:pos + 8] = u64(target_va)
            base_relocations.append(section_rva + pos)

    # update .text with patched bytes
    text_sec.data = bytearray(cg.asm.buf)
    rdata_sec.data = bytearray(cg.rdata.data)
    data_sec.data = bytearray(cg.data.data)
    if library_mode:
        edata_sec.data = bytearray(build_exports(os.path.basename(output_exe), exports, text_rva, edata_sec.virt_addr))
        pe.export_rva, pe.export_size = edata_sec.virt_addr, len(edata_sec.data)

    # The loader must rebase absolute data pointers in EXEs as well as DLLs.
    reloc_sec = pe.add_section('.reloc', build_base_relocations(base_relocations), 0x42000040)
    pe.layout()
    pe.reloc_rva, pe.reloc_size = reloc_sec.virt_addr, len(reloc_sec.data)
    if emit == 'program':
        pe.add_version_resource(version_metadata)

    if debug_info:
        from .debug_info import build_dwarf
        debug_sections, _debug_functions = build_dwarf(cg.asm, pe.image_base + text_rva)
        for name, blob in debug_sections.items():
            pe.add_section(name, blob, 0x42000040)  # discardable, read-only debug data
    if pdb:
        from .pdb_info import build_pdb_companion
        rsds = build_pdb_companion(cg.asm, bytes(cg.asm.buf), output_exe,
                                   text_rva, pdb_reference)
        debug_sec = pe.add_section('.cvdebug', bytes(28) + rsds, 0x42000040)
        pe.layout()
        debug_sec.data = bytearray(struct.pack(
            '<IIHHIIII', 0, 0, 0, 0, 2, len(rsds),
            debug_sec.virt_addr + 28, debug_sec.raw_addr + 28) + rsds)
        pe.debug_rva = debug_sec.virt_addr
        pe.debug_size = 28

    exe = pe.build()
    if module_snapshot:
        exe = native_module.append_module(exe, module_snapshot.envelope(native_manifest))
    with open(output_exe, 'wb') as f:
        f.write(exe)
    native_imports.deploy(native_dependencies, output_exe)
    if library_mode:
        library.write_header(library_specs, output_exe)

    if isinstance(dump_labels_out, str) and dump_labels_out:
        labels: List[Tuple[str, int]] = []
        labels.extend((name, int(off)) for name, off in cg.asm.labels.items())
        labels.extend((name, int(off)) for name, (off, _ln) in cg.rdata.labels.items())
        labels.extend((name, int(off)) for name, off in cg.data.labels.items())
        if getattr(cg, 'bss', None) is not None:
            labels.extend((name, int(off)) for name, off in cg.bss.labels.items())
        for (dll, sym), rva in iat_symbol_rva.items():
            labels.append((f'iat_{sym}', int(rva)))
            labels.append((f'iat_{_dll_base(dll)}_{sym}', int(rva)))

        labels.sort(key=lambda item: (item[1], item[0]))
        helper_names = list(getattr(cg, '_emitted_helpers', []) or [])

        with open(dump_labels_out, 'w', encoding='utf-8', newline='\n') as f:
            f.write(f'[section] .text raw={len(text_sec.data)}\n')
            f.write(f'[section] .rdata raw={len(rdata_sec.data)}\n')
            f.write(f'[section] .data raw={len(data_sec.data)}\n')
            for i, h in enumerate(helper_names):
                if isinstance(h, str):
                    f.write(f'[helper] {i} {h}\n')
            for name, off in labels:
                if isinstance(name, str):
                    f.write(f'[label] {name} {off}\n')

    # Write combined listing for debugging (optional).
    # Order: optional PE header -> .text listing -> optional data dumps.
    if asm_listing and asm_listing_path:
        _write_combined_listing(
            asm_listing_path,
            cg=cg,
            pe=pe,
            exe_bytes=exe,
            text_rva=text_rva,
            rdata_rva=rdata_rva,
            data_rva=data_rva,
            idata_blob=bytes(idata_sec.data),
            idata_rva=idata_sec.virt_addr,
            label_rva_map=label_rva_map,
            show_addr=asm_show_addr,
            show_bytes=asm_show_bytes,
            show_text=asm_show_text,
            dump_data=asm_dump_data,
            dump_pe=asm_dump_pe,
        )

# ============================================================
# Listing extras (.rdata/.data dumps + PE header)
# ============================================================

def _hex_bytes(bs: bytes) -> str:
    return ' '.join(f'{b:02X}' for b in bs)

def _ascii_preview(bs: bytes) -> str:
    # printable ASCII preview ('.' for non-printable)
    return ''.join(chr(b) if 32 <= b < 127 else '.' for b in bs)

def _append_blob_dump(
    f,
    *,
    title: str,
    blob: bytes,
    base_addr: int,
    labels_at: Optional[Dict[int, List[str]]] = None,
    label_addr_map: Optional[Dict[str, int]] = None,
    show_addr: bool = True,
    show_bytes: bool = True,
    show_text: bool = True,
    addr_label: str = "RVA",
) -> None:
    if labels_at is None:
        labels_at = {}

    f.write('\n')
    f.write('; ============================================================\n')
    f.write(f'; {title}\n')
    f.write('; ============================================================\n')
    f.write(f'; base {addr_label}: 0x{base_addr:X}\n')
    f.write(f'; size: 0x{len(blob):X} bytes\n\n')

    if not (show_addr or show_bytes or show_text):
        show_text = True

    def emit_labels(off: int) -> None:
        if off not in labels_at:
            return
        for lab in labels_at[off]:
            a = label_addr_map.get(lab) if label_addr_map else None
            if a is None:
                f.write(f'{lab}: ; off=0x{off:X}\n')
            else:
                f.write(f'{lab}: ; off=0x{off:X} {addr_label.lower()}=0x{a:X}\n')

    for off in range(0, len(blob), 16):
        emit_labels(off)
        chunk = blob[off:off + 16]
        parts: List[str] = []
        if show_addr:
            parts.append(f'{(base_addr + off):08X}')
        if show_bytes:
            parts.append(f'{_hex_bytes(chunk):<48}')
        if show_text:
            db = ', '.join(f'0x{b:02X}' for b in chunk)
            parts.append(f'db {db}  ; |{_ascii_preview(chunk)}|')
        f.write('  '.join(parts) + '\n')

def _append_pe_dump(
    f,
    *,
    pe: "PEBuilder",
    exe_bytes: bytes,
    show_addr: bool = True,
    show_bytes: bool = True,
    show_text: bool = True,
) -> None:
    f.write('; ============================================================\n')
    f.write('; PE32+ HEADER (Windows x64)\n')
    f.write('; ============================================================\n')
    f.write(f'; image_base:        0x{pe.image_base:X}\n')
    f.write(f'; entry_rva:         0x{pe.entry_rva:X}\n')
    f.write(f'; section_alignment: 0x{pe.section_alignment:X}\n')
    f.write(f'; file_alignment:    0x{pe.file_alignment:X}\n')
    f.write(f'; import_dir:        rva=0x{pe.import_rva:X} size=0x{pe.import_size:X}\n')
    f.write('; sections:\n')
    for s in pe.sections:
        f.write(
            f';   {s.name:<7} rva=0x{s.virt_addr:X} vsz=0x{s.virt_size:X} '
            f'raw=0x{s.raw_addr:X} rsz=0x{s.raw_size:X} chars=0x{s.characteristics:X}\n'
        )

    # dump raw header bytes (file offsets)
    hdr_size = min((s.raw_addr for s in pe.sections), default=0x200)
    hdr_size = max(hdr_size, 0x80)  # at least DOS stub
    hdr = exe_bytes[:hdr_size]

    f.write('\n; --- raw headers hexdump (file offsets) ---\n\n')
    _append_blob_dump(
        f,
        title='PE FILE HEADERS (RAW)',
        blob=hdr,
        base_addr=0,
        labels_at=None,
        label_addr_map=None,
        show_addr=show_addr,
        show_bytes=show_bytes,
        show_text=show_text,
        addr_label='FILE',
    )

# ============================================================
# Combined listing writer
# ============================================================

def _write_combined_listing(
    path: str,
    *,
    cg: "Codegen",
    pe: "PEBuilder",
    exe_bytes: bytes,
    text_rva: int,
    rdata_rva: int,
    data_rva: int,
    idata_blob: bytes,
    idata_rva: int,
    label_rva_map: Dict[str, int],
    show_addr: bool,
    show_bytes: bool,
    show_text: bool,
    dump_data: bool,
    dump_pe: bool,
) -> None:
    """Write the final listing file in a stable, readable order.

    Order:
      1) Optional PE header + section table (+ raw header hexdump)
      2) .text instruction listing (+ patch list)
      3) Optional section dumps (.rdata/.data/.idata)
    """
    out = io.StringIO()

    if dump_pe:
        _append_pe_dump(
            out,
            pe=pe,
            exe_bytes=exe_bytes,
            show_addr=show_addr,
            show_bytes=show_bytes,
            show_text=show_text,
        )
        out.write('\n')

    # Render the .text listing into a temporary file, then splice it into our final output.
    fd, tmp_path = tempfile.mkstemp(prefix='mlc_text_', suffix='.asm')
    os.close(fd)
    try:
        cg.asm.write_listing(
            tmp_path,
            base_addr=text_rva,
            label_addr_map=label_rva_map,
            show_addr=show_addr,
            show_bytes=show_bytes,
            show_text=show_text,
        )
        with open(tmp_path, 'r', encoding='utf-8') as tf:
            out.write(tf.read())
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass

    if dump_data:
        # .rdata labels: offset -> [names]
        rdata_labels_at: Dict[int, List[str]] = {}
        for name, (off, _ln) in cg.rdata.labels.items():
            rdata_labels_at.setdefault(off, []).append(name)

        data_labels_at: Dict[int, List[str]] = {}
        for name, off in cg.data.labels.items():
            data_labels_at.setdefault(off, []).append(name)

        _append_blob_dump(
            out,
            title='.rdata (constants, strings, boxed consts)',
            blob=bytes(cg.rdata.data),
            base_addr=rdata_rva,
            labels_at=rdata_labels_at,
            label_addr_map=label_rva_map,
            show_addr=show_addr,
            show_bytes=show_bytes,
            show_text=show_text,
            addr_label='RVA',
        )
        _append_blob_dump(
            out,
            title='.data (writable globals, heap/gc state)',
            blob=bytes(cg.data.data),
            base_addr=data_rva,
            labels_at=data_labels_at,
            label_addr_map=label_rva_map,
            show_addr=show_addr,
            show_bytes=show_bytes,
            show_text=show_text,
            addr_label='RVA',
        )
        _append_blob_dump(
            out,
            title='.idata (imports/IAT)',
            blob=idata_blob,
            base_addr=idata_rva,
            labels_at={},
            label_addr_map=label_rva_map,
            show_addr=show_addr,
            show_bytes=show_bytes,
            show_text=show_text,
            addr_label='RVA',
        )

    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(out.getvalue())




# ============================================================
# CLI
# ============================================================

def _parse_asm_cols(spec: Optional[str]) -> tuple[bool, bool, bool]:
    # returns (show_addr, show_bytes, show_text)
    if spec is None:
        return True, True, True

    show_addr = show_bytes = show_text = False
    toks = [t.strip().lower() for t in spec.split(',') if t.strip()]
    for t in toks:
        if t in ('addr', 'address', 'a'):
            show_addr = True
        elif t in ('opcodes', 'bytes', 'b', 'opc'):
            show_bytes = True
        elif t in ('code', 'asm', 'text', 'c'):
            show_text = True
        else:
            raise ValueError(f"Unknown --asm-cols token: {t!r} (use addr,opcodes,code)")
    if not (show_addr or show_bytes or show_text):
        show_text = True
    return show_addr, show_bytes, show_text


def main(argv: List[str]) -> int:
    """Run the command-line compiler and return a process exit code."""

    if len(argv) == 2 and argv[1] in {"-version", "--version"}:
        print(COMPILER_VERSION_TEXT)
        return 0

    try:
        argv, project_build = expand_project_args(argv)
    except ProjectError as e:
        print(f"ProjectError: {e}")
        return 2

    try:
        pack_options = packing.parse_options(argv[1:])
        argv = [argv[0], *pack_options.args]
        if pack_options.mode in ('pack', 'unpack'):
            packing.transform(*pack_options.args, pack_options.upx,
                              unpack=pack_options.mode == 'unpack')
            return 0
    except (packing.PackingError, OSError) as e:
        print(f"PackError: {e}")
        return 2

    parser = argparse.ArgumentParser(
        prog='mlc_win64.py',
        description=f'MiniLang native compiler {COMPILER_VERSION} (Windows/Linux/MinUX x64; experimental macOS ARM64)',
    )
    parser.add_argument('-version', '--version', action='version', version=COMPILER_VERSION_TEXT)
    parser.add_argument('input', help='input .ml (Classic) or .ml2 (Modern) file')
    parser.add_argument('--syntax', choices=('auto', 'classic', 'modern'), default='auto',
                        help='entry grammar; auto selects by extension (imports always select by extension)')
    parser.add_argument('output', help='output native image path')
    parser.add_argument('--pack', action='store_true', help='pack the compiled image without external tools')
    parser.add_argument('--emit', choices=('program', 'library'), default='program',
                        help='emit a program (default) or a native shared library')
    parser.add_argument('--strict-types', action='store_true',
                        help='reject provable type mismatches at direct calls and typed returns')
    parser.add_argument('--upx', metavar='PATH', help='optional legacy UPX executable')
    parser.epilog = 'Standalone: --pack-exe INPUT OUTPUT; --unpack-exe INPUT OUTPUT. Use --pack=upx --upx PATH for legacy UPX packing.'
    object_pipeline_group = parser.add_mutually_exclusive_group()
    object_pipeline_group.add_argument('--object-pipeline', action='store_true',
                                       help='emit and link native .mlo fragments on macOS; compatibility option on x64')
    object_pipeline_group.add_argument('--no-object-pipeline', action='store_true',
                                       help='force monolithic mode (the Python compiler default)')
    parser.add_argument('--object-emit-only', action='store_true',
                        help='write macOS .mlo fragments to output-parent/tmp/output-stem without linking')
    parser.add_argument('--link-obj-dir', metavar='DIR',
                        help='link previously emitted macOS .mlo fragments; input argument is ignored')
    parser.add_argument('--target', default='windows-x64', choices=('windows-x64', 'linux-x64', 'minux-x64', 'macos-arm64', 'win-lib', 'windows-lib', 'linux-lib'),
                        help='native output target (default: windows-x64)')
    parser.add_argument('--incremental-cache', metavar='DIR',
                        help='reuse validated native functions across changed builds')
    parser.add_argument('--no-incremental', action='store_true',
                        help='compile without reading or writing incremental caches')

    parser.add_argument('-I', '--import-path', dest='include_dirs', action='append', default=[], metavar='DIR',
                        help='Add DIR to import search paths (may be repeated).')
    parser.add_argument('-D', '--define', dest='compile_defines', action='append', default=[], metavar='NAME[=VALUE]',
                        help='Set a typed conditional-compilation value (may be repeated).')

    parser.add_argument('--keep-going', action='store_true', help='continue after errors and report multiple diagnostics')
    parser.add_argument('--max-errors', type=int, default=20, help='maximum diagnostics to report with --keep-going (default: 20)')

    g = parser.add_mutually_exclusive_group()
    g.add_argument('--asm', dest='asm', action='store_true', help='write .asm listing')
    g.add_argument('--no-asm', dest='asm', action='store_false', help='disable .asm listing (default)')
    # Default: no listing output unless --asm is passed.
    parser.set_defaults(asm=False)

    parser.add_argument('--asm-out', default=None, help='path for the .asm listing (default: output basename + .asm)')
    parser.add_argument('--asm-cols', default=None, help='comma-separated subset of addr,opcodes,code')
    parser.add_argument('--asm-no-addr', action='store_true', help='hide address column in listing')
    parser.add_argument('--asm-no-opcodes', action='store_true', help='hide opcode bytes column in listing')
    parser.add_argument('--asm-no-code', action='store_true', help='hide pseudo-assembly column in listing')
    parser.add_argument('--asm-data', action='store_true', help='include .rdata/.data/.idata dumps in the listing')
    parser.add_argument('--asm-pe', action='store_true', help='include PE header + section table dump in the listing (Windows target only)')
    parser.add_argument('--dump-labels', default=None, help='write a raw section/helper/label dump for parity debugging')


    # Heap/GC configuration (optional)
    parser.add_argument('--heap-reserve', type=parse_size, default=None, help='reserve heap address space (e.g. 256m)')
    parser.add_argument('--heap-commit', type=parse_size, default=None, help='initial committed heap bytes (e.g. 16m)')
    parser.add_argument('--heap-grow', type=parse_size, default=None, help='minimum commit growth step (e.g. 1m)')
    parser.add_argument('--heap-shrink', action='store_true', help='enable decommit after GC (trim-from-top)')
    parser.add_argument('--heap-shrink-min', type=parse_size, default=None, help='minimum committed heap when shrinking (default: initial commit)')

    # GC configuration (optional)
    parser.add_argument('--gc-limit', type=parse_size, default=None, help='bytes allocated between GC collections (e.g. 16m)')
    parser.add_argument('--gc-concurrent', action='store_true', help='Windows/macOS background SATB collection (no heap shrink)')
    parser.add_argument('--gc-lock-profile', action='store_true', help='instrument concurrent GC heap-monitor waits and holds')
    parser.add_argument('--gc-satb-limit', type=parse_size, default=None, help='SATB deletion log bytes (clamped to 64 bytes through 64 MiB)')
    parser.add_argument('--no-gc-periodic', action='store_true', help='disable periodic GC trigger (collect only on OOM)')


    # Call profiling (optional)
    parser.add_argument('--profile-calls', action='store_true', help='instrument user functions with call counters; enable callStats() builtin')
    parser.add_argument('--pgo-profile', metavar='FILE', help='use [call-profile] output to budget inlining by call frequency')

    # Debug tracing (optional)
    parser.add_argument('--trace-calls', action='store_true', help='print each entered function name to stderr (runtime trace)')
    parser.add_argument('--debug-info', action='store_true',
                        help='embed DWARF source lines and function names for native debugging')
    parser.add_argument('--pdb', action='store_true',
                        help='also generate a Windows PDB (requires MSVC link.exe)')
    parser.add_argument('--pdb-reference', metavar='PATH',
                        help='PDB path recorded in the PE image (for staged builds)')
    parser.add_argument('--subsystem', type=_parse_subsystem, default=3,
                        help='console|cui or windows|window|gui (Windows PE flag; accepted for macOS apps)')

    args = parser.parse_args(argv[1:])
    library_aliases = {'win-lib': 'windows-x64', 'windows-lib': 'windows-x64', 'linux-lib': 'linux-x64'}
    if args.target in library_aliases:
        args.target = library_aliases[args.target]
        args.emit = 'library'
    embedded = project_build.resources if project_build is not None else ()
    packed_windows = args.target == 'windows-x64' and not pack_options.upx
    library_builtin = args.target in ('windows-x64', 'linux-x64') and not pack_options.upx
    if embedded and ((pack_options.mode and not packed_windows) or args.target not in ('windows-x64', 'linux-x64')):
        print("CompileOptionError: embedded resources require Windows x64 with built-in packing or an unpacked Windows/Linux x64 image")
        return 2
    if args.debug_info and args.emit != 'program':
        print('CompileOptionError: --debug-info currently requires program output')
        return 2
    if args.target == 'macos-arm64' and (pack_options.mode or args.pack):
        print('CompileOptionError: macos-arm64 executable packing is not implemented')
        return 2
    if args.target != 'macos-arm64' and (args.object_emit_only or args.link_obj_dir):
        print('CompileOptionError: Python object emission/linking currently requires macos-arm64')
        return 2
    if args.object_emit_only and (args.no_object_pipeline or args.link_obj_dir):
        print('CompileOptionError: --object-emit-only cannot be combined with --no-object-pipeline or --link-obj-dir')
        return 2
    if args.emit == 'library' and (args.object_pipeline or args.object_emit_only or args.link_obj_dir):
        print('CompileOptionError: --emit library cannot be combined with object emission/linking')
        return 2
    if args.debug_info and (args.object_pipeline or args.object_emit_only or args.link_obj_dir):
        print('CompileOptionError: --debug-info currently requires the monolithic pipeline')
        return 2

    if args.emit == 'library' and ((pack_options.mode and not library_builtin) or args.object_pipeline or args.debug_info or args.pdb):
        print('CompileOptionError: library packing requires the built-in Windows or Linux x64 packer and no object linking or debug options')
        return 2
    if args.debug_info and pack_options.mode:
        print('CompileOptionError: --debug-info currently requires an unpacked program')
        return 2
    if args.pdb and (not args.debug_info or args.target != 'windows-x64'):
        print('CompileOptionError: --pdb requires --debug-info and --target windows-x64')
        return 2
    if args.pdb_reference and not args.pdb:
        print('CompileOptionError: --pdb-reference requires --pdb')
        return 2
    if args.target == 'minux-x64' and args.subsystem != 3:
        print('CompileOptionError: minux-x64 supports the console subsystem only')
        return 2

    if args.gc_concurrent:
        if args.target not in ('windows-x64', 'macos-arm64'):
            print('CompileOptionError: --gc-concurrent requires windows-x64 or macos-arm64')
            return 2
        if args.heap_shrink:
            print('CompileOptionError: --gc-concurrent cannot be combined with --heap-shrink')
            return 2
    if args.gc_lock_profile and not args.gc_concurrent:
        print('CompileOptionError: --gc-lock-profile requires --gc-concurrent')
        return 2

    inp = args.input
    out = args.output
    if project_build is not None:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)

    include_dirs: List[str] = []
    for d in getattr(args, 'include_dirs', []) or []:
        if not d:
            continue
        dp = os.path.realpath(os.path.abspath(d))
        if not os.path.isdir(dp):
            print(f'Import path not found or not a directory: {d}')
            return 1
        include_dirs.append(dp)

    if not args.link_obj_dir and not os.path.isfile(inp):
        print(f'Input file not found: {inp}')
        return 1

    try:
        compile_defines = parse_compile_define_specs(getattr(args, 'compile_defines', []) or [])
    except (ValueError, ParseError) as e:
        print(f'CompileOptionError: {e}')
        return 2

    project_digest = ""
    project_cache_enabled = bool(args.emit == 'program' and project_build is not None and project_build.incremental and not args.asm and not args.dump_labels and not args.debug_info and not pack_options.mode and not args.pgo_profile and not args.object_pipeline and not args.object_emit_only and not args.link_obj_dir and not str(out).lower().endswith('.app'))
    if project_cache_enabled:
        try:
            project_digest = project_fingerprint(project_build, inp, include_dirs)
            restored = project_restore(project_build, project_digest, out)
            if restored and project_build.native_inputs:
                # The image cache does not own deployed DLL/SO copies. Resolve
                # the import graph again so deleted/replaced runtime files are
                # restored even when the output lies outside all source roots.
                try:
                    cached_frontend = load_minilang_frontend(inp)
                    configure_target = getattr(cached_frontend, "set_compile_target", None)
                    if callable(configure_target):
                        configure_target(args.target)
                    configure_defines = getattr(cached_frontend, "set_compile_defines", None)
                    if callable(configure_defines):
                        configure_defines(compile_defines)
                    load_modules_recursive(cached_frontend, inp, include_dirs=include_dirs,
                                           syntax=args.syntax, target=args.target)
                    from . import native_imports
                    native_imports.deploy(getattr(cached_frontend, "_native_imports", []), out)
                except Exception:
                    # A cache optimization must not bypass the ordinary
                    # compilation path's diagnostics on a changed input.
                    restored = False
            if restored:
                print(f"OK: cache hit; restored {out}")
                return 0
        except OSError as e:
            print(f"ProjectError: cannot fingerprint project: {e}")
            return 2

    # resolve listing columns
    try:
        show_addr, show_bytes, show_text = _parse_asm_cols(args.asm_cols)
    except ValueError as e:
        print(f'Error: {e}')
        return 1

    if args.asm_no_addr:
        show_addr = False
    if args.asm_no_opcodes:
        show_bytes = False
    if args.asm_no_code:
        show_text = False
    if not (show_addr or show_bytes or show_text):
        show_text = True


    heap_config: Dict[str, Any] = {}
    if args.strict_types:
        heap_config['strict_types'] = True
    if args.pgo_profile:
        try:
            with open(args.pgo_profile, 'r', encoding='utf-8') as profile_file:
                profile_text = profile_file.read()
        except OSError as exc:
            print(f'CompileOptionError: cannot read PGO profile: {exc}')
            return 2
        counts: Dict[str, int] = {}
        for line in profile_text.splitlines():
            match = re.fullmatch(r'\[call-profile\] name=(\S+) calls=(\d+)\s*', line.strip())
            if match:
                counts[match.group(1)] = int(match.group(2))
        if not counts:
            print('CompileOptionError: PGO profile contains no [call-profile] records')
            return 2
        heap_config['pgo_calls'] = counts
    if args.heap_reserve is not None:
        heap_config['reserve_bytes'] = int(args.heap_reserve)
    if args.heap_commit is not None:
        heap_config['commit_bytes'] = int(args.heap_commit)
    if args.heap_grow is not None:
        heap_config['grow_min_bytes'] = int(args.heap_grow)
    if args.heap_shrink:
        heap_config['shrink_enabled'] = True
    if args.heap_shrink_min is not None:
        heap_config['shrink_min_bytes'] = int(args.heap_shrink_min)


    # GC config
    if args.gc_concurrent:
        heap_config['gc_concurrent'] = True
    if args.gc_lock_profile:
        heap_config['gc_lock_profile'] = True
    if args.gc_satb_limit is not None:
        heap_config['gc_satb_limit_bytes'] = int(args.gc_satb_limit)
    if args.gc_limit is not None:
        heap_config['gc_bytes_limit'] = int(args.gc_limit)
    if getattr(args, 'no_gc_periodic', False):
        heap_config['gc_disable_periodic'] = True

    try:
        if args.emit == 'library' and args.target in ('minux-x64', 'macos-arm64'):
            library.compile_library(inp, out, args.target, compile_defines, syntax=args.syntax)
            library_arch = 'ARM64 Mach-O' if args.target == 'macos-arm64' else 'x64'
            print(f"OK: wrote {out} (native {library_arch} shared library, MiniLang Python compiler {COMPILER_VERSION})")
            return 0
        compile_to_exe(
            inp,
            out,
            include_dirs=include_dirs,
            asm_listing=bool(args.asm),
            asm_out=args.asm_out,
            asm_show_addr=show_addr,
            asm_show_bytes=show_bytes,
            asm_show_text=show_text,
            asm_dump_data=bool(args.asm_data),
            asm_dump_pe=bool(args.asm_pe),
            dump_labels_out=args.dump_labels,
            heap_config=heap_config,
            call_profile=bool(getattr(args, "profile_calls", False)),
            trace_calls=bool(getattr(args, "trace_calls", False)),
            debug_info=bool(getattr(args, "debug_info", False)),
            pdb=bool(getattr(args, "pdb", False)),
            pdb_reference=getattr(args, "pdb_reference", None),
            keep_going=bool(getattr(args, "keep_going", False)),
            max_errors=int(getattr(args, "max_errors", 20) or 20),
            subsystem=int(getattr(args, "subsystem", 3) or 3),
            target=str(getattr(args, "target", "windows-x64") or "windows-x64"),
            compile_defines=compile_defines,
            syntax=args.syntax,
            object_pipeline=args.object_pipeline,
            object_emit_only=args.object_emit_only,
            link_obj_dir=args.link_obj_dir,
            emit=args.emit,
            version_metadata=project_build.metadata if project_build is not None else (),
            incremental_cache=(str(project_build.cache_dir) if project_build is not None else args.incremental_cache)
                if not args.no_incremental and (project_build is None or project_build.incremental) else None,
        )

    except MultiCompileError as me:
        try:
            ml = load_minilang_frontend(inp)
            fmt = getattr(ml, "format_error", None)
        except Exception:
            fmt = None

        for d in me.diags:
            fn = d.filename or inp
            pos = d.pos
            if callable(fmt) and pos is not None:
                try:
                    src = d.source
                    if not isinstance(src, str):
                        src = read_source(fn, syntax=args.syntax if os.path.realpath(fn) == os.path.realpath(inp) else "auto")
                    print(fmt(src, fn, pos, d.message, d.kind))
                    continue
                except Exception:
                    pass

            # Fallback (no caret formatting)
            if pos is not None:
                print(f"{d.kind}: {d.message}\n  at {fn} pos={pos}")
            else:
                if d.filename:
                    print(f"{d.kind}: {d.message}\n  at {fn}")
                else:
                    print(f"{d.kind}: {d.message}")

        if len(me.diags) >= int(getattr(args, "max_errors", 20) or 20):
            print(f"Note: stopped after {len(me.diags)} diagnostics (max-errors).")
        return 2

    except CompileError as e:
        try:
            ml = load_minilang_frontend(inp)
            fmt = getattr(ml, "format_error", None)
            fn = getattr(e, "filename", None) or inp
            pos = getattr(e, "pos", None)
            if callable(fmt) and pos is not None:
                src = read_source(fn, syntax=args.syntax if os.path.realpath(fn) == os.path.realpath(inp) else "auto")
                print(fmt(src, fn, pos, str(e), "CompileError"))
            else:
                # still show something useful even without caret formatting
                if pos is not None:
                    print(f"CompileError: {e}\n  at {fn} pos={pos}")
                else:
                    print(f"CompileError: {e}")

        except Exception:
            # last-resort fallback
            fn = getattr(e, "filename", None) or inp
            pos = getattr(e, "pos", None)
            if pos is not None:
                print(f"CompileError: {e}\n  at {fn} pos={pos}")
            else:
                print(f"CompileError: {e}")
        return 2

    except Exception as e:
        # Catch ParseError (and similar position-bearing frontend errors) nicely.
        pos = getattr(e, "pos", None)
        fn = getattr(e, "filename", None) or inp
        kind = type(e).__name__

        if pos is not None:
            try:
                ml = load_minilang_frontend(inp)
                fmt = getattr(ml, "format_error", None)
                if callable(fmt):
                    # If the exception already carries the normalized source (set by frontend.parse_program),
                    # prefer that; otherwise normalize the on-disk text so caret positions match.
                    src = getattr(e, "source", None)
                    if not isinstance(src, str):
                        src = read_source(fn, syntax=args.syntax if os.path.realpath(fn) == os.path.realpath(inp) else "auto")
                    print(fmt(src, fn, pos, str(e), kind))
                    return 2
            except Exception:
                pass

            # Fallback if formatter fails
            print(f"{kind}: {e}\n  at {fn} pos={pos}")
            return 2

        # Non-position exceptions: keep it clean (or print traceback if you have a flag)
        print(f"{kind}: {e}")
        return 2

    if args.object_emit_only:
        return 0
    try:
        append_resources(out, embedded)
    except OSError as e:
        print(f"ProjectError: cannot write embedded resources: {e}")
        return 2

    if pack_options.mode == 'compile':
        try:
            packing.transform(out, out, pack_options.upx, replace=True)
        except (packing.PackingError, OSError) as e:
            print(f"PackError: {e}; unpacked compiler output retained at {out}")
            return 2

    if args.target == 'minux-x64' and os.path.getsize(out) > 16*1024*1024:
        print('CompileError: MinUX loader accepts images up to 16 MiB; use --pack or reduce the program. Output retained at ' + str(out))
        return 2

    try:
        if project_cache_enabled and project_fingerprint(project_build, inp, include_dirs) != project_digest:
            print("[incremental] inputs changed during compilation; artifact cache not published")
            project_cache_enabled = False
        project_store(project_build if project_cache_enabled else None, project_digest, out)
    except OSError as e:
        print(f"ProjectError: cannot update incremental cache: {e}")
        return 2

    image_kind = 'Mach-O' if args.target == 'macos-arm64' else ('ELF' if args.target in ('linux-x64', 'minux-x64') else 'PE')
    architecture = 'arm64' if args.target == 'macos-arm64' else 'x64'
    print(f"OK: wrote {out} (native {architecture} {image_kind}, MiniLang Python compiler {COMPILER_VERSION})")
    if args.asm:
        asm_path = args.asm_out or (os.path.splitext(out)[0] + ".asm")
        print(f"OK: wrote {asm_path}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
