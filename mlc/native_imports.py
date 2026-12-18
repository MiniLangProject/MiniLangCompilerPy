"""Declaration discovery and binding metadata for dynamic MiniLang imports.

Imported function implementations remain in the native library. Declaration
trees supply names, types and default expressions to the ordinary language
frontend; bodyless declarations become native managed-call trampolines.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import zlib

from . import native_module as wire
from . import native_module_ast as ast
from .errors import CompileError


FORMAT = "MiniLang-native-module"
VERSION = 1


def identity(data):
    """Return the CRC32/CRC32C pair of the canonical wire representation."""
    raw = wire.encode_data(data)
    return [zlib.crc32(raw), wire.crc32c(raw)]


def source_id(filename, root, package):
    """Match the self-hosted compiler's module keys across Windows volumes."""
    if package:
        return "p:" + package
    try:
        relative = os.path.relpath(filename, root).replace("\\", "/")
    except ValueError:
        # Windows relpath rejects different drives. In a module identity the
        # drive itself is a path component, as in _native_source_id in ML.
        parts = os.path.abspath(root).replace("\\", "/").split("/")
        relative = "../" * sum(bool(part) for part in parts)
        relative += os.path.abspath(filename).replace("\\", "/")
    return "f:" + relative


def canonical_filename(module_id):
    """Return the synthetic filename used as a native module package-table key."""
    return "<native:" + module_id + ">"


def getter_symbol(module_id):
    """Derive the versioned descriptor export name from a module identity."""
    raw = module_id.encode("utf-8")
    return "__ml_native_" + format(zlib.crc32(raw), "08x") + format(wire.crc32c(raw), "08x") + "_v1"


def is_native_path(path):
    """Recognize DLL/SO filenames without loading or inspecting their contents."""
    return str(path).lower().endswith((".dll", ".so"))


def _strip_bodies(frontend, statements):
    """Keep the complete public declaration graph, never executable bodies."""
    for node in statements:
        if isinstance(node, frontend.FunctionDef):
            node.body = []
        elif isinstance(node, frontend.NamespaceDef):
            _strip_bodies(frontend, node.body)
        elif isinstance(node, (frontend.StructDef, frontend.InterfaceDef)):
            _strip_bodies(frontend, node.methods)
        elif isinstance(node, frontend.Assign):
            literal = frontend.VoidLit()
            literal._filename = getattr(node, "_filename", "")
            literal._pos = getattr(node, "_pos", 0) or 0
            # A fixed global binding's contract is encoded in this guard.
            # Preserve the declaration marker, never its executable value.
            if isinstance(node.expr, frontend.TypeGuard) and node.expr.binding_write == 1:
                node.expr.expr = literal
            else:
                node.expr = literal


@dataclass
class Snapshot:
    """Source declarations, canonical identities and dependencies for one emitted module."""
    target: str
    entry_id: str
    records: list
    aliases: list
    file_map: dict
    dependencies: list
    api: list

    @property
    def config(self):
        return {"get_symbol": getter_symbol(self.entry_id),
                "api_crc32": self.api[0], "api_crc32c": self.api[1],
                "canonical_file_map": self.file_map, "module_id": self.entry_id,
                "dependencies": self.dependencies}

    def envelope(self, abi_manifest):
        return [FORMAT, VERSION, self.target, self.entry_id, self.records, self.aliases, abi_manifest]

    def enrich_globals(self, cg):
        """Publish globals actually created by function-level global directives.

        The probe owns name resolution: an unqualified directive can reuse a
        namespace, package or root binding. No function implementation is added
        to the interface and no initializer is executed by the consuming host.
        """
        records = {canonical_filename(record[0]): record for record in self.records}
        known = set()

        def declarations(nodes, prefix=""):
            for node in nodes:
                if isinstance(node, cg.ml.NamespaceDecl):
                    prefix = node.name + "."
                elif isinstance(node, cg.ml.NamespaceDef):
                    declarations(node.body, prefix + node.name + ".")
                else:
                    name = getattr(node, "name", None)
                    if isinstance(name, str) and name:
                        known.add(name if "." in name else prefix + name)

        for record in self.records:
            declarations(ast.restore(record[2], cg.ml))
        additions = []
        for name, binding in (getattr(cg, '_scope_stack', [{}])[0] or {}).items():
            node = getattr(binding, "decl_node", None)
            if (getattr(binding, "kind", None) != "global"
                    or not isinstance(node, cg.ml.GlobalDecl) or name in known):
                continue
            canonical = self.file_map.get(getattr(node, "_filename", ""))
            if canonical in records:
                additions.append((name, canonical))
                known.add(name)
        for name, canonical in sorted(additions):
            value = cg.ml.VoidLit()
            declaration = cg.ml.Assign(name, value)
            for node in (value, declaration):
                node._filename = canonical
                node._pos = 0
            projected = ast.project(declaration, omit_positions=True)
            records[canonical][2][1].append(projected)
        if additions:
            self.api = identity([VERSION, self.target, self.entry_id,
                                 [record[:3] for record in self.records],
                                 self.aliases, self.dependencies])
        return self


@dataclass
class NativeImport:
    """Validated declarations and binding metadata read from a native module image."""
    path: str
    entry_id: str
    records: list
    aliases: list
    manifest: list

    @property
    def get_symbol(self):
        return self.manifest[0]

    @property
    def api(self):
        return self.manifest[1:3]

    @property
    def dependencies(self):
        return self.manifest[4]

    @property
    def semantic_keys(self):
        return self.manifest[5]


def snapshot(frontend, program, packages, aliases, entry, target, imports=()):
    """Capture source declarations before library support and language lowering."""
    entry = os.path.realpath(os.path.abspath(entry))
    root = os.path.dirname(entry)
    groups = {}
    for statement in program:
        filename = getattr(statement, "_filename", None) or entry
        if filename.startswith("<native:"):
            continue  # a referenced binary stays a separate dynamic dependency
        groups.setdefault(filename, []).append(statement)
    file_map = {}
    ids = {}
    for filename in groups:
        package = packages.get(filename)
        module_id = source_id(filename, root, package)
        ids[filename] = module_id
        file_map[filename] = canonical_filename(module_id)
    records = []
    for filename, statements in groups.items():
        complete = ast.project(statements, filenames=file_map, omit_positions=True)
        interface = copy.deepcopy(statements)
        _strip_bodies(frontend, interface)
        records.append([ids[filename], packages.get(filename),
                        ast.project(interface, filenames=file_map, omit_positions=True), identity(complete)])
    records.sort(key=lambda record: record[0])
    if entry not in ids:
        raise CompileError("MiniLang library has no entry module declarations", filename=entry)
    alias_pairs = sorted([str(key), str(value)] for key, value in aliases.items())
    dependencies = [[os.path.basename(item.path), item.entry_id, *item.api] for item in imports]
    signature = [VERSION, target, ids[entry], [record[:3] for record in records], alias_pairs, dependencies]
    return Snapshot(target, ids[entry], records, alias_pairs, file_map, dependencies, identity(signature))


def read(path, target):
    """Read a bounded module envelope and validate its declaration contract."""
    value = wire.read_module(path, target=target)
    try:
        if not isinstance(value, list) or len(value) != 7 or value[:2] != [FORMAT, VERSION]:
            raise ValueError("Unsupported MiniLang native module schema")
        _, _, declared_target, entry_id, records, aliases, manifest = value
        if declared_target != target:
            raise ValueError("MiniLang module metadata target does not match the program")
        if not isinstance(entry_id, str) or not entry_id or "\0" in entry_id:
            raise ValueError("Invalid MiniLang entry module identity")
        if not isinstance(records, list) or not records or len(records) > 10000:
            raise ValueError("Invalid MiniLang module declaration list")
        known = set()
        for record in records:
            if not isinstance(record, list) or len(record) != 4:
                raise ValueError("Invalid MiniLang module declaration record")
            module_id, package, interface, content = record
            if (not isinstance(module_id, str) or not module_id.startswith(("p:", "f:"))
                    or "\0" in module_id or module_id in known):
                raise ValueError("Invalid or duplicate MiniLang module identity")
            if package is not None and (not isinstance(package, str) or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", package)):
                raise ValueError("Invalid MiniLang module package")
            if package and module_id != "p:" + package:
                raise ValueError("MiniLang package does not match module identity")
            if (not isinstance(content, list) or len(content) != 2
                    or any(type(number) is not int or not 0 <= number <= 0xFFFFFFFF for number in content)):
                raise ValueError("Invalid MiniLang module content identity")
            known.add(module_id)
        if entry_id not in known:
            raise ValueError("MiniLang entry module is absent from its declaration list")
        if not isinstance(aliases, list):
            raise ValueError("Invalid MiniLang module aliases")
        for pair in aliases:
            if (not isinstance(pair, list) or len(pair) != 2
                    or not all(isinstance(item, str) and item and "\0" not in item for item in pair)):
                raise ValueError("Invalid MiniLang module alias")
        if not isinstance(manifest, list) or len(manifest) != 6:
            raise ValueError("Invalid MiniLang native ABI manifest")
        if manifest[0] != getter_symbol(entry_id):
            raise ValueError("MiniLang descriptor symbol does not match its module")
        if any(type(number) is not int or not 0 <= number <= 0xFFFFFFFF for number in manifest[1:4]):
            raise ValueError("Invalid MiniLang native ABI version or fingerprint")
        dependencies, semantic_keys = manifest[4:6]
        if not isinstance(dependencies, list) or not isinstance(semantic_keys, list):
            raise ValueError("Invalid MiniLang native dependency manifest")
        for dependency in dependencies:
            if (not isinstance(dependency, list) or len(dependency) != 4
                    or not isinstance(dependency[0], str) or not dependency[0]
                    or os.path.basename(dependency[0]) != dependency[0] or "/" in dependency[0] or "\\" in dependency[0]
                    or "\0" in dependency[0] or not isinstance(dependency[1], str)
                    or any(type(number) is not int or not 0 <= number <= 0xFFFFFFFF for number in dependency[2:])):
                raise ValueError("Invalid MiniLang native dependency")
        if not all(isinstance(key, str) and key and "\0" not in key for key in semantic_keys):
            raise ValueError("Invalid MiniLang semantic binding key")
        expected = identity([VERSION, target, entry_id, [record[:3] for record in records], aliases, dependencies])
        if manifest[1:3] != expected:
            raise ValueError("MiniLang native interface fingerprint mismatch")
        return NativeImport(os.path.realpath(os.path.abspath(path)), entry_id, records, aliases, manifest)
    except (ValueError, TypeError, RecursionError) as exc:
        raise CompileError(str(exc), filename=str(path)) from exc


def declarations(frontend, record, owner):
    """Restore interface nodes and mark actual implementations as opaque calls."""
    module_id, package, interface, _ = record
    try:
        statements = ast.restore(interface, frontend)
        if not isinstance(statements, list):
            raise ValueError("MiniLang module declarations must be an array")
    except (ValueError, TypeError, RecursionError) as exc:
        raise CompileError(str(exc), filename=owner.path) from exc

    def mark(nodes, prefix="", *, in_interface=False):
        for node in nodes:
            node._filename = canonical_filename(module_id)
            if isinstance(node, frontend.NamespaceDecl):
                prefix = node.name + "."
            elif isinstance(node, frontend.NamespaceDef):
                mark(node.body, prefix + node.name + ".", in_interface=in_interface)
            elif isinstance(node, frontend.StructDef):
                for method in node.methods:
                    method_prefix = prefix + node.name + (".__static__." if method.is_static else ".")
                    mark([method], method_prefix)
            elif isinstance(node, frontend.InterfaceDef):
                mark(node.methods, prefix + node.name + ".", in_interface=True)
            elif isinstance(node, frontend.FunctionDef) and not in_interface:
                if node.body:
                    raise CompileError("MiniLang native interfaces cannot contain function implementations", filename=owner.path)
                node._ml_native_key = prefix + node.name
                node._ml_native_owner = owner.get_symbol
                node.is_inline = False
                if node.is_async or node.is_iterator:
                    node.return_type = None
                    node.return_optional = False
                node.is_async = node.is_iterator = False
    mark(statements)
    from .library import _managed_type, _nodes
    # Mirror the emit side (`library.prepare_program`) exactly: normalize
    # function contracts, type guards and declared local types only. Binary and
    # extern struct layouts keep their fixed-width field types; mapping them
    # would turn an imported ``f32``/``f64`` carrier field into
    # ``__ml_native_number`` and binary layout validation rejects the module.
    for node in _nodes(statements):
        if isinstance(node, (frontend.FunctionDef, getattr(frontend, "Lambda", frontend.FunctionDef))):
            param_types = getattr(node, "param_types", None)
            if isinstance(param_types, list):
                node.param_types = [_managed_type(ty) for ty in param_types]
            if hasattr(node, "return_type"):
                node.return_type = _managed_type(node.return_type)
        if isinstance(node, (frontend.IsType, frontend.TypeGuard)):
            node.type_name = _managed_type(node.type_name)
        if isinstance(node, (frontend.Assign, frontend.ConstDecl)) and hasattr(node, "declared_type"):
            node.declared_type = _managed_type(node.declared_type)
    # Decoding replaces parser visits. Enable the conservative checks which a
    # source parser would enable when it encounters these declarations.
    frontend._typed_binding_declarations_seen = True
    frontend._typed_array_syntax_seen = True
    return statements


def deploy(imports, output):
    """Place the actual runtime libraries beside the generated application."""
    destination = Path(output).resolve().parent
    names = {}
    for item in imports:
        source = Path(item.path).resolve()
        previous = names.get(source.name)
        if previous is not None and previous != source:
            raise CompileError(f"Native libraries have the same deployment filename: {previous} and {source}")
        names[source.name] = source
        target = destination / source.name
        if source != target:
            shutil.copyfile(source, target)
            shutil.copymode(source, target)
