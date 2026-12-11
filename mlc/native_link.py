"""Native managed-call trampolines and application-side DLL/SO attachment."""

from __future__ import annotations

import os

from . import native_imports, shared_runtime
from .tools import enc_void


HOST_TABLE = "ml_native_host_symbols"


def prepare(cg, imports, packages, entry):
    """Initialize native import bindings and canonical file identities for codegen."""
    cg.native_imports = list(imports)
    cg.native_function_bindings = {}
    cg.native_descriptor_imports = {}
    cg.native_dynamic_imports = []
    cg.native_type_slots = {}
    cg.native_semantic_requests = {}
    config = dict(getattr(cg, "native_module_config", None) or {})
    files = dict(config.get("canonical_file_map", {}))
    root = os.path.dirname(os.path.abspath(entry))
    for filename, package in packages.items():
        if filename.startswith("<native:"):
            files[filename] = filename
        elif not native_imports.is_native_path(filename):
            module_id = "p:" + package if package else "f:" + os.path.relpath(filename, root).replace("\\", "/")
            files[filename] = native_imports.canonical_filename(module_id)
    config["canonical_file_map"] = files
    cg.native_module_config = config
    if not imports:
        return
    shared_runtime.prepare_host(cg)
    for item in imports:
        library = os.path.basename(item.path)
        if cg.target == "windows-x64":
            symbols = cg.imports.setdefault(library, [])
            if item.get_symbol not in symbols:
                symbols.append(item.get_symbol)
            label = cg._extern_iat_label(library, item.get_symbol)
        else:
            label = "elfiat_native_" + item.get_symbol
            cg.data.pad_align(8)
            cg.data.add_u64(label, 0)
            cg.native_dynamic_imports.append((library, item.get_symbol, label))
        cg.native_descriptor_imports[item.get_symbol] = label


def binding_slot(cg, fn):
    """Return or allocate an imported function pointer slot; return None for source code."""
    key = getattr(fn, "_ml_native_key", None)
    owner = getattr(fn, "_ml_native_owner", None)
    if not key or not owner:
        return None
    identity = (owner, key)
    if identity not in cg.native_function_bindings:
        label = "ml_native_fn_" + (owner + ":" + key).encode("utf-8").hex()
        cg.data.pad_align(8)
        cg.data.add_u64(label, 0)
        cg.native_function_bindings[identity] = label
    return cg.native_function_bindings[identity]


def plan(cg):
    """Allocate all imported-code slots before startup instructions are emitted."""
    for fn in cg.user_functions.values():
        binding_slot(cg, fn)


def emit_function(cg, fn):
    """Emit one transparent managed ABI tail-call; do not lower an empty body."""
    slot = binding_slot(cg, fn)
    if slot is None:
        return False
    while cg.asm.pos & 15:
        cg.asm.nop()
    cg.asm.mark("fn_user_" + getattr(fn, "_ml_codegen_name", fn.name))
    cg.asm._emit_rip_indirect(b"\xff\x25", slot)
    return True


def emit_startup(cg):
    """Resolve implementations, bind every library, then run its initialization."""
    imports = getattr(cg, "native_imports", ())
    if not imports:
        return
    a = cg.asm
    done = cg.new_label("native_import_startup_done") if hasattr(cg, "new_label") else "ml_native_import_startup_done"
    if getattr(cg, "native_module_mode", False):
        # A library imported by another MiniLang image is attached by that
        # outer host. Its private C-mode host table must not rebind dependencies.
        a.mov_rax_rip_qword(shared_runtime.ATTACHED)
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", done)
    for (owner, key), slot in sorted(cg.native_function_bindings.items()):
        a.call_rip_qword(cg.native_descriptor_imports[owner])
        a.mov_r64_membase_disp("rcx", "rax", 48)
        key_label = "ml_native_key_" + ("f:" + key).encode("utf-8").hex()
        if key_label not in cg.rdata.labels:
            cg.rdata.add_bytes(key_label, ("f:" + key).encode("utf-8") + b"\0")
        a.lea_rdx_rip(key_label)
        a.call(shared_runtime.LOOKUP_LABEL)
        found = "ml_native_function_found_" + str(cg.new_label_id())
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", found)
        cg._emit_make_error_const(1981, "Native MiniLang library is missing function " + key)
        cg._emit_auto_errprop()
        a.mark(found)
        a.mov_rip_qword_rax(slot)
    for item in imports:
        shared_runtime.emit_host_attach(cg, cg.native_descriptor_imports[item.get_symbol],
                                        *item.api, HOST_TABLE)
        cg._emit_auto_errprop()
    for item in imports:
        shared_runtime.emit_host_init(cg, cg.native_descriptor_imports[item.get_symbol])
        cg._emit_auto_errprop()
    a.mark(done)


def finalize(cg):
    """Publish host symbols for imported trampolines and emit binding helpers."""
    if not getattr(cg, "native_imports", ()):
        return
    records = {record[0]: record for record in shared_runtime.symbol_records(cg)}
    # Opaque imported functions are deliberately absent from a DLL's exports,
    # but their host trampolines are valid targets for other attached modules.
    for name, fn in cg.user_functions.items():
        if name.startswith(("__ml_lib_", "__ml_native_semantic_")):
            continue
        label = "fn_user_" + name
        if label in cg.asm.labels:
            records["f:" + name] = ["f:" + name, label, False]
    if "ml_dynamic_managed_seen" in cg.data.labels:
        for module in cg.native_imports:
            key = f"m:{module.entry_id}:{module.api[0]}:{module.api[1]}"
            records[key] = [key, 1, True]
        for name in cg.native_module_config.get("canonical_file_map", {}).values():
            if name.startswith("<native:") and name.endswith(">"):
                identity = "n:" + name[8:-1]
                records[identity] = [identity, 1, True]
    shared_runtime.emit_symbol_table(cg, HOST_TABLE, [records[key] for key in sorted(records)])
    shared_runtime.emit_host_helpers(cg)
