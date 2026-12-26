"""Managed semantic bridges and relocatable type IDs for native modules.

These helpers use the ordinary MiniLang calling convention and tagged values.
They neither create C handles nor copy managed values across a module boundary.
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
import re

from .constants import ERROR_STRUCT_ID, TAG_ENUM
from .errors import CompileError
from .tools import enc_enum


PREFIX = "__ml_native_semantic_"
SOURCE_NAME = "__ml_native_semantics__"
BINARY_BUILTINS = {"is": "nativeIsBinaryStruct", "ptr": "nativeBinaryPtr",
                   "size": "nativeBinarySize", "ref": "nativeBinaryRefOffset"}


def encoded_key(key: str) -> str:
    """Encode a semantic key as UTF-8 hexadecimal for stable assembly labels."""
    return str(key).encode("utf-8").hex()


def function_name(key: str) -> str:
    """Return the generated managed helper name for a semantic key."""
    return PREFIX + encoded_key(key)


def active(cg, *, type_slot_only=False) -> bool:
    """Report whether current module code must use host-bound semantic bridges."""
    enabled = bool(getattr(cg, "native_module_mode", False)
                   or (getattr(cg, "heap_config", {}) or {}).get("native_module_mode"))
    name = str(getattr(cg, "_current_fn_qname", "") or "")
    return (enabled and not getattr(cg, "native_semantic_host", False)
            and not name.startswith("__ml_lib_")
            and (type_slot_only or not name.startswith(PREFIX)))


def _identifier(name: str, *, qualified: bool = False) -> bool:
    parts = str(name).split(".") if qualified else [str(name)]
    return bool(parts) and all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", part) is not None
                               for part in parts)


def _member_name(name: str) -> bool:
    if _identifier(name):
        return True
    parts = str(name).split("$")
    return (len(parts) == 3 and parts[0] == "__ml_hidden"
            and _identifier(parts[1], qualified=True) and _identifier(parts[2]))


def describe_key(key: str) -> tuple[str, str, int]:
    """Validate a semantic key and return its operation, name and managed arity."""
    if not isinstance(key, str):
        raise CompileError("Invalid native semantic key")
    if key.startswith(("get:", "set:")):
        kind, name = key.split(":", 1)
        if _member_name(name):
            return kind, name, 1 if kind == "get" else 2
    elif key.startswith("is:"):
        name = key[3:]
        if _identifier(name, qualified=True):
            return "is", name, 1
    elif key.startswith("binary:"):
        parts = key.split(":")
        if len(parts) == 2 and parts[1] in BINARY_BUILTINS:
            return "binary", parts[1], 2 if parts[1] == "ref" else 1
        if len(parts) == 3 and parts[1] == "offset" and _member_name(parts[2]):
            return "binary-offset", parts[2], 1
    elif key.startswith("call:"):
        count_text = key[5:]
        if len(count_text) <= 5 and count_text.isascii() and count_text.isdigit():
            count = int(count_text)
            if 0 <= count <= 65535 and str(count) == count_text:
                return "call", "", count + 1
    elif key.startswith("method:"):
        parts = key.split(":")
        if len(parts) == 3 and _member_name(parts[1]) and len(parts[2]) <= 5 and parts[2].isascii() and parts[2].isdigit():
            count = int(parts[2])
            if 0 <= count <= 65535 and str(count) == parts[2]:
                return "method", parts[1], count + 1
    raise CompileError(f"Invalid native semantic key {key!r}")


def request(cg, key: str) -> str:
    """Register a semantic bridge request and return its managed function label."""
    _, _, arity = describe_key(key)
    label = "fn_user_" + function_name(key)
    requests = getattr(cg, "native_semantic_requests", None)
    if requests is None:
        cg.native_semantic_requests = requests = {}
    requests[key] = [label, arity]
    return label


def _walk(value):
    if isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)
    elif is_dataclass(value):
        yield value
        for field in fields(value):
            if not field.name.startswith("_ml_"):
                yield from _walk(getattr(value, field.name))


def prepare(program, requested_keys=()):
    """Append closed-world default helpers and return [program, key->name].

    Call after language preparation, before codegen planning.  A module uses
    its local helpers when called through the legacy C ABI.  A MiniLang host
    binds the same keys to helpers planned over the entire imported type graph.
    """
    from . import minilang_parser as ml

    keys = set(str(key) for key in requested_keys)
    keys.update(("is:error", "call:2"))
    keys.update("binary:" + operation for operation in BINARY_BUILTINS)
    keys.update("is:" + name for name in getattr(ml, "LANGUAGE_INTERFACE_NAMES", ()))
    for field in ("code", "message", "script", "func", "line"):
        keys.update(("get:" + field, "set:" + field, "binary:offset:" + field))
    packages = {}

    def declarations(body, prefix="", inherited_file=""):
        current_file = inherited_file
        current_prefix = prefix
        for node in body:
            filename = str(getattr(node, "_filename", "") or current_file)
            if filename != current_file:
                current_file = filename
                current_prefix = packages.get(filename, "")
            kind = type(node).__name__
            if kind == "NamespaceDecl":
                current_prefix = node.name + "."
                packages[filename] = current_prefix
            elif kind == "NamespaceDef":
                declarations(node.body, current_prefix + node.name + ".", current_file)
            elif kind in ("StructDef", "InterfaceDef", "EnumDef"):
                name = str(getattr(node, "qualified_name", "") or "")
                if not name:
                    name = node.name if "." in node.name else current_prefix + node.name
                keys.add("is:" + name)
                for field in list(getattr(node, "fields", []) or []):
                    keys.update(("get:" + field, "set:" + field, "binary:offset:" + field))
                if kind == "StructDef":
                    if getattr(node, "is_class", False):
                        minimum = int(getattr(node, "_constructor_min", 0) or 0)
                        maximum = int(getattr(node, "_constructor_max", 0) or 0)
                        keys.update(f"call:{arity}" for arity in range(minimum, maximum + 1))
                    else:
                        keys.add(f"call:{len(node.fields)}")
                for method in list(getattr(node, "methods", []) or []):
                    if not getattr(method, "is_static", False) and not method.name.startswith(("__ml_method$", "__ml_super$")):
                        maximum = len(method.params)
                        minimum = maximum
                        variadic = getattr(method, "variadic_index", -1)
                        if isinstance(variadic, int) and variadic >= 0:
                            minimum = variadic
                        defaults = list(getattr(method, "param_defaults", ()) or ())
                        while minimum > 0 and minimum <= len(defaults) and defaults[minimum - 1] is not None:
                            minimum -= 1
                        name = (method.name.split("$")[1] if method.name.startswith("__ml_overload$")
                                else method.name)
                        keys.update(f"method:{name}:{arity}"
                                    for arity in range(minimum, maximum + 1))

    declarations(program)
    for node in _walk(program):
        kind = type(node).__name__
        if kind in ("FunctionDef", "Lambda"):
            maximum = len(node.params)
            minimum = maximum
            variadic = getattr(node, "variadic_index", -1)
            if isinstance(variadic, int) and variadic >= 0:
                minimum = variadic
            defaults = list(getattr(node, "param_defaults", ()) or ())
            while minimum > 0 and minimum <= len(defaults) and defaults[minimum - 1] is not None:
                minimum -= 1
            keys.update(f"call:{arity}" for arity in range(minimum, maximum + 1))
        elif kind in ("Member", "SafeMember"):
            if not node.name.startswith(("__ml_method$", "__ml_super$", "__ml_overload$")):
                keys.add("get:" + node.name)
        elif kind == "SetMember":
            keys.add("set:" + node.field)
        elif kind == "Call":
            keys.add(f"call:{len(node.args)}")
            if isinstance(node.callee, (ml.Member, ml.SafeMember)):
                if not node.callee.name.startswith(("__ml_method$", "__ml_super$", "__ml_overload$")):
                    keys.add(f"method:{node.callee.name}:{len(node.args)}")
            elif (isinstance(node.callee, ml.Var) and node.callee.name == "nativeBinaryOffset"
                  and len(node.args) == 2 and isinstance(node.args[1], ml.Str)
                  and _member_name(node.args[1].value)):
                keys.add("binary:offset:" + node.args[1].value)
    catalog = {key: function_name(key) for key in sorted(keys)}
    helpers = []
    for key, name in catalog.items():
        kind, member, arity = describe_key(key)
        params = ["receiver"] + [f"argument{i}" for i in range(arity - 1)]
        receiver = ml.Var("receiver")
        if kind == "get":
            body = [ml.Return(ml.Member(receiver, member))]
        elif kind == "set":
            body = [ml.SetMember(receiver, member, ml.Var("argument0")),
                    ml.Return(ml.Var("argument0"))]
        elif kind == "is":
            body = [ml.Return(ml.IsType(receiver, member))]
        elif kind in ("binary", "binary-offset"):
            builtin = "nativeBinaryOffset" if kind == "binary-offset" else BINARY_BUILTINS[member]
            args = [receiver, ml.Str(member)] if kind == "binary-offset" else [ml.Var(param) for param in params]
            body = [ml.Return(ml.Call(ml.Var(builtin), args))]
        else:
            target = receiver if kind == "call" else ml.Member(receiver, member)
            body = [ml.Return(ml.Call(target, [ml.Var(param) for param in params[1:]]))]
        helper = ml.FunctionDef(name, params, body)
        for node in _walk(helper):
            node._filename = SOURCE_NAME
            node._pos = 0
        helpers.append(helper)
    return [list(program) + helpers, catalog]


def _type_name(cg, kind: str, local_id: int) -> str:
    table = getattr(cg, "struct_id" if kind == "struct" else "enum_id", {}) or {}
    for name, value in table.items():
        if int(value) == int(local_id):
            return name
    return ""


def type_slot(cg, kind: str, local_id: int, qname: str = "") -> str:
    """Allocate a relocatable type ID slot, or return an empty name for fixed IDs."""
    if not active(cg, type_slot_only=True) or kind == "struct" and int(local_id) == ERROR_STRUCT_ID:
        return ""
    qname = qname or _type_name(cg, kind, local_id)
    if not qname:
        return ""
    label = "native_type_" + kind + "_" + encoded_key(qname)
    slots = getattr(cg, "native_type_slots", None)
    if slots is None:
        cg.native_type_slots = slots = {}
    if label not in slots:
        cg.data.pad_align(8)
        cg.data.add_u64(label, int(local_id))
        slots[label] = [kind, qname, int(local_id)]
    return label


def type_cmp(cg, register: str, kind: str, local_id: int, qname: str = "", *, width=32):
    """Emit a type ID comparison using the bound slot when relocation is required."""
    label = type_slot(cg, kind, local_id, qname)
    a = cg.asm
    if not label:
        (a.cmp_r64_imm if width == 64 else a.cmp_r32_imm)(register, local_id)
        return
    scratch = "r11" if register not in ("r11", "r11d") else "rax"
    a.push_reg(scratch)
    a.lea_r64_rip(scratch, label)
    a.mov_r64_membase_disp(scratch, scratch, 0)
    if width == 64:
        a.cmp_r64_r64(register, scratch)
    else:
        a.cmp_r32_r32(register, "r11d" if scratch == "r11" else "eax")
    a.pop_reg(scratch)  # POP does not change the comparison flags.


def type_store(cg, base: str, offset: int, kind: str, local_id: int, qname: str = ""):
    """Emit a 32-bit type ID store using the current host binding when available."""
    label = type_slot(cg, kind, local_id, qname)
    a = cg.asm
    if not label:
        a.mov_membase_disp_imm32(base, offset, local_id, qword=False)
        return
    scratch = "r10" if base != "r10" else "r11"
    a.push_reg(scratch)
    a.lea_r64_rip(scratch, label)
    a.mov_r64_membase_disp(scratch, scratch, 0)
    a.mov_membase_disp_r32(base, offset, scratch + "d")
    a.pop_reg(scratch)


def emit_enum(cg, qname: str, local_id: int, variant: int):
    """Emit a tagged enum value in RAX using its relocatable host type identity."""
    label = type_slot(cg, "enum", local_id, qname)
    a = cg.asm
    if not label:
        a.mov_rax_imm64(enc_enum(local_id, variant))
        return
    a.mov_rax_rip_qword(label)
    a.shl_rax_imm8(3)
    a.push_reg("r11")
    a.mov_r64_imm64("r11", ((int(variant) & 0xFFFF) << 19) | TAG_ENUM)
    a.or_r64_r64("rax", "r11")
    a.pop_reg("r11")
