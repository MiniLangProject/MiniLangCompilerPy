"""Portable MiniLang declaration trees shared with the native compiler.

Only the explicit versioned parser schema is accepted. No imported Python
classes, bytecode, source evaluation, or arbitrary attribute construction is
part of this format. Native library imports use declaration bodies only;
complete projection is also used to identify duplicate source dependencies.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
import struct

from . import native_module


_SCHEMA = json.loads(Path(__file__).with_name("native_module_schema.json").read_text(encoding="utf-8"))
_NODES = {entry["kind"]: entry for entry in _SCHEMA["nodes"]}
_PY_FIELDS = {("For", "end_expr"): "end", ("ExternFunctionDef", "symbol_name"): "symbol"}
_CLASS_FLAGS = {"override_methods": "is_override", "abstract_methods": "is_abstract",
                "final_methods": "is_final"}


def project(value, *, filenames=None, omit_positions=False):
    """Project a raw AST into explicit, inert, cross-compiler data records."""
    remaining = native_module.MAX_NODES

    def visit(item, depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > native_module.MAX_DEPTH:
            raise ValueError("MiniLang declaration tree exceeds its size or nesting limit")
        if item is None or type(item) in (str, bool, int):
            return item
        if isinstance(item, (list, tuple)):
            return ["array", [visit(child, depth + 1) for child in item]]
        kind = type(item).__name__
        schema = _NODES.get(kind)
        if schema is None or not dataclasses.is_dataclass(item):
            raise ValueError(f"Unsupported MiniLang declaration node {kind}")
        pairs = []
        fields = schema["fields"]
        extensions = [field for field in fields if field.get("extension")]
        if not any(getattr(item, field["name"], None) for field in extensions):
            fields = [field for field in fields if not field.get("extension")]
        for field in fields:
            name = field["name"]
            attr = _PY_FIELDS.get((kind, name), name)
            if kind == "StructDef" and name in _CLASS_FLAGS:
                current = [method.name for method in item.methods
                           if getattr(method, _CLASS_FLAGS[name], False)]
            elif kind == "StructDef" and name == "method_visibility":
                current = [[method.name, getattr(method, "visibility", "public")] for method in item.methods]
            elif name == "_pos":
                current = 0 if omit_positions else (getattr(item, "_pos", 0) or 0)
            elif name == "_filename":
                current = getattr(item, "_filename", "") or ""
                if filenames:
                    current = filenames.get(current, current)
            elif name == "_extern_field_types":
                current = getattr(item, attr, []) or []
            elif kind == "Call" and name == "_modern_new":
                current = bool(getattr(item, attr, False))
            else:
                current = getattr(item, attr, None)
            if kind == "Num" and name == "value":
                if type(current) is float:
                    encoded = ["float", struct.pack("<d", current)]
                elif type(current) is int:
                    # Literal integers have the same signed61 semantics as the
                    # native parser, including hexadecimal mask constants.
                    encoded = ((current + (1 << 60)) & ((1 << 61) - 1)) - (1 << 60)
                else:
                    raise ValueError("Invalid MiniLang numeric literal")
            else:
                if field.get("zero_is_void") and type(current) is int and current == 0:
                    current = None
                encoded = visit(current, depth + 1)
            pairs.append([field["wire_name"], encoded])
        return ["node", kind, pairs]

    return visit(value)


def restore(value, frontend=None):
    """Reconstruct only allowlisted parser nodes from a checked data tree."""
    if frontend is None:
        from . import minilang_parser as frontend
    remaining = native_module.MAX_NODES

    def visit(item, depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > native_module.MAX_DEPTH:
            raise ValueError("MiniLang declaration tree exceeds its size or nesting limit")
        if item is None or type(item) in (str, bool, int):
            return item
        if not isinstance(item, list) or not item:
            raise ValueError("Invalid MiniLang declaration record")
        if item[0] == "array":
            if len(item) != 2 or not isinstance(item[1], list):
                raise ValueError("Invalid MiniLang declaration array")
            return [visit(child, depth + 1) for child in item[1]]
        if item[0] != "node" or len(item) != 3 or not isinstance(item[1], str):
            raise ValueError("Invalid MiniLang declaration node")
        kind = item[1]
        schema = _NODES.get(kind)
        fields = item[2]
        if schema is None:
            raise ValueError(f"Unknown MiniLang declaration node {kind}")
        expected_fields = schema["fields"]
        base_fields = [field for field in expected_fields if not field.get("extension")]
        if not isinstance(fields, list) or len(fields) not in (len(base_fields), len(expected_fields)):
            raise ValueError(f"Invalid MiniLang {kind} field count")
        values = {}
        for expected, pair in zip(expected_fields, fields):
            name = expected["name"]
            if not isinstance(pair, list) or len(pair) != 2 or pair[0] != expected["wire_name"]:
                raise ValueError(f"Invalid or duplicate MiniLang {kind} field {name}")
            raw = pair[1]
            if kind == "Num" and name == "value":
                if type(raw) is int:
                    current = raw
                elif (isinstance(raw, list) and len(raw) == 2 and raw[0] == "float"
                      and isinstance(raw[1], bytes) and len(raw[1]) == 8):
                    current = struct.unpack("<d", raw[1])[0]
                else:
                    raise ValueError("Invalid MiniLang numeric literal")
            else:
                current = visit(raw, depth + 1)
            if expected.get("extension") and not isinstance(current, list):
                raise ValueError(f"Invalid MiniLang {kind} declaration extension")
            if name == "_pos" and (type(current) is not int or current < 0):
                raise ValueError("Invalid MiniLang source position")
            if name == "_filename" and not isinstance(current, str):
                raise ValueError("Invalid MiniLang source filename")
            values[_PY_FIELDS.get((kind, name), name)] = current
        if kind == "Str" and not isinstance(values["value"], str):
            raise ValueError("Invalid MiniLang string literal")
        if kind == "Bool" and type(values["value"]) is not bool:
            raise ValueError("Invalid MiniLang Boolean literal")
        constructor = getattr(frontend, schema["constructor"], None)
        if constructor is None or not dataclasses.is_dataclass(constructor):
            raise ValueError(f"Frontend does not support MiniLang declaration {kind}")
        constructor_fields = {field.name for field in dataclasses.fields(constructor)}
        try:
            node = constructor(**{key: child for key, child in values.items() if key in constructor_fields})
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid MiniLang {kind} declaration") from exc
        for key in ("_pos", "_filename", "_extern_field_types", "_modern_new"):
            if key in values:
                setattr(node, key, values[key])
        if kind == "StructDef":
            visibility = values.get("method_visibility", [])
            if not isinstance(visibility, list):
                raise ValueError("Invalid MiniLang method visibility")
            visibility_by_name = {}
            for pair in visibility:
                if (not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str)
                        or pair[1] not in ("public", "protected", "private")):
                    raise ValueError("Invalid MiniLang method visibility")
                visibility_by_name[pair[0]] = pair[1]
            if not isinstance(node.methods, list) or not all(isinstance(method, frontend.FunctionDef) for method in node.methods):
                raise ValueError("Invalid MiniLang class methods")
            for method in node.methods:
                method.visibility = visibility_by_name.get(method.name, "public")
                for names, flag in _CLASS_FLAGS.items():
                    selected = values.get(names, [])
                    if not isinstance(selected, list) or not all(isinstance(name, str) for name in selected):
                        raise ValueError("Invalid MiniLang method modifiers")
                    setattr(method, flag, method.name in selected)
        return node

    return visit(value)


def encode(value, **kwargs):
    """Project an AST with the declared schema and encode its inert wire data."""
    return native_module.encode_data(project(value, **kwargs))


def decode(data, frontend=None):
    """Decode bounded wire data and restore only the declared frontend node types."""
    return restore(native_module.decode_data(data), frontend)
