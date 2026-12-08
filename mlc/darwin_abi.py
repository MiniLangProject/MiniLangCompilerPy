"""Collision-free identity for an explicitly typed Darwin C call signature.

One C symbol can legally be declared through multiple signatures, notably
objc_msgSend and fixed, explicitly typed views of a variadic function. A native
pointer may be shared, but its argument-marshalling thunk must match each view.
"""
from .sysv_runtime import _extern_param_type
from .tools import extern_library_label_token


def physical_type(param):
    ty = _extern_param_type(param)
    if ty in ('void', 'none', ''):
        return 'v'
    if ty == 'double':
        return 'f8'
    if ty == 'f32':
        return 'f4'
    if ty in ('i8', 'i16', 'i32', 'u8', 'u16', 'u32'):
        return ('s' if ty[0] == 'i' else 'u') + str(int(ty[1:]) // 8)
    if ty == 'bool':
        return 'u1'
    if ty in ('int', 'i64', 'u64', 'ptr', 'pointer', 'cstr', 'cstring', 'wstr', 'wstring', 'bytes', 'buffer', 'bytebuffer'):
        return 'g8'
    raw = param.get('ty', '') if isinstance(param, dict) else str(param)
    return 'a' + extern_library_label_token(raw)


def signature_key(sig):
    params = sig.get('params', [])
    fixed = sig.get('variadic_fixed', -1)
    return ('p' + str(len(params)) + '_' + '_'.join(physical_type(p) for p in params)
            + '_r' + physical_type(sig.get('ret_ty', 'void')) + '_v' + str(fixed + 1))


def iat_label(library, symbol, sig):
    # The symbol's byte count keeps names containing the separator unambiguous.
    return ('iat_' + extern_library_label_token(library) + '_'
            + str(len(symbol.encode('utf-8'))) + '_' + symbol + '__' + signature_key(sig))


def aggregate_layout(param, layouts):
    if isinstance(param, dict):
        if param.get('out'):
            return None
        ty = str(param.get('ty', ''))
    else:
        ty = str(param)
    layout = (layouts or {}).get(ty)
    return layout if isinstance(layout, dict) and not layout.get('binary') else None


def hfa_fields(layout, layouts):
    """Return homogeneous scalar FP members after recursively flattening structs."""
    fields = []
    for ty, offset in zip(layout.get('types', []), layout.get('offsets', [])):
        nested = aggregate_layout(ty, layouts)
        if nested:
            members = hfa_fields(nested, layouts)
            if not members:
                return []
            fields.extend((width, offset + nested_offset) for width, nested_offset in members)
        elif ty.lower() in ('double', 'f64', 'f32'):
            fields.append((4 if ty.lower() == 'f32' else 8, offset))
        else:
            return []
    if not 1 <= len(fields) <= 4 or any(width != fields[0][0] for width, _ in fields):
        return []
    return fields
