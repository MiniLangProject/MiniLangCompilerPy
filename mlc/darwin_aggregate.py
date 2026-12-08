"""Managed C-aggregate wrappers for Apple's AArch64 ABI.

Each invocation owns native copies in its stack frame, with a precise managed
root frame spanning the original arguments and construction temporaries. Large
C structs can therefore be passed indirectly without exposing mutable managed
object layout, and callback/GC reentry cannot lose an argument or partial result.
"""
from .darwin_abi import aggregate_layout
from .constants import OBJ_STRUCT, OBJ_ARRAY, TAG_INT, ERR_EXTERN_CONVERSION
from .tools import align_up


def has_aggregate(cg, sig):
    return bool(aggregate_layout(sig.get('ret_ty'), cg.extern_structs) or
                any(aggregate_layout(p, cg.extern_structs) for p in sig.get('params', [])))


def emit_direct_call(cg, node, name):
    sig, a = cg.extern_sigs[name], cg.asm
    params = sig.get('params', [])
    given = len(node.args)
    if given > len(params) or any(not isinstance(p, dict) or not p.get('out') for p in params[given:]):
        raise cg.error('Extern call arity mismatch: ' + name, node)
    size = given * 8
    roots = cg.alloc_expr_temps(size) if size else 0
    for index, expression in enumerate(node.args):
        cg.emit_expr(expression)
        a.mov_membase_disp_r64('rsp', roots + index * 8, 'rax')
    for index in range(given):
        if index < 4:
            a.mov_r64_membase_disp(('rcx', 'rdx', 'r8', 'r9')[index], 'rsp', roots + index * 8)
        else:
            a.mov_r64_membase_disp('rax', 'rsp', roots + index * 8)
            a.mov_membase_disp_r64('rsp', 32 + (index - 4) * 8, 'rax')
    label = cg.extern_stub_labels[name]
    if given != len(params):
        label += '_given_' + str(given)
    a.call(label)
    if size:
        cg.free_expr_temps(size)


def _type_name(param):
    return str(param.get('ty', '') if isinstance(param, dict) else param)


def _depth(ty, layouts):
    layout = aggregate_layout(ty, layouts)
    return 0 if not layout else 1 + max((_depth(t, layouts) for t in layout['types']), default=0)


def emit_stubs(cg, name, sig, label):
    params = sig.get('params', [])
    minimum = len(params)
    while minimum and isinstance(params[minimum - 1], dict) and params[minimum - 1].get('out'):
        minimum -= 1
    old_hook = cg.asm._before_call
    cg.asm._before_call = None
    try:
        for given in range(minimum, len(params) + 1):
            _emit_stub(cg, name, sig, label if given == len(params) else label + '_given_' + str(given), given)
    finally:
        cg.asm._before_call = old_hook


def _emit_stub(cg, name, sig, label, given):
    a, n = cg.asm, cg.asm.native
    params = sig.get('params', [])
    ret = sig.get('ret_ty', 'void')
    ret_layout = aggregate_layout(ret, cg.extern_structs)
    count = len(params)
    outgoing = max(64, 32 + max(0, count - 4) * 8)
    roots = align_up(outgoing, 8)
    result_root = roots + count * 8
    scratch = result_root + 8
    depth = max([_depth(ret, cg.extern_structs)] + [_depth(_type_name(p), cg.extern_structs) for p in params]) + 2
    root_end = scratch + depth * 8
    record = root_end
    native_args = record + 24
    storage = align_up(native_args + count * 8, 8)
    buffers = {}
    for index, param in enumerate(params):
        layout = aggregate_layout(_type_name(param), cg.extern_structs)
        if layout or index >= given:
            buffers[index] = storage
            storage += max(8, align_up(layout['size'] if layout else 8, 8))
    result_buffer = storage
    if ret_layout:
        storage += max(8, align_up(ret_layout['size'], 8))
    frame = align_up(storage + 8, 16) - 8
    fail, cleanup, resolved = label + '_fail', label + '_cleanup', label + '_resolved'
    cg.used_helpers.update(('fn_alloc', 'fn_gc_native_enter', 'fn_gc_native_leave'))
    a.mark(label)
    a.sub_rsp_imm32(frame)
    for offset in range(roots, root_end, 8):
        a.mov_membase_disp_imm32('rsp', offset, 3, qword=True)
    for index in range(given):
        if index < 4:
            a.mov_membase_disp_r64('rsp', roots + index * 8, ('rcx', 'rdx', 'r8', 'r9')[index])
        else:
            a.mov_r64_membase_disp('rax', 'rsp', frame + 40 + (index - 4) * 8)
            a.mov_membase_disp_r64('rsp', roots + index * 8, 'rax')
    for offset in range(align_up(native_args + count * 8, 8), storage, 8):
        a.mov_membase_disp_imm32('rsp', offset, 0, qword=True)
    cg.emit_gc_push_root_frame(record, roots, root_end)

    def pack(ty, source_root, destination, depth=0):
        layout = aggregate_layout(ty, cg.extern_structs)
        if layout:
            sid = cg.struct_id[ty]
            a.mov_r64_membase_disp('rax', 'rsp', source_root)
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', fail)
            a.mov_r64_r64('r10', 'rax')
            a.and_r64_imm8('r10', 7)
            a.jcc('ne', fail)
            a.mov_r32_membase_disp('r10d', 'rax', 0)
            a.cmp_r32_imm('r10d', OBJ_STRUCT)
            a.jcc('ne', fail)
            a.mov_r32_membase_disp('r10d', 'rax', 4)
            a.cmp_r32_imm('r10d', sid)
            a.jcc('ne', fail)
            for index, (field_type, offset) in enumerate(zip(layout['types'], layout['offsets'])):
                a.mov_r64_membase_disp('rax', 'rsp', source_root)
                a.mov_r64_membase_disp('rax', 'rax', 8 + index * 8)
                child_root = scratch + depth * 8
                a.mov_membase_disp_r64('rsp', child_root, 'rax')
                pack(field_type, child_root, destination + offset, depth + 1)
            return
        ty = ty.lower()
        a.mov_r64_membase_disp('rax', 'rsp', source_root)
        if ty in ('double', 'f64', 'f32'):
            cg.emit_to_double_xmm(0, fail)
            if ty == 'f32':
                n.fcvt_s_d(0, 0)
            n.str_fp(0, 4, destination, 4 if ty == 'f32' else 8)
        else:
            cg._emit_extern_arg_to_native(ty, fail, sig.get('pos'))
            width = 1 if ty in ('i8', 'u8', 'bool') else 2 if ty in ('i16', 'u16') else 4 if ty in ('i32', 'u32') else 8
            n.str(0, 4, destination, width)

    def unpack(ty, source, depth=0):
        layout = aggregate_layout(ty, cg.extern_structs)
        if layout:
            root = scratch + depth * 8
            a.mov_rcx_imm32(8 + len(layout['types']) * 8)
            a.call('fn_alloc')
            a.mov_membase_disp_r64('rsp', root, 'rax')
            a.mov_membase_disp_imm32('rax', 0, OBJ_STRUCT, qword=False)
            a.mov_membase_disp_imm32('rax', 4, cg.struct_id[ty], qword=False)
            for index in range(len(layout['types'])):
                a.mov_membase_disp_imm32('rax', 8 + index * 8, 3, qword=True)
            for index, (field_type, offset) in enumerate(zip(layout['types'], layout['offsets'])):
                unpack(field_type, source + offset, depth + 1)
                a.mov_r64_membase_disp('r11', 'rsp', root)
                a.mov_membase_disp_r64('r11', 8 + index * 8, 'rax')
            a.mov_r64_membase_disp('rax', 'rsp', root)
        else:
            ty = ty.lower()
            if ty in ('double', 'f64', 'f32'):
                n.ldr_fp(0, 4, source, 4 if ty == 'f32' else 8)
                if ty == 'f32':
                    n.fcvt_d_s(0, 0)
                cg._emit_extern_ret_from_native('double', sig.get('pos'))
            else:
                width = 1 if ty in ('i8', 'u8', 'bool') else 2 if ty in ('i16', 'u16') else 4 if ty in ('i32', 'u32') else 8
                n.ldr(0, 4, source, width)
                cg._emit_extern_ret_from_native(ty, sig.get('pos'))

    for index, param in enumerate(params):
        ty = _type_name(param)
        is_out = isinstance(param, dict) and param.get('out')
        layout = aggregate_layout(param, cg.extern_structs)
        if index >= given:
            a.lea_r64_membase_disp('rax', 'rsp', buffers[index])
            a.mov_membase_disp_r64('rsp', native_args + index * 8, 'rax')
        elif layout:
            pack(ty, roots + index * 8, buffers[index])
            a.lea_r64_membase_disp('rax', 'rsp', buffers[index])
            a.mov_membase_disp_r64('rsp', native_args + index * 8, 'rax')
        else:
            a.mov_r64_membase_disp('rax', 'rsp', roots + index * 8)
            if ty.lower() in ('double', 'f32') and not is_out:
                cg.emit_to_double_xmm(0, fail)
                a.movsd_membase_disp_xmm('rsp', native_args + index * 8, 'xmm0')
            else:
                cg._emit_extern_arg_to_native('ptr' if is_out else ty, fail, sig.get('pos'))
                a.mov_membase_disp_r64('rsp', native_args + index * 8, 'rax')
    a.call('fn_gc_native_enter')
    for index, param in enumerate(params):
        if index < 4:
            if _type_name(param).lower() in ('double', 'f32') and not (isinstance(param, dict) and param.get('out')):
                a.movsd_xmm_membase_disp('xmm' + str(index), 'rsp', native_args + index * 8)
            else:
                a.mov_r64_membase_disp(('rcx', 'rdx', 'r8', 'r9')[index], 'rsp', native_args + index * 8)
        else:
            a.mov_r64_membase_disp('rax', 'rsp', native_args + index * 8)
            a.mov_membase_disp_r64('rsp', 32 + (index - 4) * 8, 'rax')
    if ret_layout:
        a.lea_r64_membase_disp('r10', 'rsp', result_buffer)
    a.call_rip_qword(cg._extern_iat_label(sig['dll'], sig.get('symbol', name), sig))
    a.jcc('ae', resolved)
    a.call('fn_gc_native_leave')
    cg._emit_make_error_const(ERR_EXTERN_CONVERSION, 'Extern resolution failed: ' + name)
    a.jmp(cleanup)
    a.mark(resolved)
    a.call('fn_gc_native_leave')
    if given < count:
        if str(ret).lower() == 'bool':
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', fail)
        if count - given == 1:
            unpack(_type_name(params[given]), buffers[given])
        else:
            a.mov_rcx_imm32(8 + (count - given) * 8)
            a.call('fn_alloc')
            a.mov_membase_disp_r64('rsp', result_root, 'rax')
            a.mov_membase_disp_imm32('rax', 0, OBJ_ARRAY, qword=False)
            a.mov_membase_disp_imm32('rax', 4, count - given, qword=False)
            for index in range(count - given):
                a.mov_membase_disp_imm32('rax', 8 + index * 8, 3, qword=True)
            for index in range(given, count):
                unpack(_type_name(params[index]), buffers[index])
                a.mov_r64_membase_disp('r11', 'rsp', result_root)
                a.mov_membase_disp_r64('r11', 8 + (index - given) * 8, 'rax')
            a.mov_r64_membase_disp('rax', 'rsp', result_root)
    elif ret_layout:
        unpack(ret, result_buffer)
    else:
        cg._emit_extern_ret_from_native(ret, sig.get('pos'))
    a.jmp(cleanup)
    a.mark(fail)
    cg._emit_make_error_const(ERR_EXTERN_CONVERSION, 'Extern aggregate argument or result conversion failed: ' + name)
    a.mark(cleanup)
    cg.emit_gc_pop_root_frame(record)
    a.add_rsp_imm32(frame)
    a.ret()
