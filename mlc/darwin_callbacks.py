"""Typed native C callbacks and temporary attachment of foreign pthreads.

Callback code is ordinary immutable A64 text. No executable heap, dynamic code
trampoline, or third-party FFI library is involved. Signatures are explicit:
``nativeCallback(fn, "c:ptr,i32,double->i32")``. Pointers retain all 64 bits;
C aggregates and variadic callbacks are deliberately diagnosed at compile time.
"""
from .darwin_runtime import _align, _qmem, _sp_adjust, argument_plan
from .constants import OBJ_STRUCT, OBJ_FUNCTION, OBJ_CLOSURE, OBJ_ARRAY, ERROR_STRUCT_ID, ERR_EXTERN_CONVERSION

SCALARS = frozenset(('int', 'i64', 'u64', 'i32', 'u32', 'i16', 'u16', 'i8', 'u8',
                     'bool', 'ptr', 'pointer', 'double', 'f32'))


def parse_signature(mode):
    if not mode.startswith('c:') or mode.count('->') != 1:
        raise ValueError('C callback signature must be c:TYPE,...->TYPE')
    arguments, result = mode[2:].split('->')
    params = [x.strip() for x in arguments.split(',')] if arguments.strip() else []
    result = result.strip()
    if any(x not in SCALARS for x in params) or result not in SCALARS | {'void'}:
        raise ValueError('C callbacks support scalar integers, bool, ptr, double, f32 and a void return')
    return params, result


def emit_indirect_call(cg, node):
    """Call an explicitly typed native pointer without global dispatch state."""
    from .darwin_runtime import emit_c_bridge
    from .constants import ERR_EXTERN_CONVERSION
    if len(node.args) < 2:
        raise cg.error('nativeCall expects a pointer, constant C signature and arguments', node)
    mode = cg._opt_try_const_value(node.args[1])
    if not isinstance(mode, str):
        raise cg.error('nativeCall requires a constant C signature', node)
    try:
        params, result = parse_signature(mode.lower())
    except ValueError as exc:
        raise cg.error(str(exc), node)
    if len(node.args) - 2 != len(params):
        raise cg.error('nativeCall: C signature must match the argument count', node)
    a = cg.asm
    label = '__darwin_indirect_' + str(cg.new_label_id())
    fail, done = label + '_fail', label + '_done'
    root_size = (len(params) + 1) * 8
    roots = cg.alloc_expr_temps(root_size)
    raw = cg.alloc_expr_temps(root_size)
    cg.used_helpers.update(('fn_gc_native_enter', 'fn_gc_native_leave'))
    for index, expression in enumerate([node.args[0]] + list(node.args[2:])):
        cg.emit_expr(expression)
        a.mov_membase_disp_r64('rsp', roots + index * 8, 'rax')
    for index, ty in enumerate(['ptr'] + params):
        a.mov_r64_membase_disp('rax', 'rsp', roots + index * 8)
        if ty in ('double', 'f32'):
            cg.emit_to_double_xmm(0, fail)
            a.movsd_membase_disp_xmm('rsp', raw + index * 8, 'xmm0')
        else:
            cg._emit_extern_arg_to_native(ty, fail, getattr(node, 'pos', None))
            if index == 0:
                a.test_r64_r64('rax', 'rax')
                a.jcc('e', fail)
            a.mov_membase_disp_r64('rsp', raw + index * 8, 'rax')
    cg.emit_gc_release_handoffs()
    a.call('fn_gc_native_enter')
    plan, _ = argument_plan(params)
    logical_regs = {7: 'rdi', 6: 'rsi', 2: 'rdx', 1: 'rcx', 8: 'r8', 9: 'r9'}
    for index, (source, _, ty, _, _) in enumerate(plan):
        kind, position = source
        offset = raw + (index + 1) * 8
        if kind == 'fp':
            a.movsd_xmm_membase_disp('xmm' + str(position), 'rsp', offset)
        elif kind == 'reg':
            a.mov_r64_membase_disp(logical_regs[position], 'rsp', offset)
        else:
            a.mov_r64_membase_disp('rax', 'rsp', offset)
            a.mov_membase_disp_r64('rsp', position, 'rax')
    a.mov_r64_membase_disp('r10', 'rsp', raw)
    a.call(label)
    a.call('fn_gc_native_leave')
    cg._emit_extern_ret_from_native(result, getattr(node, 'pos', None))
    a.jmp(done)
    a.mark(fail)
    cg._emit_make_error_const(ERR_EXTERN_CONVERSION, 'nativeCall: invalid pointer or argument type')
    a.jmp(done)
    old_hook = a._before_call
    a._before_call = None
    try:
        emit_c_bridge(cg, label, None, params, result, indirect=True)
    finally:
        a._before_call = old_hook
    a.mark(done)
    cg.free_expr_temps(root_size)
    cg.free_expr_temps(root_size)


def emit_callback(cg, function_name, mode, node, context_index=-1):
    try:
        params, result = parse_signature(mode)
    except ValueError as exc:
        raise cg.error(str(exc), node)
    fn = cg.user_functions.get(function_name)
    if context_index < 0 and (fn is None or len(fn.params) != len(params)):
        raise cg.error('nativeCallback: C signature must match the MiniLang function arity', node)
    a, n = cg.asm, cg.asm.native
    label = '__darwin_callback_' + str(cg.new_label_id())
    after, converted, retire_done = label + '_after', label + '_converted', label + '_retire_done'
    cg.used_helpers.update(('fn_gc_native_enter', 'fn_gc_native_leave', 'fn_alloc'))
    # The callback owns its own logical stack. Do not spill the creator's live
    # expression registers into this unrelated frame while emitting its body.
    old_hook = a._before_call
    a.lea_rax_rip(label)
    a.shl_rax_imm8(3)
    a.or_rax_imm8(1)
    a.jmp(after)
    a._before_call = None
    try:
        outgoing = 32 + max(0, len(params) - 4) * 8
        roots = _align(outgoing, 8)
        record = roots + (len(params) + 1) * 8
        owner = record + 24
        native_result = owner + 8
        saved_args = _align(native_result + 8, 16)
        saved_nonvolatile = saved_args + 64
        saved_vectors = _align(saved_nonvolatile + 80, 16)
        frame = _align(saved_vectors + 16 * 16, 16)
        a.mark(label)
        n.stp_pre(29, 30, 31, -16)
        n.mov_reg(29, 31)
        _sp_adjust(n, frame, True)
        for reg in range(8):
            n.str(reg, 31, saved_args + reg * 8)
        for reg in range(19, 29):
            n.str(reg, 31, saved_nonvolatile + (reg - 19) * 8)
        for reg in range(16):
            _qmem(n, False, reg, 31, saved_vectors + reg * 16)
        n.mov_reg(4, 31)
        a.call('__darwin_callback_attach')
        a.mov_membase_disp_r64('rsp', owner, 'rax')
        a.call('fn_gc_native_leave')
        for index in range(len(params) + 1):
            a.mov_membase_disp_imm32('rsp', roots + index * 8, 3, qword=True)
        cg.emit_gc_push_root_frame(record, roots, record)
        native_plan, _ = argument_plan(params)
        for index, (_, destination, ty, width, signed) in enumerate(native_plan):
            kind, position = destination
            if kind == 'reg':
                n.ldr(0, 31, saved_args + position * 8)
            elif kind == 'fp':
                n.ldr_fp(0, 31, saved_vectors + position * 16, width)
            else:
                # x29 points at the saved native FP/LR. Incoming C stack args
                # begin immediately above those two words, independent of frame.
                n.ldr(0, 29, 16 + position, width)
                if ty == 'double':
                    n.fmov_d_x(0, 0)
                elif ty == 'f32':
                    n.fmov_s_w(0, 0)
            if ty == 'f32':
                n.fcvt_d_s(0, 0)
            if index != context_index:
                cg._emit_extern_ret_from_native(ty, getattr(node, 'pos', None))
            a.mov_membase_disp_r64('rsp', roots + index * 8, 'rax')
        managed_index = 0
        for index in range(len(params)):
            if index == context_index:
                continue
            if managed_index < 4:
                a.mov_r64_membase_disp(('rcx', 'rdx', 'r8', 'r9')[managed_index], 'rsp', roots + index * 8)
            else:
                a.mov_r64_membase_disp('rax', 'rsp', roots + index * 8)
                a.mov_membase_disp_r64('rsp', 32 + (managed_index - 4) * 8, 'rax')
            managed_index += 1
        a.mov_r64_imm64('rbx', 1)  # Standard output handle in ordinary user code.
        if context_index < 0:
            a.mov_r64_imm64('r10', 3)
            a.call('fn_user_' + function_name)
        else:
            # The userdata points at the retained callable object, not at a
            # mutable global slot. The root above also retains its environment.
            a.mov_r64_membase_disp('r11', 'rsp', roots + context_index * 8)
            _validate_callable(a, 'r11', len(params) - 1, '__darwin_callback_failed', label + '_callable')
            closure, invoke = label + '_closure', label + '_invoke'
            a.mov_r32_membase_disp('r10d', 'r11', 0)
            a.cmp_r32_imm('r10d', OBJ_CLOSURE)
            a.jcc('e', closure)
            a.mov_r64_imm64('r10', 3)
            a.jmp(invoke)
            a.mark(closure)
            a.mov_r64_membase_disp('r10', 'r11', 16)
            a.mark(invoke)
            a.call_membase_disp('r11', 8)
        a.mov_membase_disp_r64('rsp', roots + len(params) * 8, 'rax')
        if result == 'void':
            # A void C result may ignore an ordinary MiniLang return value,
            # but an unhandled language error must not disappear at the ABI.
            ignored = label + '_void_result'
            a.mov_r64_r64('r10', 'rax')
            a.and_r64_imm8('r10', 7)
            a.test_r64_r64('r10', 'r10')
            a.jcc('ne', ignored)
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', ignored)
            a.mov_r32_membase_disp('r10d', 'rax', 0)
            a.cmp_r32_imm('r10d', OBJ_STRUCT)
            a.jcc('ne', ignored)
            a.mov_r32_membase_disp('r10d', 'rax', 4)
            a.cmp_r32_imm('r10d', ERROR_STRUCT_ID)
            a.jcc('e', '__darwin_callback_failed')
            a.mark(ignored)
            a.mov_r64_imm64('rax', 0)
        elif result in ('double', 'f32'):
            cg.emit_to_double_xmm(0, '__darwin_callback_failed')
            a.movq_r64_xmm('rax', 'xmm0')
        else:
            cg._emit_extern_arg_to_native(result, '__darwin_callback_failed', getattr(node, 'pos', None))
        a.mov_membase_disp_r64('rsp', native_result, 'rax')
        a.mov_r64_membase_disp('rax', 'rsp', owner)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', retire_done)
        a.call('tlab_retire_internal')
        a.mark(retire_done)
        cg.emit_gc_pop_root_frame(record)
        a.call('fn_gc_native_enter')
        a.mov_r64_membase_disp('rax', 'rsp', owner)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', converted)
        a.call('__darwin_callback_detach')
        a.mark(converted)
        n.ldr(0, 31, native_result)
        if result in ('double', 'f32'):
            n.fmov_d_x(0, 0)
            if result == 'f32':
                n.fcvt_s_d(0, 0)
        elif result in ('i8', 'u8', 'i16', 'u16', 'i32', 'u32', 'bool'):
            bits = 8 if result == 'bool' else int(result[1:])
            n.emit_u32((0x93400000 if result[0] == 'i' else 0xD3400000) | ((bits - 1) << 10))
        for reg in range(8, 16):
            _qmem(n, True, reg, 31, saved_vectors + reg * 16)
        for reg in range(19, 29):
            n.ldr(reg, 31, saved_nonvolatile + (reg - 19) * 8)
        _sp_adjust(n, frame, False)
        n.ldp_post(29, 30, 31, 16)
        n.ret()
        a.mark(after)
    finally:
        a._before_call = old_hook


def _validate_callable(a, reg, arity, fail, valid):
    a.test_r64_r64(reg, reg)
    a.jcc('e', fail)
    a.mov_r64_r64('r10', reg)
    a.and_r64_imm8('r10', 7)
    a.jcc('ne', fail)
    a.mov_r32_membase_disp('r10d', reg, 0)
    a.cmp_r32_imm('r10d', OBJ_FUNCTION)
    a.jcc('e', valid)
    a.cmp_r32_imm('r10d', OBJ_CLOSURE)
    a.jcc('ne', fail)
    a.mark(valid)
    a.mov_r32_membase_disp('r10d', reg, 4)
    a.cmp_r32_imm('r10d', arity)
    a.jcc('ne', fail)


def emit_context_callback(cg, node):
    """Return [immutable C trampoline, retained callable userdata].

    Keep this binding reachable until the C registration has been removed and
    every in-flight callback has returned. A raw userdata address owns nothing.
    """
    if len(node.args) not in (2, 3):
        raise cg.error('nativeCallbackWithContext expects a callable, C signature and optional context index', node)
    mode = cg._opt_try_const_value(node.args[1])
    if not isinstance(mode, str):
        raise cg.error('nativeCallbackWithContext requires a constant C signature', node)
    try:
        params, result = parse_signature(mode.lower())
    except ValueError as exc:
        raise cg.error(str(exc), node)
    context_index = cg._opt_try_const_value(node.args[2]) if len(node.args) == 3 else 0
    if not isinstance(context_index, int) or isinstance(context_index, bool) or not 0 <= context_index < len(params) or params[context_index] not in ('ptr', 'pointer'):
        raise cg.error('nativeCallbackWithContext context index must name a ptr argument', node)
    a = cg.asm
    temp = cg.alloc_expr_temps(16)
    cg.emit_expr(node.args[0])
    a.mov_membase_disp_r64('rsp', temp, 'rax')
    suffix = '__darwin_context_create_' + str(cg.new_label_id())
    fail, done = suffix + '_fail', suffix + '_done'
    _validate_callable(a, 'rax', len(params) - 1, fail, suffix + '_valid')
    emit_callback(cg, None, mode.lower(), node, context_index)
    a.mov_membase_disp_r64('rsp', temp + 8, 'rax')
    a.mov_rcx_imm32(24)
    a.call('fn_alloc')
    a.mov_membase_disp_imm32('rax', 0, OBJ_ARRAY, qword=False)
    a.mov_membase_disp_imm32('rax', 4, 2, qword=False)
    a.mov_r64_membase_disp('r10', 'rsp', temp + 8)
    a.mov_membase_disp_r64('rax', 8, 'r10')
    a.mov_r64_membase_disp('r10', 'rsp', temp)
    a.mov_membase_disp_r64('rax', 16, 'r10')
    a.jmp(done)
    a.mark(fail)
    cg._emit_make_error_const(ERR_EXTERN_CONVERSION, 'nativeCallbackWithContext: callable type or arity mismatch')
    a.mark(done)
    cg.free_expr_temps(16)


def emit_attachment_runtime(cg):
    """Foreign pthread callbacks get a temporary, registered GC root context.

    Registration and removal wait for a completed collection under the GC
    coordination monitor. Thus the collector never sees a dangling context or
    a concurrently modified registry. A nested callback reuses its thread's
    existing context, preserving the outer managed root chain.
    """
    if not cg.heap_config.get('darwin_callbacks'):
        return
    a, n = cg.asm, cg.asm.native
    a.mark('__darwin_callback_attach')
    a.push_reg('r12')
    a.sub_rsp_imm8(32)
    a.mov_rax_rip_qword('darwin_tls_key')
    a.mov_r64_r64('rdi', 'rax')
    a.call('__darwin_pthread_getspecific')
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', '__darwin_callback_attach_new')
    n.mov_reg(27, 0)
    a.mov_r64_imm64('rax', 0)
    a.jmp('__darwin_callback_attach_return')
    a.mark('__darwin_callback_attach_new')
    a.mov_r64_imm64('rdi', 1)
    a.mov_r64_imm64('rsi', 64 + 224)
    a.call('__darwin_calloc')
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', '__darwin_callback_failed')
    n.mov_reg(27, 0)
    a.lea_r64_membase_disp('r12', 'rax', 64)
    a.mov_membase_disp_r64('rax', 40, 'r12')
    for offset in (40, 56, 64, 72, 80, 88, 96, 104, 112, 144, 152):
        a.mov_membase_disp_imm32('r12', offset, 3, qword=True)
    a.mov_membase_disp_imm32('r12', 128, 2, qword=False)
    _emit_registry_lock(cg, '__darwin_callback_register')
    a.mov_rax_rip_qword('thread_contexts_head')
    a.mov_membase_disp_r64('r12', 120, 'rax')
    a.mov_r64_r64('rax', 'r12')
    a.mov_rip_qword_rax('thread_contexts_head')
    cg._emit_managed_thread_count_delta(1)
    _emit_registry_unlock(cg)
    a.mov_rax_rip_qword('darwin_tls_key')
    a.mov_r64_r64('rdi', 'rax')
    n.mov_reg(6, 27)
    a.call('__darwin_pthread_setspecific')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_callback_failed')
    a.mov_r64_imm64('rax', 1)
    a.mark('__darwin_callback_attach_return')
    a.add_rsp_imm8(32)
    a.pop_reg('r12')
    a.ret()

    a.mark('__darwin_callback_detach')
    a.push_reg('r12')
    a.sub_rsp_imm8(32)
    a.mov_r11_gs_qword_28()
    a.mov_r64_r64('r12', 'r11')
    _emit_registry_lock(cg, '__darwin_callback_unregister')
    a.lea_r11_rip('thread_contexts_head')
    a.mark('__darwin_callback_unlink_next')
    a.mov_r64_membase_disp('rax', 'r11', 0)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', '__darwin_callback_failed')
    a.cmp_r64_r64('rax', 'r12')
    a.jcc('e', '__darwin_callback_unlink_found')
    a.lea_r64_membase_disp('r11', 'rax', 120)
    a.jmp('__darwin_callback_unlink_next')
    a.mark('__darwin_callback_unlink_found')
    a.mov_r64_membase_disp('rax', 'r12', 120)
    a.mov_membase_disp_r64('r11', 0, 'rax')
    cg._emit_managed_thread_count_delta(-1)
    _emit_registry_unlock(cg)
    a.mov_rax_rip_qword('darwin_tls_key')
    a.mov_r64_r64('rdi', 'rax')
    a.mov_r64_imm64('rsi', 0)
    a.call('__darwin_pthread_setspecific')
    n.mov_reg(7, 27)
    a.call('__darwin_free')
    n.mov_imm(27, 0)
    a.add_rsp_imm8(32)
    a.pop_reg('r12')
    a.ret()
    a.mark('__darwin_callback_failed')
    message = b'MiniLang: native callback failed (type, arity or thread context)\n'
    cg.rdata.add_bytes('darwin_callback_failure_message', message)
    a.mov_r64_imm64('rdi', 2)
    a.lea_r64_rip('rsi', 'darwin_callback_failure_message')
    a.mov_r64_imm64('rdx', len(message))
    a.call('__darwin_write')
    a.mov_r32_imm32('edi', 127)
    a.call('__darwin_exit')
    n.emit_u32(0xD4200000)


def _emit_registry_lock(cg, label):
    a = cg.asm
    a.mark(label + '_retry')
    a.lea_r64_rip('rcx', 'gc_coord_monitor')
    a.call('linux_EnterCriticalSection')
    a.mov_rax_rip_qword('gc_requested')
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', label + '_locked')
    _emit_registry_unlock(cg)
    a.call('__darwin_sched_yield')
    a.jmp(label + '_retry')
    a.mark(label + '_locked')


def _emit_registry_unlock(cg):
    a = cg.asm
    a.lea_r64_rip('rcx', 'gc_coord_monitor')
    a.call('linux_LeaveCriticalSection')
