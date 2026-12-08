"""Darwin/libSystem bridges for the complete MiniLang managed runtime.

The shared runtime calls logical macro-assembler operations. Its private Linux
service numbers are intercepted here and never reach the Darwin kernel. Every
OS boundary is an ordinary Apple ARM64 C call through the image's libSystem GOT.
See docs/MACOS_RUNTIME_ABI.md for the private register and stack contract.
"""
from __future__ import annotations

from . import linux_runtime
from .sysv_runtime import _extern_param_type
from .macho import plan_macho_arm64, build_macho_arm64
from . import darwin_gc

# Stable ordering is part of deterministic output and the self-host parity gate.
IMPORTS = (
    'read', 'write', 'poll', 'mmap', 'mprotect', 'munmap', 'madvise',
    'sched_yield', 'pthread_self', 'pthread_mach_thread_np', 'clock_gettime',
    'exit', '__error', 'signal', 'memset', 'pthread_create', 'pthread_join',
    'dlopen', 'dlsym', 'dlclose', 'pthread_key_create', 'pthread_getspecific',
    'pthread_setspecific', 'calloc', 'free', 'snprintf',
) + darwin_gc.IMPORTS
SYSV_REGS = (7, 6, 2, 1, 8, 9)


def _align(value, alignment):
    return (value + alignment - 1) & -alignment


def _qmem(n, load, reg, base, offset):
    if offset % 16 or not 0 <= offset < 65536:
        raise ValueError('invalid bridge vector stack offset')
    n.emit_u32((0x3DC00000 if load else 0x3D800000) |
               ((offset // 16) << 10) | (base << 5) | reg)


def _sp_adjust(n, size, subtract):
    if size <= 4095:
        (n.sub_imm if subtract else n.add_imm)(31, 31, size)
    else:
        n.mov_reg(17, 31)
        n.mov_imm(16, size)
        (n.sub_reg if subtract else n.add_reg)(17, 17, 16)
        n.mov_reg(31, 17)


def _type_info(param):
    ty = _extern_param_type(param)
    if ty in ('double', 'f32'):
        return ty, 4 if ty == 'f32' else 8, False
    if ty in ('i32', 'u32'):
        return ty, 4, ty == 'i32'
    if ty in ('i16', 'u16'):
        return ty, 2, ty == 'i16'
    if ty in ('i8', 'u8'):
        return ty, 1, ty == 'i8'
    if ty == 'bool':
        return ty, 1, False
    return ty, 8, ty in ('int', 'i64')


def argument_plan(params, variadic_fixed=-1, layouts=None):
    """Return virtual SysV sources and exact Apple ARM64 C destinations.

    Stack parameters in the Apple ABI occupy their natural size, unlike generic
    AAPCS64's eight-byte slots. C variadic arguments start on the stack and use
    default promotions; each such argument occupies an eight-byte slot.
    """
    si = sf = ss = di = df = ds = 0
    result = []
    for index, param in enumerate(params):
        from .darwin_abi import aggregate_layout, hfa_fields
        layout = aggregate_layout(param, layouts)
        ty, width, signed = _type_info(param)
        if layout:
            ty, width, signed = 'aggregate', layout['size'], False
        floating = ty in ('double', 'f32')
        if floating and sf < 8:
            source = ('fp', sf)
            sf += 1
        elif not floating and si < 6:
            source = ('reg', SYSV_REGS[si])
            si += 1
        else:
            source = ('stack', ss)
            ss += 8
        variadic = variadic_fixed >= 0 and index >= variadic_fixed
        if layout:
            members = hfa_fields(layout, layouts)
            words = (width + 7) // 8
            if members and not variadic and df + len(members) <= 8:
                dest = ('hfa', (df, members))
                df += len(members)
            elif members and not variadic:
                df = 8
                ds = _align(ds, layout['align'])
                dest = ('stack_aggregate', ds)
                ds += width
            elif not members and width > 16:
                ty, width = 'aggregate_indirect', 8
                if not variadic and di < 8:
                    dest = ('reg', di)
                    di += 1
                else:
                    ds = _align(ds, 8)
                    dest = ('stack', ds)
                    ds += 8
            elif not variadic and di + words <= 8:
                dest = ('gpr_aggregate', (di, words))
                di += words
            else:
                if not variadic:
                    di = 8
                ds = _align(ds, 8 if variadic else layout['align'])
                dest = ('stack_aggregate', ds)
                ds += _align(width, 8) if variadic else width
        elif not variadic and floating and df < 8:
            dest = ('fp', df)
            df += 1
        elif not variadic and not floating and di < 8:
            dest = ('reg', di)
            di += 1
        else:
            slot_width = 8 if variadic else width
            ds = _align(ds, slot_width)
            dest = ('stack', ds)
            ds += slot_width
        result.append((source, dest, ty, width, signed))
    return result, _align(ds, 16)


def emit_c_bridge(cg, label, symbol, params, ret='i64', *,
                  variadic_fixed=-1, loader_label=None, errno_result=False, indirect=False,
                  layouts=None):
    """Translate the private SysV-shaped logical frame into Apple's C ABI.

    All logical registers and vector roots survive calls except the declared
    return register. The real SP remains 16-byte aligned, and x29 links a native
    frame. Actual C callbacks can therefore unwind to a valid native frame.
    """
    a, n = cg.asm, cg.asm.native
    from .darwin_abi import aggregate_layout, hfa_fields
    ret_layout = aggregate_layout(ret, layouts)
    plan, outgoing = argument_plan(params, variadic_fixed, layouts)
    saved_regs = outgoing
    saved_vectors = _align(saved_regs + 16 * 8, 16)
    saved_flags = saved_vectors + 32 * 16
    frame = _align(saved_flags + 16, 16)
    a.mark(label)
    n.stp_pre(29, 30, 31, -16)
    n.mov_reg(29, 31)
    _sp_adjust(n, frame, True)
    for reg in range(16):
        n.str(reg, 31, saved_regs + reg * 8)
    for reg in range(32):
        _qmem(n, False, reg, 31, saved_vectors + reg * 16)
    n.mrs_nzcv(16)
    n.str(16, 31, saved_flags)
    for argument_index, (source, dest, ty, width, signed) in enumerate(plan):
        # Loading every argument through scratch avoids register-shuffle cycles.
        kind, index = source
        if kind == 'reg':
            n.ldr(16, 31, saved_regs + index * 8)
        elif kind == 'fp':
            n.ldr(16, 31, saved_vectors + index * 16)
        else:
            n.ldr(17, 31, saved_regs + 4 * 8)
            n.ldr(16, 17, 8 + index)
        variadic = variadic_fixed >= 0 and argument_index >= variadic_fixed
        if ty == 'f32':
            # Private FP slots always contain doubles; the public C ABI uses S.
            n.fmov_d_x(31, 16)
            n.fcvt_s_d(31, 31)
            if variadic:
                # C promotes the rounded float value back to double.
                n.fcvt_d_s(31, 31)
                n.fmov_x_d(16, 31)
            else:
                n.fmov_w_s(16, 31)
        elif ty not in ('double', 'f32', 'aggregate') and width < 8:
            n.emit_u32((0x93400000 if signed else 0xD3400000) |
                       ((width * 8 - 1) << 10) | (16 << 5) | 16)
        kind, index = dest
        if kind == 'hfa':
            first, members = index
            for member_index, (member_width, offset) in enumerate(members):
                n.ldr_fp(first + member_index, 16, offset, member_width)
        elif kind == 'gpr_aggregate':
            first, words = index
            for word in range(words):
                n.ldr(first + word, 16, word * 8)
        elif kind == 'stack_aggregate':
            # The source copy is padded, but outgoing Apple stack values need
            # exact-width stores so a following packed scalar is not clobbered.
            offset = 0
            while offset < width:
                chunk = min(8, width - offset)
                chunk = 8 if chunk >= 8 else 4 if chunk >= 4 else 2 if chunk >= 2 else 1
                n.ldr(17, 16, offset, chunk)
                n.str(17, 31, index + offset, chunk)
                offset += chunk
        elif kind == 'reg':
            n.mov_reg(index, 16)
        elif kind == 'fp':
            if ty == 'f32':
                n.fmov_s_w(index, 16)
            else:
                n.fmov_d_x(index, 16)
        else:
            # Variadic narrow arguments have been promoted to at least int.
            n.str(16, 31, index, 8 if variadic else width)
    if ret_layout and ret_layout['size'] > 16 and not hfa_fields(ret_layout, layouts):
        n.ldr(8, 31, saved_regs + 10 * 8)
    if indirect:
        # A per-invocation function pointer in logical R10 avoids shared mutable
        # dispatch slots and remains valid under nested/parallel native calls.
        n.ldr(16, 31, saved_regs + 10 * 8)
    else:
        n.load_address(16, loader_label if loader_label else '__darwin_got_' + symbol)
    n.blr(16)
    if ret_layout:
        n.ldr(17, 31, saved_regs + 10 * 8)
        members = hfa_fields(ret_layout, layouts)
        if members:
            for index, (width, offset) in enumerate(members):
                n.str_fp(index, 17, offset, width)
        elif ret_layout['size'] <= 16:
            for index in range((ret_layout['size'] + 7) // 8):
                n.str(index, 17, index * 8)
        n.mov_reg(0, 17)
    # C only defines the declared result width. In particular W0=-1 need not
    # sign-extend into X0, so normalize before testing the POSIX error sentinel.
    _, ret_width, ret_signed = _type_info(ret)
    if ret == 'f32':
        n.fcvt_d_s(0, 0)
    elif ret not in ('double', 'f32') and ret_width < 8:
        n.emit_u32((0x93400000 if ret_signed else 0xD3400000) |
                   ((ret_width * 8 - 1) << 10))
    elif ret == 'void':
        n.mov_imm(0, 0)
    if errno_result:
        n.mov_imm(16, (1 << (ret_width * 8)) - 1 if ret_width < 8 and not ret_signed else -1)
        n.cmp_reg(0, 16)
        ok = label + '_success'
        n.b_cond('ne', ok)
        n.load_address(16, '__darwin_got___error')
        n.blr(16)
        n.ldr(0, 0, 0, 4)
        n.neg(0, 0)
        n.mark(ok)
    n.str(0, 31, saved_regs)
    for reg in range(16):
        n.ldr(reg, 31, saved_regs + reg * 8)
    for reg in range(1 if ret in ('double', 'f32') else 0, 32):
        _qmem(n, True, reg, 31, saved_vectors + reg * 16)
    n.ldr(16, 31, saved_flags)
    n.msr_nzcv(16)
    _sp_adjust(n, frame, False)
    n.ldp_post(29, 30, 31, 16)
    a.ret()


def emit_startup(cg):
    """LC_MAIN enters as C main(argc, argv), not at a Unix kernel stack."""
    a, n = cg.asm, cg.asm.native
    cg.data.pad_align(8)
    cg.data.add_u64('darwin_tls_key', 0)
    a.mark('_start')
    n.stp_pre(29, 30, 31, -16)
    n.mov_reg(29, 31)
    n.address(16, 'ml_argc')
    n.str(0, 16, 0, 4)
    n.address(16, 'ml_argvw')
    n.str(1, 16)
    n.mov_reg(4, 31)
    n.address(27, 'linux_gs_area')
    # Set up process-wide broken-pipe policy before managed initialization.
    a.mov_r32_imm32('edi', 13)
    a.mov_r32_imm32('esi', 1)
    a.call('__darwin_signal')
    a.lea_r64_rip('rdi', 'darwin_tls_key')
    a.mov_r64_imm64('rsi', 0)
    a.call('__darwin_pthread_key_create')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_startup_failed')
    n.mov_reg(6, 27)
    a.mov_rax_rip_qword('darwin_tls_key')
    a.mov_r64_r64('rdi', 'rax')
    a.call('__darwin_pthread_setspecific')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_startup_failed')
    a.sub_rsp_imm8(8)
    a.jmp('linux_program_entry')
    a.mark('__darwin_startup_failed')
    a.mov_r32_imm32('edi', 127)
    a.call('__darwin_exit')
    n.emit_u32(0xD4200000)
    a.mark('linux_program_entry')


def _emit_pthread_entry(cg):
    """A real C pthread callback establishes the private MiniLang stack."""
    a, n = cg.asm, cg.asm.native
    a.mark('__darwin_pthread_entry')
    n.stp_pre(29, 30, 31, -16)
    n.mov_reg(29, 31)
    n.sub_imm(31, 31, 224)
    for reg in range(19, 29):
        n.str(reg, 31, (reg - 19) * 8)
    for reg in range(8, 16):
        _qmem(n, False, reg, 31, 96 + (reg - 8) * 16)
    n.mov_reg(4, 31)
    n.mov_reg(7, 0)
    a.call('linux_pthread_start')
    # RET from the private call restored logical SP to this fixed native frame.
    for reg in range(8, 16):
        _qmem(n, True, reg, 31, 96 + (reg - 8) * 16)
    for reg in range(19, 29):
        n.ldr(reg, 31, (reg - 19) * 8)
    n.add_imm(31, 31, 224)
    n.ldp_post(29, 30, 31, 16)
    n.ret()


def emit_runtime(cg):
    a, n = cg.asm, cg.asm.native
    linux_runtime.emit_linux_runtime(cg)
    # The historical Unix formatter assumes a bounded, finite number. Darwin
    # libc supplies correct exponent, NaN and infinity formatting without an
    # additional runtime library. Keep the existing private _gcvt contract.
    cg.rdata.add_bytes('darwin_float_format', b'%.15g\0')
    for index, (offset, target, kind) in enumerate(cg.data.patches):
        if target == 'linux__gcvt':
            cg.data.patches[index] = (offset, '__darwin_gcvt', kind)
    emit_c_bridge(cg, '__darwin_snprintf_float', 'snprintf',
                  ('ptr', 'u64', 'cstr', 'double'), 'i32', variadic_fixed=3)
    a.mark('__darwin_gcvt')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.push_reg('r12')
    a.mov_r64_r64('r12', 'r8')
    a.mov_r64_r64('rdi', 'r12')
    a.mov_r32_imm32('esi', 64)
    a.lea_r64_rip('rdx', 'darwin_float_format')
    a.call('__darwin_snprintf_float')
    a.mov_r64_r64('rax', 'r12')
    a.pop_reg('r12')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.ret()
    # Native loader services and the pthread bootstrap use a SysV-shaped
    # private source layout; emit_c_bridge handles the actual Darwin convention.
    specs = (
        ('read', ('i32', 'ptr', 'u64'), 'i64', True),
        ('write', ('i32', 'ptr', 'u64'), 'i64', True),
        ('poll', ('ptr', 'u32', 'i32'), 'i32', True),
        ('mmap', ('ptr', 'u64', 'i32', 'i32', 'i32', 'i64'), 'ptr', True),
        ('mprotect', ('ptr', 'u64', 'i32'), 'i32', True),
        ('munmap', ('ptr', 'u64'), 'i32', True),
        ('madvise', ('ptr', 'u64', 'i32'), 'i32', True),
        ('sched_yield', (), 'i32', True),
        ('pthread_self', (), 'ptr', False),
        ('pthread_mach_thread_np', ('ptr',), 'u32', False),
        ('clock_gettime', ('i32', 'ptr'), 'i32', True),
        ('exit', ('i32',), 'void', False),
        ('signal', ('i32', 'ptr'), 'ptr', False),
        ('memset', ('ptr', 'i32', 'u64'), 'ptr', False),
        ('pthread_create', ('ptr', 'ptr', 'ptr', 'ptr'), 'i32', False),
        ('pthread_join', ('ptr', 'ptr'), 'i32', False),
        ('dlopen', ('cstr', 'i32'), 'ptr', False),
        ('dlsym', ('ptr', 'cstr'), 'ptr', False),
        ('dlclose', ('ptr',), 'i32', False),
        ('pthread_key_create', ('ptr', 'ptr'), 'i32', False),
        ('pthread_getspecific', ('u64',), 'ptr', False),
        ('pthread_setspecific', ('u64', 'ptr'), 'i32', False),
        ('calloc', ('u64', 'u64'), 'ptr', False),
        ('free', ('ptr',), 'void', False),
    )
    for symbol, params, ret, errno_result in specs + darwin_gc.SPECS:
        bridge_name = '__darwin_write_once' if symbol == 'write' else '__darwin_' + symbol
        emit_c_bridge(cg, bridge_name, symbol, params, ret, errno_result=errno_result)
    from .darwin_write import emit_write_all
    emit_write_all(cg)
    from .darwin_callbacks import emit_attachment_runtime
    emit_attachment_runtime(cg)
    _emit_pthread_entry(cg)
    darwin_gc.emit_runtime(cg)
    for qname, sig in cg.extern_sigs.items():
        label = cg._extern_iat_label(sig['dll'], sig.get('symbol', qname.split('.')[-1]), sig)
        bridge = '__darwin_extern_' + label[4:]
        if bridge in a.labels:
            continue
        emit_c_bridge(cg, bridge, None, sig.get('params', []), sig.get('ret_ty', 'void'),
                      variadic_fixed=sig.get('variadic_fixed', -1),
                      loader_label='elfiat_' + label[4:], layouts=cg.extern_structs)

    a.mark('__darwin_syscall')
    services = ((0, 'read'), (1, 'write'), (7, 'poll'), (9, 'sys_mmap'),
                (10, 'mprotect'), (11, 'munmap'), (24, 'sched_yield'),
                (28, 'sys_discard'), (158, 'sys_tls'), (186, 'sys_tid'),
                (228, 'sys_clock'), (231, 'exit'), (60, 'exit'))
    for number, name in services:
        a.cmp_r32_imm32('eax', number)
        a.jcc('e', '__darwin_' + name)
    a.mov_r64_imm64('rax', -78)  # ENOSYS, never issue a foreign kernel syscall.
    a.ret()
    a.mark('__darwin_sys_mmap')
    a.push_reg('rcx')
    a.mov_r32_imm32('ecx', 0x1002)  # Darwin MAP_ANON | MAP_PRIVATE.
    a.call('__darwin_mmap')
    a.pop_reg('rcx')
    a.ret()
    a.mark('__darwin_sys_tls')
    n.mov_reg(27, 6)
    a.push_reg('rdi')
    a.mov_rax_rip_qword('darwin_tls_key')
    a.mov_r64_r64('rdi', 'rax')
    a.call('__darwin_pthread_setspecific')
    a.pop_reg('rdi')
    a.ret()
    a.mark('__darwin_sys_tid')
    a.push_reg('rdi')
    a.call('__darwin_pthread_self')
    a.mov_r64_r64('rdi', 'rax')
    a.call('__darwin_pthread_mach_thread_np')
    a.pop_reg('rdi')
    a.ret()
    a.mark('__darwin_sys_clock')
    a.push_reg('rdi')
    a.mov_r32_imm32('edi', 6)  # Darwin CLOCK_MONOTONIC.
    a.call('__darwin_clock_gettime')
    a.pop_reg('rdi')
    a.ret()
    a.mark('__darwin_sys_discard')
    # Darwin MADV_DONTNEED does not promise zero-on-recommit. Explicitly clear
    # dead full VM pages before advising; live headers/edges are never included.
    a.push_reg('rsi')
    a.push_reg('rdx')
    a.mov_r64_r64('rdx', 'rsi')
    a.mov_r32_imm32('esi', 0)
    a.call('__darwin_memset')
    a.pop_reg('rdx')
    a.pop_reg('rsi')
    a.jmp('__darwin_madvise')


def build_image(cg):
    """Resolve the complete managed image, including immortal-object rebases."""
    rdata = bytes(cg.rdata.data)
    data_offset = _align(len(rdata), 16)
    bss_offset = _align(data_offset + len(cg.data.data), 16)
    data = bytearray(rdata)
    data.extend(bytes(data_offset - len(data)))
    data.extend(cg.data.data)
    data.extend(bytes(bss_offset - len(data) + cg.bss.size))
    layout = plan_macho_arm64(len(cg.asm.buf), 0, len(data), len(IMPORTS))
    symbols = {name: layout.text_va + off for name, off in cg.asm.labels.items()}
    symbols.update({name: layout.data_va + off for name, (off, _) in cg.rdata.labels.items()})
    symbols.update({name: layout.data_va + data_offset + off for name, off in cg.data.labels.items()})
    symbols.update({name: layout.data_va + bss_offset + off for name, off in cg.bss.labels.items()})
    symbols.update({'__darwin_got_' + name: layout.got_va + i * 8 for i, name in enumerate(IMPORTS)})
    rebases = []
    for base, patches in ((0, cg.rdata.patches), (data_offset, cg.data.patches)):
        for offset, target, kind in patches:
            if kind != 'abs64' or target not in symbols:
                raise ValueError(f'unknown macOS data relocation {kind}: {target}')
            offset += base
            data[offset:offset + 8] = symbols[target].to_bytes(8, 'little')
            rebases.append(offset)
    text = cg.asm.finish(layout.text_va, {name: value for name, value in symbols.items()
                                         if name not in cg.asm.labels})
    debug_sections = {}
    if cg.debug_info:
        from .debug_info import build_dwarf
        debug_sections, _ = build_dwarf(cg.asm, layout.text_va)
    cg._darwin_layout = layout
    cg._darwin_symbols = symbols
    cg._darwin_text = text
    cg._darwin_data = bytes(data)
    return build_macho_arm64(text, b'', bytes(data), cg.asm.labels['_start'],
                            IMPORTS, data_rebases=rebases, debug_sections=debug_sections)
