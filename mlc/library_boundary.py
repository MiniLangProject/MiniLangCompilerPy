"""Host/managed-runtime transitions for native MiniLang shared libraries.

Export wrappers own a 64-byte native boundary frame and save the host ABI's
nonvolatile registers. ``ml_library_enter(frame)`` returns zero on success and
installs the library's managed context; ``ml_library_leave(frame)`` restores the
host TLS state. A failed enter has already undone everything it installed.

Frame: previous TLS +0, kind +8 (outer=0, recursive=1, worker=2, unattached=3),
context +16, previous GC state +24, OS thread ID +32, status +40, TLS changed +48,
and the internal nonblocking flag +56. The frame lives until leave has returned.
"""

from __future__ import annotations

from .tools import enc_void


FRAME_SIZE = 64


def prepare(cg):
    """Materialize boundary state before runtime helpers and image layout."""
    cg.native_threads_possible = True
    cg.ensure_thread_data()
    for label, value in (("ml_library_owner", 0), ("ml_library_init_state", 0),
                         ("ml_library_init_error", enc_void())):
        if label not in cg.data.labels:
            cg.data.pad_align(8)
            cg.data.add_u64(label, value)
    # scope_global_slots is a *copying* property. Register in its backing list
    # so emit_program's final root snapshot retains this runtime-owned slot.
    roots = getattr(cg, '_global_slots', cg.global_slots)
    if 'ml_library_init_error' not in roots:
        roots.append('ml_library_init_error')
    cg.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
    if cg.target == 'windows-x64':
        imports = cg.imports.setdefault('kernel32.dll', [])
        if 'GetCurrentThreadId' not in imports:
            imports.append('GetCurrentThreadId')


def _prologue(a, local_size):
    for reg in ('r12', 'r13', 'r14', 'r15', 'rdi', 'rsi'):
        a.push_reg(reg)
    a.sub_rsp_imm8(local_size)
    a.mov_r64_r64('r12', 'rcx')


def _epilogue(a, local_size):
    a.add_rsp_imm8(local_size)
    for reg in ('rsi', 'rdi', 'r15', 'r14', 'r13', 'r12'):
        a.pop_reg(reg)
    a.ret()


def _coord(a, operation):
    a.lea_r64_rip('rcx', 'gc_coord_monitor')
    a.call_rip_qword('iat_' + operation + 'CriticalSection')


def _restore_tls(a, windows):
    if windows:
        a.mov_r64_membase_disp('rax', 'r12', 0)
        a.mov_gs_qword_28_rax()
    else:
        a.mov_r64_membase_disp('rsi', 'r12', 0)
        a.mov_r32_imm32('edi', 0x1001)  # ARCH_SET_GS
        a.mov_r32_imm32('eax', 158)
        a.emit(b'\x0f\x05')


def emit_enter(cg):
    """Emit lazy initialization and a recursive, GC-aware host entrance."""
    a = cg.asm
    windows = cg.target == 'windows-x64'
    a.mark('ml_library_enter')
    a.xor_r32_r32('r10d', 'r10d')
    a.jmp('ml_library_enter_common')
    a.mark('ml_library_try_enter')
    a.mov_r32_imm32('r10d', 1)
    a.mark('ml_library_enter_common')
    _prologue(a, 0x28)
    a.mov_membase_disp_r64('r12', 56, 'r10')
    for offset, value in ((8, 3), (16, 0), (24, 2), (40, 0), (48, 0)):
        a.mov_membase_disp_imm32('r12', offset, value, qword=True)
    if windows:
        a.mov_rax_gs_qword_28()
        a.mov_membase_disp_r64('r12', 0, 'rax')
        a.call_rip_qword('iat_GetCurrentThreadId')
    else:
        a.lea_r64_membase_disp('rsi', 'r12', 0)
        a.mov_r32_imm32('edi', 0x1004)  # ARCH_GET_GS
        a.mov_r32_imm32('eax', 158)
        a.emit(b'\x0f\x05')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', 'ml_library_enter_os_error')
        a.mov_r32_imm32('eax', 186)  # gettid
        a.emit(b'\x0f\x05')
    a.mov_r64_r64('r13', 'rax')
    a.mov_membase_disp_r64('r12', 32, 'rax')
    a.mov_r64_membase_disp('rax', 'r12', 56)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_enter_claim')

    # A callback already running on one of our managed workers must not wait
    # behind a host entrance whose function may be joining that same worker.
    # Never dereference a foreign GS base/context: compare against our registry.
    a.mov_rax_rip_qword('ml_library_init_state')
    a.cmp_r64_imm('rax', 2)
    a.jcc('ne', 'ml_library_enter_claim')
    if not windows:
        # Linux THREAD_ID exposes only the low 32 bits of pthread_t. Its
        # native handle page retains the full value written by pthread_create.
        a.call_rip_qword('elfiat_runtime_pthread_self')
        a.mov_r64_r64('r15', 'rax')
    a.mark('ml_library_enter_lookup')
    _coord(a, 'Enter')
    # Shutdown may have committed CLOSED after this entrance's first state
    # read. Do not follow a registry pointer into the released managed heap.
    a.mov_rax_rip_qword('ml_library_init_state')
    a.cmp_r64_imm('rax', 2)
    a.jcc('ne', 'ml_library_enter_lookup_miss')
    a.mov_rax_rip_qword('gc_requested')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_enter_lookup_wait')
    a.mov_rax_rip_qword('thread_contexts_head')
    a.mov_r64_r64('r14', 'rax')
    a.mark('ml_library_enter_lookup_loop')
    a.test_r64_r64('r14', 'r14')
    a.jcc('e', 'ml_library_enter_lookup_miss')
    # Native IDs can be reused after a thread exits. A stale weak registry
    # entry must never take precedence over the new active context.
    a.mov_r32_membase_disp('eax', 'r14', 128)
    a.cmp_r32_imm('eax', 3)  # GC_THREAD_INACTIVE
    a.jcc('e', 'ml_library_enter_lookup_next')
    a.mov_r64_membase_disp('rdx', 'r12', 0)
    if windows:
        a.cmp_r64_r64('r14', 'rdx')
        a.jcc('e', 'ml_library_enter_lookup_found')
        a.lea_rax_rip('main_thread_context')
        a.cmp_r64_r64('r14', 'rax')
        a.jcc('e', 'ml_library_enter_lookup_next')
        a.mov_r32_membase_disp('eax', 'r14', 16)
        a.cmp_r32_r32('eax', 'r13d')
        a.jcc('e', 'ml_library_enter_lookup_found')
    else:
        a.lea_rax_rip('main_thread_context')
        a.cmp_r64_r64('r14', 'rax')
        a.jcc('ne', 'ml_library_enter_lookup_worker')
        a.lea_rax_rip('linux_gs_area')
        a.cmp_r64_r64('rax', 'rdx')
        a.jcc('e', 'ml_library_enter_lookup_found')
        a.jmp('ml_library_enter_lookup_next')
        a.mark('ml_library_enter_lookup_worker')
        a.mov_r64_membase_disp('rax', 'r14', 8)  # Linux native thread mapping.
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'ml_library_enter_lookup_next')
        a.mov_r64_r64('r11', 'rax')
        a.add_r64_imm('rax', 0x40)  # Its private GS storage.
        a.cmp_r64_r64('rax', 'rdx')
        a.jcc('e', 'ml_library_enter_lookup_found')
        a.mov_r64_membase_disp('rax', 'r11', 0)
        a.cmp_r64_r64('rax', 'r15')
        a.jcc('e', 'ml_library_enter_lookup_found')
    a.mark('ml_library_enter_lookup_next')
    a.mov_r64_membase_disp('r14', 'r14', 120)
    a.jmp('ml_library_enter_lookup_loop')
    a.mark('ml_library_enter_lookup_found')
    a.mov_membase_disp_r64('r12', 16, 'r14')
    a.mov_r32_membase_disp('eax', 'r14', 128)
    a.mov_membase_disp_r64('r12', 24, 'rax')
    # A worker can reenter through another MiniLang library whose boundary
    # temporarily installed a different context. Restore our own known TLS
    # before managed execution, and preserve the foreign TLS for leave.
    if windows:
        a.mov_r64_r64('rax', 'r14')
        a.mov_gs_qword_28_rax()
    else:
        a.lea_rax_rip('main_thread_context')
        a.cmp_r64_r64('r14', 'rax')
        a.jcc('ne', 'ml_library_enter_lookup_install_worker')
        a.lea_r64_rip('rsi', 'linux_gs_area')
        a.jmp('ml_library_enter_lookup_install_gs')
        a.mark('ml_library_enter_lookup_install_worker')
        a.mov_r64_membase_disp('rsi', 'r14', 8)
        a.add_r64_imm('rsi', 0x40)
        a.mark('ml_library_enter_lookup_install_gs')
        a.mov_r32_imm32('edi', 0x1001)
        a.mov_r32_imm32('eax', 158)
        a.emit(b'\x0f\x05')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', 'ml_library_enter_lookup_os_error')
    a.mov_membase_disp_imm32('r12', 48, 1, qword=True)
    a.mov_membase_disp_imm32('r12', 8, 2, qword=True)
    a.mov_membase_disp_imm32('r14', 128, 0, qword=False)
    _coord(a, 'Leave')
    a.jmp('ml_library_enter_success')
    if not windows:
        a.mark('ml_library_enter_lookup_os_error')
        _coord(a, 'Leave')
        a.jmp('ml_library_enter_os_error')
    a.mark('ml_library_enter_lookup_wait')
    _coord(a, 'Leave')
    a.xor_r32_r32('ecx', 'ecx')
    a.call_rip_qword('iat_Sleep')
    a.jmp('ml_library_enter_lookup')
    a.mark('ml_library_enter_lookup_miss')
    _coord(a, 'Leave')

    # This lock requires neither an initialized runtime nor managed TLS.  Only
    # host entries are serialized; MiniLang's own workers retain their ordinary
    # contexts and synchronization semantics.
    a.mark('ml_library_enter_claim')
    a.lea_r11_rip('ml_library_owner')
    a.xor_r32_r32('eax', 'eax')
    a.lock_cmpxchg_membase_disp_r64('r11', 0, 'r13')
    a.jcc('e', 'ml_library_enter_outer')
    a.cmp_r64_r64('rax', 'r13')
    a.jcc('e', 'ml_library_enter_recursive')
    a.mov_r64_membase_disp('rax', 'r12', 56)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_enter_busy')
    a.emit(b'\xf3\x90')
    a.xor_r32_r32('ecx', 'ecx')
    a.call_rip_qword('iat_Sleep')
    a.jmp('ml_library_enter_claim')
    a.mark('ml_library_enter_outer')
    a.mov_membase_disp_imm32('r12', 8, 0, qword=True)
    a.jmp('ml_library_enter_install')
    a.mark('ml_library_enter_recursive')
    a.mov_membase_disp_imm32('r12', 8, 1, qword=True)
    a.mov_rax_rip_qword('ml_library_init_state')
    a.cmp_r64_imm('rax', 2)
    a.jcc('ne', 'ml_library_enter_recursive_error')
    a.lea_rax_rip('main_thread_context')
    a.mov_r32_membase_disp('eax', 'rax', 128)
    a.mov_membase_disp_r64('r12', 24, 'rax')

    a.mark('ml_library_enter_install')
    if windows:
        a.lea_rax_rip('main_thread_context')
        a.mov_gs_qword_28_rax()
    else:
        a.lea_r64_rip('rsi', 'linux_gs_area')
        a.mov_r32_imm32('edi', 0x1001)
        a.mov_r32_imm32('eax', 158)
        a.emit(b'\x0f\x05')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', 'ml_library_enter_os_error')
        a.lea_rax_rip('main_thread_context')
        a.mov_gs_qword_28_rax()
    a.mov_membase_disp_imm32('r12', 48, 1, qword=True)
    a.lea_rax_rip('main_thread_context')
    a.mov_membase_disp_r64('r12', 16, 'rax')
    a.mov_rax_rip_qword('ml_library_init_state')
    a.cmp_r64_imm('rax', 2)
    a.jcc('e', 'ml_library_enter_running')
    a.cmp_r64_imm('rax', 4)
    a.jcc('e', 'ml_library_enter_closed')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_enter_init_error')
    a.mov_rax_imm64(1)
    a.mov_rip_qword_rax('ml_library_init_state')
    a.call('__ml_entry')
    a.cmp_r64_imm('rax', enc_void())
    a.jcc('ne', 'ml_library_enter_init_failed')
    a.mov_rax_imm64(2)
    a.mov_rip_qword_rax('ml_library_init_state')
    a.jmp('ml_library_enter_success')
    a.mark('ml_library_enter_running')
    a.call('fn_gc_native_leave')
    a.mark('ml_library_enter_success')
    # The print helpers use RBX as the standard-output handle. Export wrappers
    # save the caller's RBX, so install the managed value on every entrance.
    a.mov_rcx_imm32(0xFFFFFFF5)
    a.call_rip_qword('iat_GetStdHandle')
    a.mov_rbx_rax()
    a.xor_r32_r32('eax', 'eax')
    a.jmp('ml_library_enter_done')

    a.mark('ml_library_enter_init_failed')
    a.mov_rip_qword_rax('ml_library_init_error')
    a.mov_rax_imm64(3)
    a.mov_rip_qword_rax('ml_library_init_state')
    a.call('fn_gc_native_enter')
    a.mark('ml_library_enter_init_error')
    a.mov_membase_disp_imm32('r12', 40, 2, qword=True)
    a.jmp('ml_library_enter_cleanup')
    a.mark('ml_library_enter_recursive_error')
    a.mov_membase_disp_imm32('r12', 40, 3, qword=True)
    a.jmp('ml_library_enter_cleanup')
    a.mark('ml_library_enter_closed')
    a.mov_membase_disp_imm32('r12', 40, 4, qword=True)
    a.jmp('ml_library_enter_cleanup')
    a.mark('ml_library_enter_busy')
    a.mov_membase_disp_imm32('r12', 40, 5, qword=True)
    a.jmp('ml_library_enter_cleanup')
    a.mark('ml_library_enter_os_error')
    a.mov_membase_disp_imm32('r12', 40, 1, qword=True)
    a.mark('ml_library_enter_cleanup')
    a.mov_r64_membase_disp('rax', 'r12', 48)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', 'ml_library_enter_cleanup_unlock')
    _restore_tls(a, windows)
    a.mark('ml_library_enter_cleanup_unlock')
    a.mov_r64_membase_disp('rax', 'r12', 8)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_enter_cleanup_return')
    a.xor_r32_r32('eax', 'eax')
    a.mov_rip_qword_rax('ml_library_owner')
    a.mark('ml_library_enter_cleanup_return')
    a.mov_r64_membase_disp('rax', 'r12', 40)
    a.mark('ml_library_enter_done')
    _epilogue(a, 0x28)


def emit_leave(cg):
    """Restore the prior GC and TLS states after a successful entrance."""
    a = cg.asm
    windows = cg.target == 'windows-x64'
    a.mark('ml_library_leave')
    _prologue(a, 0x38)
    a.mov_membase_disp_r64('rsp', 0x20, 'rax')
    a.movsd_membase_disp_xmm('rsp', 0x28, 'xmm0')
    a.mov_r64_membase_disp('rax', 'r12', 24)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', 'ml_library_leave_restore')
    a.call('fn_gc_native_enter')
    a.mark('ml_library_leave_restore')
    a.mov_r64_membase_disp('rax', 'r12', 48)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', 'ml_library_leave_unlock')
    _restore_tls(a, windows)
    a.mark('ml_library_leave_unlock')
    a.mov_r64_membase_disp('rax', 'r12', 8)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_leave_done')
    a.xor_r32_r32('eax', 'eax')
    a.mov_rip_qword_rax('ml_library_owner')
    a.mark('ml_library_leave_done')
    a.mov_r64_membase_disp('rax', 'rsp', 0x20)
    a.movsd_xmm_membase_disp('xmm0', 'rsp', 0x28)
    _epilogue(a, 0x38)


def emit_helpers(cg):
    """Emit both internal boundary helpers exactly once."""
    prepare(cg)
    if 'ml_library_enter' not in cg.asm.labels:
        emit_enter(cg)
        emit_leave(cg)


def _emit_shutdown_prepare(cg):
    """RCX=boundary frame, RDX=live handles; commit CLOSED only when idle."""
    a = cg.asm
    a.mark('ml_library_shutdown_prepare')
    _prologue(a, 0x28)
    if cg.heap_config.get('gc_concurrent'):
        # A concurrent collector has its own lifecycle. Never free its heap
        # until an explicit stop/join protocol exists for that configuration.
        a.mov_r32_imm32('eax', 1)
        _epilogue(a, 0x28)
        return
    if getattr(cg, 'native_module_mode', False):
        # Recheck after acquiring the library entry lock: another thread may
        # have finished first-call dependency attachment since the fast guard.
        a.mov_rax_rip_qword('ml_native_roots_head')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', 'ml_library_shutdown_busy')
    a.test_r64_r64('rdx', 'rdx')
    a.jcc('ne', 'ml_library_shutdown_busy')
    a.mov_r64_membase_disp('rax', 'r12', 8)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_shutdown_busy')
    _coord(a, 'Enter')
    a.mov_rax_rip_qword('managed_thread_count')
    a.cmp_r64_imm('rax', 1)
    a.jcc('ne', 'ml_library_shutdown_busy_locked')
    a.mov_rax_rip_qword('gc_requested')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_shutdown_busy_locked')

    # managed_thread_count may already be decremented while a worker is still
    # in its native epilogue. Verify actual OS termination before unloading.
    a.mov_rax_rip_qword('thread_contexts_head')
    a.mov_r64_r64('r14', 'rax')
    a.mark('ml_library_shutdown_scan')
    a.test_r64_r64('r14', 'r14')
    a.jcc('e', 'ml_library_shutdown_close_start')
    a.lea_rax_rip('main_thread_context')
    a.cmp_r64_r64('r14', 'rax')
    a.jcc('e', 'ml_library_shutdown_scan_next')
    a.mov_r32_membase_disp('eax', 'r14', 128)
    a.cmp_r32_imm('eax', 3)  # GC_THREAD_INACTIVE
    a.jcc('ne', 'ml_library_shutdown_busy_locked')
    a.mov_r64_membase_disp('rcx', 'r14', 8)
    a.test_r64_r64('rcx', 'rcx')
    a.jcc('e', 'ml_library_shutdown_scan_next')
    a.xor_r32_r32('edx', 'edx')
    a.call_rip_qword('iat_WaitForSingleObject')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'ml_library_shutdown_busy_locked')
    a.mark('ml_library_shutdown_scan_next')
    a.mov_r64_membase_disp('r14', 'r14', 120)
    a.jmp('ml_library_shutdown_scan')

    a.mark('ml_library_shutdown_close_start')
    a.mov_rax_rip_qword('thread_contexts_head')
    a.mov_r64_r64('r14', 'rax')
    a.mark('ml_library_shutdown_close')
    a.test_r64_r64('r14', 'r14')
    a.jcc('e', 'ml_library_shutdown_commit')
    a.lea_rax_rip('main_thread_context')
    a.cmp_r64_r64('r14', 'rax')
    a.jcc('e', 'ml_library_shutdown_close_next')
    a.mov_r64_membase_disp('rcx', 'r14', 8)
    a.test_r64_r64('rcx', 'rcx')
    a.jcc('e', 'ml_library_shutdown_close_next')
    a.call_rip_qword('iat_CloseHandle')
    a.test_r32_r32('eax', 'eax')
    a.jcc('e', 'ml_library_shutdown_busy_locked')
    a.mov_membase_disp_imm32('r14', 8, 0, qword=True)
    a.mark('ml_library_shutdown_close_next')
    a.mov_r64_membase_disp('r14', 'r14', 120)
    a.jmp('ml_library_shutdown_close')
    a.mark('ml_library_shutdown_commit')
    a.mov_rax_imm64(4)
    a.mov_rip_qword_rax('ml_library_init_state')
    _coord(a, 'Leave')
    a.xor_r32_r32('eax', 'eax')
    a.jmp('ml_library_shutdown_prepare_done')
    a.mark('ml_library_shutdown_busy_locked')
    _coord(a, 'Leave')
    a.mark('ml_library_shutdown_busy')
    a.mov_r32_imm32('eax', 1)
    a.mark('ml_library_shutdown_prepare_done')
    _epilogue(a, 0x28)


def _emit_shutdown_finish(cg):
    """Leave managed execution, then release the now-unreachable mappings."""
    a = cg.asm
    windows = cg.target == 'windows-x64'
    a.mark('ml_library_shutdown_finish')
    _prologue(a, 0x38)
    a.mov_membase_disp_imm32('rsp', 0x20, 0, qword=True)
    # Keep entrance ownership until the last native cleanup has completed.
    # Otherwise a concurrent shutdown could report success while this caller
    # still executes unmapping calls in the image it is about to unload.
    a.mov_membase_disp_imm32('r12', 8, 1, qword=True)
    a.mov_r64_r64('rcx', 'r12')
    a.call('ml_library_leave')
    # No runtime helper may run after this point. In particular, GS once again
    # belongs to the host, and no library-managed value may be accessed.
    for base, end, size in (
            ('heap_base', 'heap_reserve_end', 0),
            ('gc_mark_bits_base', 'gc_mark_bits_reserve_end', 0),
            ('gc_mark_stack_base', '', 256 * 1024 * 1024)):
        done = 'ml_library_shutdown_free_' + base
        a.mov_rax_rip_qword(base)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', done)
        if windows:
            a.mov_r64_r64('rcx', 'rax')
            a.xor_r32_r32('edx', 'edx')
            a.mov_r32_imm32('r8d', 0x8000)  # MEM_RELEASE
            a.call_rip_qword('iat_VirtualFree')
            a.test_r64_r64('rax', 'rax')
            a.jcc('ne', done + '_ok')
        else:
            a.mov_r64_r64('rdi', 'rax')
            if end:
                a.mov_rax_rip_qword(end)
                a.sub_r64_r64('rax', 'rdi')
                a.mov_r64_r64('rsi', 'rax')
            else:
                a.mov_r64_imm64('rsi', size)
            a.mov_r32_imm32('eax', 11)  # munmap; VirtualFree thunk only decommits.
            a.emit(b'\x0f\x05')
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', done + '_ok')
        a.mov_membase_disp_imm32('rsp', 0x20, 2, qword=True)
        a.jmp(done)
        a.mark(done + '_ok')
        a.xor_r32_r32('eax', 'eax')
        a.mov_rip_qword_rax(base)
        a.mark(done)
    a.xor_r32_r32('eax', 'eax')
    a.mov_rip_qword_rax('thread_contexts_head')
    a.mov_rip_qword_rax('managed_thread_count')
    a.lea_r11_rip('main_thread_context')
    a.mov_membase_disp_r64('r11', 48, 'rax')
    a.mov_membase_disp_r64('r11', 120, 'rax')
    a.mov_rax_imm64(enc_void())
    a.mov_rip_qword_rax('ml_library_init_error')
    a.xor_r32_r32('eax', 'eax')
    a.mov_rip_qword_rax('ml_library_owner')
    a.mov_r64_membase_disp('rax', 'rsp', 0x20)
    _epilogue(a, 0x38)


def emit_lifecycle(cg, live_slot_label):
    """Append raw status/shutdown exports; neither exposes managed pointers."""
    a = cg.asm
    start = a.pos
    a.mark('ml_library_status')
    a.mov_rax_rip_qword('ml_library_init_state')
    a.ret()
    cg.library_exports.append(('ml_library_status', 'ml_library_status', a.pos - start))

    start = a.pos
    a.mark('ml_library_shutdown')
    if getattr(cg, 'native_module_mode', False):
        a.mov_rax_rip_qword('ml_native_attached_host')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', 'ml_library_shutdown_shared_busy')
        # A standalone C-loaded image can itself own the shared heap for native
        # dependencies. Their roots/handles outlive this image's own handles;
        # without coordinated graph shutdown the owning heap must stay alive.
        a.mov_rax_rip_qword('ml_native_roots_head')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'ml_library_shutdown_private')
        a.mark('ml_library_shutdown_shared_busy')
        a.mov_r32_imm32('eax', 1)
        a.ret()
        a.mark('ml_library_shutdown_private')
    saves = ('rbx', 'rbp', 'rsi', 'rdi', 'r12', 'r13', 'r14', 'r15')
    for reg in saves:
        a.push_reg(reg)
    a.sub_rsp_imm32(0x118)
    for index in range(6, 16):
        a.movdqu_membase_disp_xmm('rsp', 0x70 + (index - 6) * 16, f'xmm{index}')
    a.lea_r64_membase_disp('rcx', 'rsp', 0x20)
    a.call('ml_library_try_enter')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_shutdown_no_context')
    a.mov_rax_rip_qword(live_slot_label)
    a.mov_r64_r64('rdx', 'rax')
    a.sar_r64_imm8('rdx', 3)
    a.lea_r64_membase_disp('rcx', 'rsp', 0x20)
    a.call('ml_library_shutdown_prepare')
    a.mov_membase_disp_r64('rsp', 0x60, 'rax')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'ml_library_shutdown_release')
    a.lea_r64_membase_disp('rcx', 'rsp', 0x20)
    a.call('ml_library_shutdown_finish')
    a.jmp('ml_library_shutdown_return')
    a.mark('ml_library_shutdown_release')
    a.lea_r64_membase_disp('rcx', 'rsp', 0x20)
    a.call('ml_library_leave')
    a.mov_r64_membase_disp('rax', 'rsp', 0x60)
    a.jmp('ml_library_shutdown_return')
    a.mark('ml_library_shutdown_no_context')
    a.cmp_r64_imm('rax', 4)  # Already closed is an idempotent success.
    a.jcc('e', 'ml_library_shutdown_already_closed')
    a.cmp_r64_imm('rax', 5)
    a.jcc('e', 'ml_library_shutdown_other_owner')
    a.mov_r32_imm32('eax', 2)
    a.jmp('ml_library_shutdown_return')
    a.mark('ml_library_shutdown_other_owner')
    a.mov_r32_imm32('eax', 1)
    a.jmp('ml_library_shutdown_return')
    a.mark('ml_library_shutdown_already_closed')
    a.xor_r32_r32('eax', 'eax')
    a.mark('ml_library_shutdown_return')
    for index in range(6, 16):
        a.movdqu_xmm_membase_disp(f'xmm{index}', 'rsp', 0x70 + (index - 6) * 16)
    a.add_rsp_imm32(0x118)
    for reg in reversed(saves):
        a.pop_reg(reg)
    a.ret()
    cg.library_exports.append(('ml_library_shutdown', 'ml_library_shutdown', a.pos - start))
    _emit_shutdown_prepare(cg)
    _emit_shutdown_finish(cg)
