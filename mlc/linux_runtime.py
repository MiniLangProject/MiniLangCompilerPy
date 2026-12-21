"""Linux-x64 process startup and syscall-backed compatibility thunks.

MiniLang's internal native ABI deliberately remains the established Win64-like
ABI on every target.  These small leaf thunks translate OS-facing operations to
Linux syscalls, which keeps optimized language code identical across targets.
"""

from __future__ import annotations

from typing import Any
from .sysv_runtime import _CORE_IMPORTS, emit_extern_thunks


_RUNTIME_DYNAMIC_IMPORTS = (
    ('libpthread.so.0', 'pthread_create', 'elfiat_runtime_pthread_create'),
    ('libpthread.so.0', 'pthread_join', 'elfiat_runtime_pthread_join'),
    ('libdl.so.2', 'dlopen', 'elfiat_runtime_dlopen'),
    ('libdl.so.2', 'dlsym', 'elfiat_runtime_dlsym'),
    ('libdl.so.2', 'dlclose', 'elfiat_runtime_dlclose'),
    # str(double) formats through the C library and then applies the Windows
    # CRT layout rules in linux__gcvt.
    ('libc.so.6', 'snprintf', 'elfiat_runtime_snprintf'),
)


def linux_dynamic_imports(cg: Any) -> list[tuple[str, str, int]]:
    """Materialize loader state and return ELF bootstrap imports.

    Source externs are resolved through a library-specific ``dlopen`` handle.
    ELF symbol relocations are process-global by name and cannot distinguish
    two declarations of the same symbol from different shared libraries.
    """
    result: list[tuple[str, str, int]] = []
    seen: set[tuple[str, str, int]] = set()
    # MiniLang workers must be real pthreads. Raw clone(2) workers do not own a
    # glibc TLS block, so libc sees every worker as the creating thread; that
    # breaks recursive mutex ownership and can corrupt malloc state when native
    # libraries are called concurrently.
    runtime_imports = list(_RUNTIME_DYNAMIC_IMPORTS)
    if getattr(cg, 'heap_config', {}).get('library_mode'):
        # A foreign library can temporarily replace a managed worker's GS.
        # Recover its own context by the full pthread identity at host entry.
        runtime_imports.append(('libpthread.so.0', 'pthread_self', 'elfiat_runtime_pthread_self'))
    for library, symbol, loader_label in runtime_imports:
        if loader_label not in cg.data.labels:
            cg.data.pad_align(8)
            cg.data.add_u64(loader_label, 0)
        item = (library, symbol, int(cg.data.labels[loader_label]))
        seen.add(item)
        result.append(item)
    for library, symbol, loader_label in getattr(cg, 'native_dynamic_imports', []):
        item = (library, symbol, int(cg.data.labels[loader_label]))
        if item not in seen:
            seen.add(item)
            result.append(item)
    for qname, sig in dict(getattr(cg, 'extern_sigs', {}) or {}).items():
        if not isinstance(sig, dict):
            continue
        # Linux loader identities are exact byte strings. Preserve boundary
        # whitespace here as well as in the call-site label; dlopen/dlsym will
        # then either resolve that exact spelling or report a managed error.
        library = str(sig.get('dll', '') or '')
        symbol = str(sig.get('symbol', '') or str(qname).split('.')[-1])
        if not library.strip() or not symbol.strip():
            continue
        label = (cg._extern_iat_label(library, symbol, sig) if getattr(cg, "target", "") == "macos-arm64"
                     else cg._extern_iat_label(library, symbol))
        thunk_label = f'linux_extern_thunk_{label[4:]}'
        if label not in cg.data.labels:
            cg.data.pad_align(8)
            patch_offset = len(cg.data.data)
            cg.data.add_u64(label, 0)
            cg.data.add_abs64_patch(patch_offset, thunk_label)
        loader_label = f'elfiat_{label[4:]}'
        if loader_label not in cg.data.labels:
            cg.data.pad_align(8)
            cg.data.add_u64(loader_label, 0)
        suffix = label[4:]
        library_label = f'linux_extern_library_{suffix}'
        symbol_label = f'linux_extern_symbol_{suffix}'
        if library_label not in cg.rdata.labels:
            cg.rdata.add_bytes(library_label, library.encode('utf-8') + b'\x00')
        if symbol_label not in cg.rdata.labels:
            cg.rdata.add_bytes(symbol_label, symbol.encode('utf-8') + b'\x00')
    return result


def _syscall(a: Any) -> None:
    a.emit(b'\x0f\x05')


def emit_linux_startup(cg: Any) -> None:
    """Emit the ELF ``_start`` prefix before the ordinary MiniLang entry."""
    a = cg.asm
    d = cg.data
    if 'linux_sigpipe_action' not in d.labels:
        # Linux kernel_sigaction: handler=SIG_IGN, flags/restorer/mask=0.
        d.add_bytes('linux_sigpipe_action', (1).to_bytes(8, 'little') + b'\x00' * 24)
    a.mark('_start')
    # Preserve the kernel-provided argc/argv before adapting stack alignment to
    # the internal ABI (which enters with RSP == 8 mod 16).
    a.mov_r64_membase_disp('rax', 'rsp', 0)
    a.mov_rip_dword_eax('ml_argc')
    a.lea_r64_membase_disp('rax', 'rsp', 8)
    a.mov_rip_qword_rax('ml_argvw')
    a.mov_r64_r64('r11', 'rsp')
    a.mov_rip_qword_r11('linux_initial_rsp')

    # Network libraries may write after a peer has closed its socket. Ignore
    # SIGPIPE process-wide so those writes return EPIPE to MiniLang/OpenSSL
    # instead of terminating the server with signal 13.
    a.mov_r32_imm32('edi', 13)  # SIGPIPE
    a.lea_rax_rip('linux_sigpipe_action')
    a.mov_r64_r64('rsi', 'rax')
    a.xor_r32_r32('edx', 'edx')
    a.mov_r32_imm32('r10d', 8)  # kernel sigset size on x86-64
    a.mov_r32_imm32('eax', 13)  # rt_sigaction
    _syscall(a)

    # arch_prctl(ARCH_SET_GS, &linux_gs_area).  MiniLang stores its current
    # managed-thread context at gs:[0x28], matching its Windows representation.
    a.mov_r32_imm32('edi', 0x1001)
    a.lea_rax_rip('linux_gs_area')
    a.mov_r64_r64('rsi', 'rax')
    a.mov_r32_imm32('eax', 158)
    _syscall(a)
    ok = 'linux_gs_ready'
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', ok)
    a.mov_r32_imm32('eax', 60)
    a.mov_r32_imm32('edi', 127)
    _syscall(a)
    a.emit(b'\x0f\x0b')  # ud2
    a.mark(ok)
    a.sub_rsp_imm8(8)
    a.jmp('linux_program_entry')
    a.mark('linux_program_entry')


def _emit_bool_success(a: Any, label: str) -> None:
    a.mark(label)
    a.mov_r32_imm32('eax', 1)
    a.ret()


def emit_linux_runtime(cg: Any) -> None:
    """Append syscall thunks and materialize their IAT-compatible data slots."""
    a = cg.asm
    d = cg.data

    for name in _CORE_IMPORTS:
        slot = f'iat_{name}'
        if slot in d.labels:
            continue
        d.pad_align(8)
        off = len(d.data)
        d.add_u64(slot, 0)
        d.add_abs64_patch(off, f'linux_{name}')

    # Source-declared externs use the same indirect-call representation as PE
    # imports.  The ELF writer asks the dynamic loader to fill these slots.
    linux_dynamic_imports(cg)

    # HANDLE GetStdHandle(DWORD): translate Win32 standard-handle constants to fds.
    a.mark('linux_GetStdHandle')
    l_in, l_out = 'linux_std_in', 'linux_std_out'
    a.cmp_r32_imm32('ecx', -10)
    a.jcc('e', l_in)
    a.cmp_r32_imm32('ecx', -11)
    a.jcc('e', l_out)
    a.mov_r32_imm32('eax', 2)
    a.ret()
    a.mark(l_in)
    a.xor_r32_r32('eax', 'eax')
    a.ret()
    a.mark(l_out)
    a.mov_r32_imm32('eax', 1)
    a.ret()

    # BOOL WriteFile(fd, buffer, count, &written, ...)
    a.mark('linux_WriteFile')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.mov_r64_r64('rdi', 'rcx')
    a.mov_r64_r64('rsi', 'rdx')
    a.mov_r32_r32('edx', 'r8d')
    a.mov_r32_imm32('eax', 1)
    _syscall(a)
    l_write_fail, l_write_done = 'linux_write_fail', 'linux_write_done'
    a.test_r64_r64('rax', 'rax')
    a.jcc('s', l_write_fail)
    a.mov_membase_disp_r32('r9', 0, 'eax')
    a.mov_r32_imm32('eax', 1)
    a.jmp(l_write_done)
    a.mark(l_write_fail)
    a.xor_r32_r32('eax', 'eax')
    a.mark(l_write_done)
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.ret()

    # BOOL ReadFile(fd, buffer, count, &read, ...)
    a.mark('linux_ReadFile')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.mov_r64_r64('rdi', 'rcx')
    a.mov_r64_r64('rsi', 'rdx')
    a.mov_r32_r32('edx', 'r8d')
    a.xor_r32_r32('eax', 'eax')
    _syscall(a)
    l_read_fail, l_read_done = 'linux_read_fail', 'linux_read_done'
    a.test_r64_r64('rax', 'rax')
    a.jcc('s', l_read_fail)
    a.mov_membase_disp_r32('r9', 0, 'eax')
    a.mov_r32_imm32('eax', 1)
    a.jmp(l_read_done)
    a.mark(l_read_fail)
    a.xor_r32_r32('eax', 'eax')
    a.mark(l_read_done)
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.ret()

    a.mark('linux_ExitProcess')
    a.mov_r32_r32('edi', 'ecx')
    # Win32 ExitProcess terminates every process thread. Linux SYS_exit only
    # ends the caller and would leave blocked workers behind, so use exit_group.
    a.mov_r32_imm32('eax', 231)
    _syscall(a)
    a.emit(b'\x0f\x0b')

    # VirtualAlloc reserve/commit maps naturally to mmap/mprotect.
    a.mark('linux_VirtualAlloc')
    l_commit = 'linux_valloc_commit'
    l_vfail = 'linux_valloc_fail'
    # MEM_RESET discards only dead payload pages, keeping them accessible.
    a.test_r64_imm32('r8', 0x80000)
    a.jcc('ne', 'linux_valloc_reset')
    a.test_r32_r32('r8d', 'r8d')
    a.mov_r32_r32('eax', 'r8d')
    a.and_r32_imm('eax', 0x2000)
    a.jcc('e', l_commit)
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.mov_r64_r64('rdi', 'rcx')
    a.mov_r64_r64('rsi', 'rdx')
    a.mov_r32_r32('eax', 'r8d')
    a.and_r32_imm('eax', 0x1000)
    a.mov_r32_imm32('edx', 0)
    l_res_prot = 'linux_valloc_res_prot'
    a.test_r32_r32('eax', 'eax')
    a.jcc('e', l_res_prot)
    a.mov_r32_imm32('edx', 3)
    a.mark(l_res_prot)
    a.mov_r32_imm32('r10d', 0x22)
    a.mov_r64_imm64('r8', -1)
    a.xor_r32_r32('r9d', 'r9d')
    a.mov_r32_imm32('eax', 9)
    _syscall(a)
    a.mov_r64_r64('r11', 'rax')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.mov_r64_r64('rax', 'r11')
    a.cmp_r64_imm32('rax', -4095)
    a.jcc('ae', l_vfail)
    a.ret()
    a.mark(l_commit)
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.mov_r64_r64('rdi', 'rcx')
    a.mov_r64_r64('rsi', 'rdx')
    a.mov_r32_imm32('edx', 3)
    a.mov_r32_imm32('eax', 10)
    _syscall(a)
    a.mov_r64_r64('r11', 'rax')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.test_r64_r64('r11', 'r11')
    a.jcc('ne', l_vfail)
    a.mov_r64_r64('rax', 'rcx')
    a.ret()
    a.mark(l_vfail)
    a.xor_r32_r32('eax', 'eax')
    a.ret()

    a.mark('linux_valloc_reset')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.mov_r64_r64('rdi', 'rcx')
    a.mov_r64_r64('rsi', 'rdx')
    a.mov_r32_imm32('edx', 4)  # MADV_DONTNEED, private anonymous pages
    a.mov_r32_imm32('eax', 28)
    _syscall(a)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'linux_valloc_reset_done')
    a.mov_r64_r64('rax', 'rdi')
    a.mark('linux_valloc_reset_done')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.cmp_r64_imm32('rax', -4095)
    a.jcc('ae', l_vfail)
    a.ret()

    # Decommit pages with madvise(DONTNEED) followed by PROT_NONE.
    a.mark('linux_VirtualFree')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.mov_r64_r64('rdi', 'rcx')
    a.mov_r64_r64('rsi', 'rdx')
    a.mov_r32_imm32('edx', 4)
    a.mov_r32_imm32('eax', 28)
    _syscall(a)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'linux_vfree_done')
    a.xor_r32_r32('edx', 'edx')
    a.mov_r32_imm32('eax', 10)
    _syscall(a)
    a.mark('linux_vfree_done')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.test_r64_r64('rax', 'rax')
    a.setcc_al('e')
    a.movzx_eax_al()
    a.ret()

    # Sleep(milliseconds). Windows Sleep(0) yields the remainder of the current
    # time slice; poll(NULL, 0, 0) merely returns and can starve a mutator while
    # the collector waits for it to reach a cooperative safepoint.
    a.mark('linux_Sleep')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.test_r32_r32('ecx', 'ecx')
    a.jcc('ne', 'linux_sleep_poll')
    a.mov_r32_imm32('eax', 24)  # sched_yield
    _syscall(a)
    a.jmp('linux_sleep_done')
    a.mark('linux_sleep_poll')
    a.xor_r32_r32('edi', 'edi')
    a.xor_r32_r32('esi', 'esi')
    a.mov_r32_r32('edx', 'ecx')
    a.mov_r32_imm32('eax', 7)
    _syscall(a)
    a.mark('linux_sleep_done')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.ret()

    # The process-wide monitors use a recursive spin mutex in their first 12
    # bytes: lock, owner tid, recursion depth.
    a.mark('linux_InitializeCriticalSection')
    a.mov_membase_disp_imm32('rcx', 0, 0, qword=False)
    a.ret()
    a.mark('linux_EnterCriticalSection')
    lock_loop = 'linux_cs_lock_loop'
    a.mov_r64_r64('r10', 'rcx')
    a.mov_r32_imm32('eax', 186)  # gettid
    _syscall(a)
    a.mov_r32_r32('r9d', 'eax')
    a.mov_r32_membase_disp('eax', 'r10', 4)
    a.cmp_r32_r32('eax', 'r9d')
    a.jcc('ne', lock_loop)
    a.mov_r32_membase_disp('eax', 'r10', 8)
    a.inc_r32('eax')
    a.mov_membase_disp_r32('r10', 8, 'eax')
    a.ret()
    a.mark(lock_loop)
    a.xor_r32_r32('eax', 'eax')
    a.mov_r32_imm32('edx', 1)
    a.lock_cmpxchg_membase_disp_r32('r10', 0, 'edx')
    a.jcc('e', 'linux_cs_lock_done')
    a.emit(b'\xf3\x90')
    # A pure PAUSE loop can monopolize a constrained WSL/Linux scheduler while
    # the lock owner is parked. Yield after each failed acquisition so GC and
    # mutator threads can always hand the runtime monitor back to one another.
    a.mov_r32_imm32('eax', 24)  # sched_yield
    _syscall(a)
    a.jmp(lock_loop)
    a.mark('linux_cs_lock_done')
    a.mov_membase_disp_r32('r10', 4, 'r9d')
    a.mov_membase_disp_imm32('r10', 8, 1, qword=False)
    a.ret()
    a.mark('linux_LeaveCriticalSection')
    a.mov_r64_r64('r10', 'rcx')
    a.mov_r32_imm32('eax', 186)
    _syscall(a)
    a.mov_r32_membase_disp('edx', 'r10', 4)
    a.cmp_r32_r32('edx', 'eax')
    a.jcc('ne', 'linux_cs_leave_done')
    a.mov_r32_membase_disp('edx', 'r10', 8)
    a.cmp_r32_imm('edx', 1)
    a.jcc('le', 'linux_cs_leave_release')
    a.dec_r32('edx')
    a.mov_membase_disp_r32('r10', 8, 'edx')
    a.ret()
    a.mark('linux_cs_leave_release')
    a.mov_membase_disp_imm32('r10', 8, 0, qword=False)
    a.mov_membase_disp_imm32('r10', 4, 0, qword=False)
    a.mov_membase_disp_imm32('r10', 0, 0, qword=False)
    a.mark('linux_cs_leave_done')
    a.ret()

    # CreateThread is backed by pthread_create so every worker receives a valid
    # glibc TLS block. The private page stores pthread_t, completion/join state,
    # the internal callback, its managed context, and MiniLang's GS scratch area.
    a.mark('linux_CreateThread')
    for reg in ('rbx', 'r12', 'r13', 'r14', 'r15', 'rdi', 'rsi'):
        a.push_reg(reg)
    # SysV treats every XMM register as volatile, whereas MiniLang's stable
    # internal ABI follows Win64 and requires XMM6-XMM15 to survive a call.
    # Preserve that non-volatile set around pthread_create.
    a.sub_rsp_imm32(0xA0)
    for index in range(6, 16):
        a.movdqu_membase_disp_xmm('rsp', (index - 6) * 16, f'xmm{index}')
    a.mov_r64_r64('r13', 'r8')       # start routine
    a.mov_r64_r64('r14', 'r9')       # argument/context
    a.mov_r64_membase_disp('r15', 'rsp', 0x108)  # lpThreadId
    a.xor_r32_r32('edi', 'edi')
    a.mov_r32_imm32('esi', 0x1000)
    a.mov_r32_imm32('edx', 3)
    a.mov_r32_imm32('r10d', 0x22)
    a.mov_r64_imm64('r8', -1)
    a.xor_r32_r32('r9d', 'r9d')
    a.mov_r32_imm32('eax', 9)
    _syscall(a)
    a.cmp_r64_imm32('rax', -4095)
    a.jcc('ae', 'linux_thread_create_fail')
    a.mov_r64_r64('r12', 'rax')
    a.mov_membase_disp_imm32('r12', 8, 1, qword=False)
    a.mov_membase_disp_r64('r12', 16, 'r13')
    a.mov_membase_disp_r64('r12', 24, 'r14')
    a.mov_r64_r64('rdi', 'r12')
    a.xor_r32_r32('esi', 'esi')
    a.lea_rax_rip('__darwin_pthread_entry' if cg.target == 'macos-arm64' else 'linux_pthread_start')
    a.mov_r64_r64('rdx', 'rax')
    a.mov_r64_r64('rcx', 'r12')
    a.call_rip_qword('elfiat_runtime_pthread_create')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'linux_thread_create_cleanup')
    a.mov_r64_membase_disp('rax', 'r12', 0)
    a.test_r64_r64('r15', 'r15')
    a.jcc('e', 'linux_thread_create_id_done')
    a.mov_membase_disp_r32('r15', 0, 'eax')
    a.mark('linux_thread_create_id_done')
    a.mov_r64_r64('r11', 'r12')
    for index in range(6, 16):
        a.movdqu_xmm_membase_disp(f'xmm{index}', 'rsp', (index - 6) * 16)
    a.add_rsp_imm32(0xA0)
    for reg in ('rsi', 'rdi', 'r15', 'r14', 'r13', 'r12', 'rbx'):
        a.pop_reg(reg)
    a.mov_r64_r64('rax', 'r11')
    a.ret()

    # SysV pthread entry bridge to MiniLang's stable internal ABI.
    a.mark('linux_pthread_start')
    a.push_reg('r12')
    a.sub_rsp_imm8(0x20)
    a.mov_r64_r64('r12', 'rdi')
    a.lea_r64_membase_disp('rax', 'r12', 0x40)
    a.mov_r64_r64('rsi', 'rax')
    a.mov_r32_imm32('edi', 0x1001)
    a.mov_r32_imm32('eax', 158)
    _syscall(a)
    a.mov_r64_membase_disp('rcx', 'r12', 24)
    a.mov_r64_membase_disp('rax', 'r12', 16)
    a.call_rax()
    a.mov_membase_disp_imm32('r12', 8, 0, qword=False)
    a.xor_r64_r64('rax', 'rax')
    a.add_rsp_imm8(0x20)
    a.pop_reg('r12')
    a.ret()

    a.mark('linux_thread_create_cleanup')
    a.mov_r64_r64('rdi', 'r12')
    a.mov_r32_imm32('esi', 0x1000)
    a.mov_r32_imm32('eax', 11)
    _syscall(a)
    a.mark('linux_thread_create_fail')
    for index in range(6, 16):
        a.movdqu_xmm_membase_disp(f'xmm{index}', 'rsp', (index - 6) * 16)
    a.add_rsp_imm32(0xA0)
    for reg in ('rsi', 'rdi', 'r15', 'r14', 'r13', 'r12', 'rbx'):
        a.pop_reg(reg)
    a.xor_r32_r32('eax', 'eax')
    a.ret()

    a.mark('linux_WaitForSingleObject')
    # The runtime uses the Win64 register contract on both targets. pthread_join
    # takes SysV arguments in RDI/RSI, which are nonvolatile for our caller.
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.push_reg('r12')
    a.push_reg('r13')
    a.push_reg('r14')
    a.sub_rsp_imm32(0xA0)
    for index in range(6, 16):
        a.movdqu_membase_disp_xmm('rsp', (index - 6) * 16, f'xmm{index}')
    a.mov_r64_r64('r12', 'rcx')
    a.mov_r32_r32('r13d', 'edx')
    a.mark('linux_thread_wait_loop')
    a.mov_r32_membase_disp('eax', 'r12', 8)
    a.test_r32_r32('eax', 'eax')
    a.jcc('e', 'linux_thread_wait_join')
    a.test_r32_r32('r13d', 'r13d')
    a.jcc('e', 'linux_thread_wait_timeout')
    a.mov_r32_imm32('ecx', 1)
    a.call('linux_Sleep')
    a.cmp_r32_imm32('r13d', -1)
    a.jcc('e', 'linux_thread_wait_loop')
    a.dec_r32('r13d')
    a.jmp('linux_thread_wait_loop')
    a.mark('linux_thread_wait_join')
    # Claim pthread_join exactly once. State 0 is unclaimed, 1 is owned by a
    # waiter and 2 is fully joined. Secondary waiters only observe the owner.
    a.mark('linux_thread_wait_join_claim')
    a.mov_r32_membase_disp('eax', 'r12', 32)
    a.cmp_r32_imm('eax', 2)
    a.jcc('e', 'linux_thread_wait_ok')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'linux_thread_wait_join_owned')
    a.xor_r32_r32('eax', 'eax')
    a.mov_r32_imm32('edx', 1)
    a.lock_cmpxchg_membase_disp_r32('r12', 32, 'edx')
    a.jcc('ne', 'linux_thread_wait_join_claim')
    a.mov_r64_membase_disp('rdi', 'r12', 0)
    a.xor_r32_r32('esi', 'esi')
    a.call_rip_qword('elfiat_runtime_pthread_join')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'linux_thread_wait_join_release')
    a.mov_membase_disp_imm32('r12', 32, 2, qword=False)
    a.jmp('linux_thread_wait_ok')
    a.mark('linux_thread_wait_join_owned')
    a.mov_r32_imm32('ecx', 1)
    a.call('linux_Sleep')
    a.jmp('linux_thread_wait_join_claim')
    a.mark('linux_thread_wait_join_release')
    a.mov_membase_disp_imm32('r12', 32, 0, qword=False)
    a.jmp('linux_thread_wait_failed')
    a.mark('linux_thread_wait_ok')
    a.xor_r32_r32('eax', 'eax')
    a.jmp('linux_thread_wait_done')
    a.mark('linux_thread_wait_failed')
    a.mov_r32_imm32('eax', 0xFFFFFFFF)
    a.jmp('linux_thread_wait_done')
    a.mark('linux_thread_wait_timeout')
    a.mov_r32_imm32('eax', 0x102)
    a.mark('linux_thread_wait_done')
    for index in range(6, 16):
        a.movdqu_xmm_membase_disp(f'xmm{index}', 'rsp', (index - 6) * 16)
    a.add_rsp_imm32(0xA0)
    a.pop_reg('r14')
    a.pop_reg('r13')
    a.pop_reg('r12')
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.ret()

    a.mark('linux_CloseHandle')
    a.push_reg('r12')
    a.push_reg('rdi')
    a.push_reg('rsi')
    a.sub_rsp_imm32(0xA0)
    for index in range(6, 16):
        a.movdqu_membase_disp_xmm('rsp', (index - 6) * 16, f'xmm{index}')
    a.mov_r64_r64('r12', 'rcx')
    a.mov_r32_membase_disp('eax', 'r12', 8)
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'linux_thread_close_fail')
    a.mov_r32_membase_disp('eax', 'r12', 32)
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'linux_thread_close_unmap')
    a.mov_r64_membase_disp('rdi', 'r12', 0)
    a.xor_r32_r32('esi', 'esi')
    a.call_rip_qword('elfiat_runtime_pthread_join')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', 'linux_thread_close_fail')
    a.mark('linux_thread_close_unmap')
    a.mov_r64_r64('rdi', 'r12')
    a.mov_r32_imm32('esi', 0x1000)
    a.mov_r32_imm32('eax', 11)
    _syscall(a)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', 'linux_thread_close_fail')
    a.mov_r32_imm32('eax', 1)
    a.jmp('linux_thread_close_done')
    a.mark('linux_thread_close_fail')
    a.xor_r32_r32('eax', 'eax')
    a.mark('linux_thread_close_done')
    for index in range(6, 16):
        a.movdqu_xmm_membase_disp(f'xmm{index}', 'rsp', (index - 6) * 16)
    a.add_rsp_imm32(0xA0)
    a.pop_reg('rsi')
    a.pop_reg('rdi')
    a.pop_reg('r12')
    a.ret()

    # fmod has the same floating-register argument layout in both x64 ABIs.
    a.mark('linux_fmod')
    a.movsd_xmm_xmm('xmm2', 'xmm0')
    a.divsd_xmm_xmm('xmm2', 'xmm1')
    a.roundsd_xmm_xmm_imm8('xmm2', 'xmm2', 3)
    a.mulsd_xmm_xmm('xmm2', 'xmm1')
    a.subsd_xmm_xmm('xmm0', 'xmm2')
    a.ret()

    # linux__gcvt reproduces the Windows CRT contract that MiniLang's
    # str(double) depends on, so formatted values stay byte-identical across
    # targets. UCRT decides fixed versus exponential notation from the decimal
    # point position before rounding (fixed while it stays inside
    # 0..precision), keeps a trailing dot on integral mantissas, always writes
    # a three-digit exponent and spells "1.#INF", "1.#QNAN", "1.#SNAN" and
    # "-1.#IND". It also converts through a 17-digit intermediate and rounds
    # that string to the requested precision, so values whose 16th..18th digits
    # are 495..499 round up; both steps are reproduced here. glibc supplies the
    # correctly rounded digits, everything else is layout.
    a.mark('linux__gcvt')
    for reg in ('rbx', 'r12', 'r13', 'r14', 'r15', 'rsi', 'rdi'):
        a.push_reg(reg)
    # Seven pushes keep the frame 16-byte aligned for the SysV snprintf call;
    # the frame holds the argument, the working digits and the format string.
    a.sub_rsp_imm8(64)
    a.mov_r64_r64('r12', 'r8')               # result buffer
    a.mov_r32_r32('r13d', 'edx')             # requested significant digits
    a.movsd_membase_disp_xmm('rsp', 0, 'xmm0')
    a.movq_r64_xmm('rax', 'xmm0')
    a.mov_r64_r64('rbx', 'rax')
    a.shl_r64_imm8('rbx', 1)
    a.shr_r64_imm8('rbx', 1)                 # |value| bit pattern
    a.mov_r64_r64('r10', 'rbx')
    a.shr_r64_imm8('r10', 52)                # biased exponent
    a.cmp_r64_imm32('r10', 0x7FF)
    a.jcc('e', 'linux_gcvt_special')

    # Probe with five digits more than requested so both rounding steps have
    # their discriminator digit; its exponent is the pre-rounding decpt.
    a.mov_r64_imm64('rax', 0x00000000652A2E25)  # "%.*e"
    a.mov_membase_disp_r64('rsp', 40, 'rax')
    a.mov_r64_r64('rcx', 'r13')
    a.add_r64_imm8('rcx', 5)
    a.mov_r64_r64('rdi', 'r12')
    a.mov_r32_imm32('esi', 64)
    a.lea_r64_membase_disp('rdx', 'rsp', 40)
    a.mov_r32_imm32('eax', 1)                 # AL: one vector argument
    a.call_rip_qword('elfiat_runtime_snprintf')
    a.mov_r64_r64('rsi', 'r12')
    a.cmp_r32_imm('eax', 64)                 # unsigned: also rejects negative errors
    a.jcc('ae', 'linux_gcvt_done')
    a.mark('linux_gcvt_find_e')
    a.movzx_r32_membase_disp('eax', 'rsi', 0)
    a.cmp_r32_imm('eax', 101)                # 'e'
    a.jcc('e', 'linux_gcvt_exp_found')
    a.test_r32_r32('eax', 'eax')
    a.jcc('e', 'linux_gcvt_done')
    a.inc_r64('rsi')
    a.jmp('linux_gcvt_find_e')
    a.mark('linux_gcvt_exp_found')
    # The precision fixes the fraction's byte count. Work back from the
    # exponent so a multibyte locale radix is skipped in full.
    a.mov_r64_r64('r15', 'rsi')
    a.sub_r64_r64('r15', 'r13')
    a.sub_r64_imm8('r15', 5)
    a.inc_r64('rsi')                         # exponent sign
    a.xor_r32_r32('r14d', 'r14d')
    a.xor_r32_r32('ebx', 'ebx')              # negative-exponent flag
    a.movzx_r32_membase_disp('eax', 'rsi', 0)
    a.cmp_r32_imm('eax', 45)                 # '-'
    a.jcc('ne', 'linux_gcvt_exp_plus')
    a.mov_r32_imm32('ebx', 1)
    a.inc_r64('rsi')
    a.jmp('linux_gcvt_exp_digits')
    a.mark('linux_gcvt_exp_plus')
    a.cmp_r32_imm('eax', 43)                 # '+'
    a.jcc('ne', 'linux_gcvt_exp_digits')
    a.inc_r64('rsi')
    a.mark('linux_gcvt_exp_digits')
    a.movzx_r32_membase_disp('eax', 'rsi', 0)
    a.test_r32_r32('eax', 'eax')
    a.jcc('e', 'linux_gcvt_exp_done')
    a.imul_r64_r64_imm('r14', 'r14', 10)
    a.sub_r32_imm('eax', 48)
    a.add_r64_r64('r14', 'rax')
    a.inc_r64('rsi')
    a.jmp('linux_gcvt_exp_digits')
    a.mark('linux_gcvt_exp_done')
    a.test_r32_r32('ebx', 'ebx')
    a.jcc('e', 'linux_gcvt_exp_nonnegative')
    a.neg_r64('r14')
    a.mark('linux_gcvt_exp_nonnegative')
    a.inc_r64('r14')                         # decpt before rounding
    a.xor_r32_r32('r8d', 'r8d')              # carry produced by rounding

    # Copy the first 17 significant digits, skipping the decimal point.
    a.mov_r64_r64('r10', 'r12')
    a.movzx_r32_membase_disp('eax', 'r10', 0)
    a.cmp_r32_imm('eax', 45)                 # '-'
    a.jcc('ne', 'linux_gcvt_digits_start')
    a.inc_r64('r10')
    a.mark('linux_gcvt_digits_start')
    a.mov_r64_r64('r11', 'r15')             # start of the fractional digits
    a.lea_r64_membase_disp('r15', 'rsp', 16)  # working digit string
    a.mov_r8_membase_disp('al', 'r10', 0)
    a.mov_membase_disp_r8('r15', 0, 'al')
    a.mov_r64_r64('r10', 'r11')
    a.mov_r32_imm32('ebx', 16)
    a.mark('linux_gcvt_digits_copy')
    a.mov_r8_membase_disp('al', 'r10', 0)
    a.mov_membase_disp_r8('r15', 1, 'al')
    a.inc_r64('r10')
    a.inc_r64('r15')
    a.dec_r32('ebx')
    a.jcc('ne', 'linux_gcvt_digits_copy')
    a.sub_r64_imm8('r15', 16)                # restore the scratch base

    # UCRT rounds the 17-digit intermediate, then rounds that to the requested
    # precision using the next digit as the half-up discriminator.
    a.movzx_r32_membase_disp('eax', 'r10', 0)
    a.cmp_r32_imm('eax', 53)                 # '5'
    a.jcc('l', 'linux_gcvt_round17_done')
    a.mov_r32_imm32('ebx', 16)
    a.mark('linux_gcvt_round17')
    a.lea_r64_mem_bis('r11', 'r15', 'rbx', 1)
    a.movzx_r32_membase_disp('eax', 'r11', 0)
    a.cmp_r32_imm('eax', 57)                 # '9'
    a.jcc('ne', 'linux_gcvt_round17_digit')
    a.mov_membase_disp_imm8('r11', 0, 48)     # '0'
    a.dec_r32('ebx')
    a.jcc('ns', 'linux_gcvt_round17')
    a.mov_membase_disp_imm8('r15', 0, 49)     # '1'
    a.mov_r32_imm32('ebx', 1)
    a.mark('linux_gcvt_round17_zero')
    a.lea_r64_mem_bis('r11', 'r15', 'rbx', 1)
    a.mov_membase_disp_imm8('r11', 0, 48)
    a.inc_r32('ebx')
    a.cmp_r32_imm('ebx', 17)
    a.jcc('l', 'linux_gcvt_round17_zero')
    a.inc_r64('r8')
    a.jmp('linux_gcvt_round17_done')
    a.mark('linux_gcvt_round17_digit')
    a.add_r32_imm('eax', 1)
    a.mov_membase_disp_r8('r11', 0, 'al')
    a.mark('linux_gcvt_round17_done')

    a.lea_r64_membase_disp('r11', 'r15', 15)
    a.movzx_r32_membase_disp('eax', 'r11', 0)
    a.cmp_r32_imm('eax', 53)                 # '5'
    a.jcc('l', 'linux_gcvt_round_done')
    a.mov_r32_imm32('ebx', 14)
    a.mark('linux_gcvt_round')
    a.lea_r64_mem_bis('r11', 'r15', 'rbx', 1)
    a.movzx_r32_membase_disp('eax', 'r11', 0)
    a.cmp_r32_imm('eax', 57)                 # '9'
    a.jcc('ne', 'linux_gcvt_round_digit')
    a.mov_membase_disp_imm8('r11', 0, 48)     # '0'
    a.dec_r32('ebx')
    a.jcc('ns', 'linux_gcvt_round')
    a.mov_membase_disp_imm8('r15', 0, 49)     # '1'
    a.mov_r32_imm32('ebx', 1)
    a.mark('linux_gcvt_round_zero')
    a.lea_r64_mem_bis('r11', 'r15', 'rbx', 1)
    a.mov_membase_disp_imm8('r11', 0, 48)
    a.inc_r32('ebx')
    a.cmp_r32_imm('ebx', 15)
    a.jcc('l', 'linux_gcvt_round_zero')
    a.inc_r64('r8')
    a.jmp('linux_gcvt_round_done')
    a.mark('linux_gcvt_round_digit')
    a.add_r32_imm('eax', 1)
    a.mov_membase_disp_r8('r11', 0, 'al')
    a.mark('linux_gcvt_round_done')

    a.mov_r64_r64('rsi', 'r12')
    a.mov_r64_membase_disp('rax', 'rsp', 0)
    a.test_r64_r64('rax', 'rax')
    a.jcc('ns', 'linux_gcvt_sign_done')
    a.mov_membase_disp_imm8('rsi', 0, 45)     # '-'
    a.inc_r64('rsi')
    a.mark('linux_gcvt_sign_done')

    # Fixed notation keeps the decimal point inside the significant digits.
    a.test_r64_r64('r14', 'r14')
    a.jcc('s', 'linux_gcvt_exponential')
    a.cmp_r64_r64('r14', 'r13')
    a.jcc('g', 'linux_gcvt_exponential')
    a.mov_r64_r64('rbx', 'r13')
    a.sub_r64_r64('rbx', 'r14')              # fractional digits
    a.mov_r64_r64('r10', 'r14')
    a.add_r64_r64('r10', 'r8')               # integer digits
    a.test_r64_r64('r10', 'r10')
    a.jcc('e', 'linux_gcvt_fixed_zero')
    a.mov_r64_r64('r11', 'r15')
    a.mov_r64_r64('rdi', 'r10')
    a.cmp_r64_imm32('rdi', 15)
    a.jcc('le', 'linux_gcvt_fixed_int')
    a.mov_r32_imm32('edi', 15)
    a.mark('linux_gcvt_fixed_int')
    a.mov_r8_membase_disp('al', 'r11', 0)
    a.mov_membase_disp_r8('rsi', 0, 'al')
    a.inc_r64('r11')
    a.inc_r64('rsi')
    a.dec_r64('rdi')
    a.jcc('ne', 'linux_gcvt_fixed_int')
    a.cmp_r64_imm32('r10', 15)
    a.jcc('le', 'linux_gcvt_fixed_int_done')
    a.mov_membase_disp_imm8('rsi', 0, 48)     # '0' carried past the digits
    a.inc_r64('rsi')
    a.jmp('linux_gcvt_fixed_int_done')
    a.mark('linux_gcvt_fixed_zero')
    a.mov_membase_disp_imm8('rsi', 0, 48)     # leading '0'
    a.inc_r64('rsi')
    a.mark('linux_gcvt_fixed_int_done')
    a.test_r64_r64('rbx', 'rbx')
    a.jcc('e', 'linux_gcvt_done')            # no fractional digits
    a.mov_membase_disp_imm8('rsi', 0, 46)     # '.'
    a.inc_r64('rsi')
    a.lea_r64_mem_bis('r11', 'r15', 'r10', 1)
    a.mov_r64_r64('rdi', 'r13')
    a.sub_r64_r64('rdi', 'r10')              # significant fractional digits
    a.test_r64_r64('rdi', 'rdi')
    a.jcc('e', 'linux_gcvt_fixed_pad')
    a.mark('linux_gcvt_fixed_frac')
    a.mov_r8_membase_disp('al', 'r11', 0)
    a.mov_membase_disp_r8('rsi', 0, 'al')
    a.inc_r64('r11')
    a.inc_r64('rsi')
    a.dec_r64('rdi')
    a.jcc('ne', 'linux_gcvt_fixed_frac')
    a.mark('linux_gcvt_fixed_pad')
    a.mov_r64_r64('rdi', 'rbx')
    a.add_r64_r64('rdi', 'r10')
    a.sub_r64_r64('rdi', 'r13')              # zero padding up to precision
    a.test_r64_r64('rdi', 'rdi')
    a.jcc('e', 'linux_gcvt_fixed_trim')
    a.mark('linux_gcvt_fixed_pad_loop')
    a.mov_membase_disp_imm8('rsi', 0, 48)
    a.inc_r64('rsi')
    a.dec_r64('rdi')
    a.jcc('ne', 'linux_gcvt_fixed_pad_loop')
    # Trailing zeroes disappear, but the dot itself stays ("1.", "0.").
    a.mark('linux_gcvt_fixed_trim')
    a.mov_r64_r64('r11', 'rsi')
    a.dec_r64('r11')
    a.mark('linux_gcvt_fixed_trim_loop')
    a.movzx_r32_membase_disp('eax', 'r11', 0)
    a.cmp_r32_imm('eax', 48)                 # '0'
    a.jcc('ne', 'linux_gcvt_fixed_trim_done')
    a.dec_r64('r11')
    a.jmp('linux_gcvt_fixed_trim_loop')
    a.mark('linux_gcvt_fixed_trim_done')
    a.inc_r64('r11')
    a.mov_r64_r64('rsi', 'r11')
    a.jmp('linux_gcvt_done')

    a.mark('linux_gcvt_exponential')
    # Trim the zero tail in the digit string first; the output buffer still
    # holds the probe text and must not be scanned for zeroes.
    a.mov_r32_imm32('ebx', 14)
    a.mark('linux_gcvt_exp_trim')
    a.lea_r64_mem_bis('r11', 'r15', 'rbx', 1)
    a.movzx_r32_membase_disp('eax', 'r11', 0)
    a.cmp_r32_imm('eax', 48)                 # '0'
    a.jcc('ne', 'linux_gcvt_exp_trim_done')
    a.dec_r32('ebx')
    a.jcc('ns', 'linux_gcvt_exp_trim')
    a.mark('linux_gcvt_exp_trim_done')
    a.mov_r8_membase_disp('al', 'r15', 0)
    a.mov_membase_disp_r8('rsi', 0, 'al')
    a.inc_r64('rsi')
    a.mov_membase_disp_imm8('rsi', 0, 46)     # '.'
    a.inc_r64('rsi')
    a.mov_r64_r64('rdi', 'rbx')
    a.test_r64_r64('rdi', 'rdi')
    a.jcc('e', 'linux_gcvt_exp_digits_done')
    a.lea_r64_membase_disp('r11', 'r15', 1)
    a.mark('linux_gcvt_exp_copy')
    a.mov_r8_membase_disp('al', 'r11', 0)
    a.mov_membase_disp_r8('rsi', 0, 'al')
    a.inc_r64('r11')
    a.inc_r64('rsi')
    a.dec_r64('rdi')
    a.jcc('ne', 'linux_gcvt_exp_copy')
    a.mark('linux_gcvt_exp_digits_done')
    a.mov_r64_r64('r10', 'r14')
    a.add_r64_r64('r10', 'r8')
    a.dec_r64('r10')                         # exponent
    a.mov_membase_disp_imm8('rsi', 0, 101)    # 'e'
    a.inc_r64('rsi')
    a.test_r64_r64('r10', 'r10')
    a.jcc('ns', 'linux_gcvt_exp_signed')
    a.mov_membase_disp_imm8('rsi', 0, 45)     # '-'
    a.inc_r64('rsi')
    a.neg_r64('r10')
    a.jmp('linux_gcvt_exp_sign_done')
    a.mark('linux_gcvt_exp_signed')
    a.mov_membase_disp_imm8('rsi', 0, 43)     # '+'
    a.inc_r64('rsi')
    a.mark('linux_gcvt_exp_sign_done')
    a.mov_r64_r64('rax', 'r10')
    a.cqo()
    a.mov_r32_imm32('ebx', 100)
    a.div_r64('rbx')
    a.add_r32_imm('eax', 48)
    a.mov_membase_disp_r8('rsi', 0, 'al')
    a.inc_r64('rsi')
    a.mov_r64_r64('rax', 'rdx')
    a.cqo()
    a.mov_r32_imm32('ebx', 10)
    a.div_r64('rbx')
    a.add_r32_imm('eax', 48)
    a.mov_membase_disp_r8('rsi', 0, 'al')
    a.inc_r64('rsi')
    a.add_r8_imm8('dl', 48)
    a.mov_membase_disp_r8('rsi', 0, 'dl')
    a.inc_r64('rsi')
    a.jmp('linux_gcvt_done')

    a.mark('linux_gcvt_special')
    a.mov_r64_r64('r11', 'rbx')
    a.shl_r64_imm8('r11', 12)
    a.shr_r64_imm8('r11', 12)                # mantissa bits
    a.test_r64_r64('r11', 'r11')
    a.jcc('ne', 'linux_gcvt_not_inf')
    a.mov_r64_imm64('rdx', 0x0000464E49232E31)  # "1.#INF"
    a.jmp('linux_gcvt_special_copy')
    a.mark('linux_gcvt_not_inf')
    # The x87 "real indefinite" keeps UCRT's historic "-1.#IND" spelling;
    # every other NaN is a quiet or signalling NaN with the value's sign.
    a.movq_r64_xmm('r10', 'xmm0')
    a.mov_r64_imm64('rax', 0xFFF8000000000000)
    a.cmp_r64_r64('r10', 'rax')
    a.jcc('e', 'linux_gcvt_indefinite')
    a.mov_r64_imm64('rdx', 0x004E414E53232E31)  # "1.#SNAN"
    a.mov_r64_r64('rax', 'r11')
    a.shr_r64_imm8('rax', 51)
    a.test_r64_imm32('rax', 1)
    a.jcc('e', 'linux_gcvt_special_copy')
    a.mov_r64_imm64('rdx', 0x004E414E51232E31)  # "1.#QNAN"
    a.jmp('linux_gcvt_special_copy')
    a.mark('linux_gcvt_indefinite')
    a.mov_r64_imm64('rdx', 0x00444E49232E312D)  # "-1.#IND"
    a.mov_r64_r64('rsi', 'r12')
    a.mov_membase_disp_r64('rsi', 0, 'rdx')
    a.jmp('linux_gcvt_return')
    a.mark('linux_gcvt_special_copy')
    a.mov_r64_r64('rsi', 'r12')
    a.movq_r64_xmm('r10', 'xmm0')
    a.test_r64_r64('r10', 'r10')
    a.jcc('ns', 'linux_gcvt_special_store')
    a.mov_membase_disp_imm8('rsi', 0, 45)     # '-'
    a.inc_r64('rsi')
    a.mark('linux_gcvt_special_store')
    a.mov_membase_disp_r64('rsi', 0, 'rdx')
    a.jmp('linux_gcvt_return')

    a.mark('linux_gcvt_done')
    a.mov_membase_disp_imm8('rsi', 0, 0)
    a.mark('linux_gcvt_return')
    a.mov_r64_r64('rax', 'r12')
    a.add_rsp_imm8(64)
    for reg in ('rdi', 'rsi', 'r15', 'r14', 'r13', 'r12', 'rbx'):
        a.pop_reg(reg)
    a.ret()

    # Harmless compatibility operations. Target-specific argv construction does
    # not call the Windows command-line functions.
    for name in ('SetConsoleOutputCP', 'FreeConsole', 'LocalFree'):
        _emit_bool_success(a, f'linux_{name}')
    for name in ('GetCommandLineW', 'CommandLineToArgvW',
                 'WriteConsoleW', 'MultiByteToWideChar',
                 'WideCharToMultiByte'):
        a.mark(f'linux_{name}')
        a.xor_r32_r32('eax', 'eax')
        a.ret()

    emit_extern_thunks(cg)

# Shared runtime-driver protocol.
emit_startup = emit_linux_startup
emit_runtime = emit_linux_runtime
dynamic_imports = linux_dynamic_imports
