"""Native Darwin synchronization for the shared background SATB collector.

Only the collector's events use these wrappers; ordinary Thread.Join handles
continue to use the pthread-backed thread wrapper. Event state is protected by
an actual pthread mutex/condition, including publication and spurious wakeups.
The worker and its three possible events live until process termination.
"""

IMPORTS = (
    'pthread_mutex_init', 'pthread_mutex_destroy', 'pthread_mutex_lock',
    'pthread_mutex_unlock', 'pthread_cond_init', 'pthread_cond_destroy',
    'pthread_cond_wait', 'pthread_cond_timedwait_relative_np',
    'pthread_cond_signal', 'pthread_cond_broadcast',
)
SPECS = tuple((name, ('ptr', 'ptr') if name.endswith('_init') else
               ('ptr', 'ptr', 'ptr') if name == 'pthread_cond_timedwait_relative_np' else
               ('ptr', 'ptr') if name == 'pthread_cond_wait' else ('ptr',), 'i32', False)
              for name in IMPORTS)
ALIASES = ('CreateEventW', 'SetEvent', 'ResetEvent', 'DarwinGCWait',
           'QueryPerformanceCounter', 'QueryPerformanceFrequency')


def emit_runtime(cg):
    if not cg.heap_config.get('gc_concurrent'):
        return
    for name in ALIASES:
        label = 'iat_' + name
        if label not in cg.data.labels:
            cg.data.pad_align(8)
            offset = len(cg.data.data)
            cg.data.add_u64(label, 0)
            cg.data.patches.append((offset, '__darwin_gc_' + name, 'abs64'))
    emit_operations(cg.asm)


def emit_operations(a):
    # pthread_mutex_t: 64 bytes; pthread_cond_t: 48 bytes on Darwin LP64.
    # Event layout: mutex[0:64], condition[64:112], signaled:u32@112,
    # manual_reset:u32@116. The zero-filled tail keeps allocations aligned.
    a.mark('__darwin_gc_CreateEventW')
    for reg in ('rdi', 'rsi', 'r12', 'r13', 'r14'):
        a.push_reg(reg)
    a.mov_r32_r32('r13d', 'edx')
    a.mov_r32_r32('r14d', 'r8d')
    a.mov_r32_imm32('edi', 1)
    a.mov_r32_imm32('esi', 128)
    a.call('__darwin_calloc')
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', '__darwin_gc_create_done')
    a.mov_r64_r64('r12', 'rax')
    a.mov_r64_r64('rdi', 'r12')
    a.xor_r32_r32('esi', 'esi')
    a.call('__darwin_pthread_mutex_init')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_create_free')
    a.lea_r64_membase_disp('rdi', 'r12', 64)
    a.call('__darwin_pthread_cond_init')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_create_destroy')
    a.mov_membase_disp_r32('r12', 112, 'r14d')
    a.mov_membase_disp_r32('r12', 116, 'r13d')
    a.mov_r64_r64('rax', 'r12')
    a.jmp('__darwin_gc_create_done')
    a.mark('__darwin_gc_create_destroy')
    a.mov_r64_r64('rdi', 'r12')
    a.call('__darwin_pthread_mutex_destroy')
    a.mark('__darwin_gc_create_free')
    a.mov_r64_r64('rdi', 'r12')
    a.call('__darwin_free')
    a.xor_r32_r32('eax', 'eax')
    a.mark('__darwin_gc_create_done')
    for reg in ('r14', 'r13', 'r12', 'rsi', 'rdi'):
        a.pop_reg(reg)
    a.ret()

    for operation in ('SetEvent', 'ResetEvent'):
        prefix = '__darwin_gc_' + operation
        a.mark(prefix)
        for reg in ('rdi', 'rsi', 'r12'):
            a.push_reg(reg)
        a.mov_r64_r64('r12', 'rcx')
        a.mov_r64_r64('rdi', 'r12')
        a.call('__darwin_pthread_mutex_lock')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', '__darwin_gc_fatal')
        a.mov_membase_disp_imm32('r12', 112, 1 if operation == 'SetEvent' else 0, qword=False)
        if operation == 'SetEvent':
            a.lea_r64_membase_disp('rdi', 'r12', 64)
            a.mov_r32_membase_disp('eax', 'r12', 116)
            a.test_r32_r32('eax', 'eax')
            a.jcc('e', prefix + '_auto')
            a.call('__darwin_pthread_cond_broadcast')
            a.jmp(prefix + '_unlock')
            a.mark(prefix + '_auto')
            a.call('__darwin_pthread_cond_signal')
            a.mark(prefix + '_unlock')
            a.test_r32_r32('eax', 'eax')
            a.jcc('ne', '__darwin_gc_fatal')
        a.mov_r64_r64('rdi', 'r12')
        a.call('__darwin_pthread_mutex_unlock')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', '__darwin_gc_fatal')
        a.mov_r32_imm32('eax', 1)
        for reg in ('r12', 'rsi', 'rdi'):
            a.pop_reg(reg)
        a.ret()

    # The private Win-shaped wait takes RCX=event, EDX=milliseconds. Keep an
    # absolute monotonic deadline so spurious wakes do not extend a finite wait.
    a.mark('__darwin_gc_DarwinGCWait')
    for reg in ('rdi', 'rsi', 'r12', 'r13', 'r14'):
        a.push_reg(reg)
    a.sub_rsp_imm8(0x20)
    a.mov_r64_r64('r12', 'rcx')
    a.mov_r32_r32('r13d', 'edx')
    a.mov_r64_r64('rdi', 'r12')
    a.call('__darwin_pthread_mutex_lock')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_fatal')
    a.cmp_r32_imm32('r13d', -1)
    a.jcc('e', '__darwin_gc_wait_loop')
    a.call('__darwin_gc_clock')
    a.mov_r64_r64('r14', 'rax')
    a.imul_r64_r64_imm('rax', 'r13', 1000000)
    a.add_r64_r64('r14', 'rax')
    a.mark('__darwin_gc_wait_loop')
    a.mov_r32_membase_disp('eax', 'r12', 112)
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_wait_signaled')
    a.cmp_r32_imm32('r13d', -1)
    a.jcc('e', '__darwin_gc_wait_forever')
    a.call('__darwin_gc_clock')
    a.cmp_r64_r64('rax', 'r14')
    a.jcc('ae', '__darwin_gc_wait_timeout')
    a.mov_r64_r64('rdx', 'r14')
    a.sub_r64_r64('rdx', 'rax')
    a.mov_r64_r64('rax', 'rdx')
    a.xor_r32_r32('edx', 'edx')
    a.mov_r32_imm32('ecx', 1000000000)
    a.div_r64('rcx')
    a.mov_membase_disp_r64('rsp', 0, 'rax')
    a.mov_membase_disp_r64('rsp', 8, 'rdx')
    a.lea_r64_membase_disp('rdi', 'r12', 64)
    a.mov_r64_r64('rsi', 'r12')
    a.lea_r64_membase_disp('rdx', 'rsp', 0)
    a.call('__darwin_pthread_cond_timedwait_relative_np')
    a.cmp_r32_imm32('eax', 60)  # Darwin ETIMEDOUT; predicate still wins the race.
    a.jcc('e', '__darwin_gc_wait_loop')
    a.jmp('__darwin_gc_wait_result')
    a.mark('__darwin_gc_wait_forever')
    a.lea_r64_membase_disp('rdi', 'r12', 64)
    a.mov_r64_r64('rsi', 'r12')
    a.call('__darwin_pthread_cond_wait')
    a.mark('__darwin_gc_wait_result')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_fatal')
    a.jmp('__darwin_gc_wait_loop')
    a.mark('__darwin_gc_wait_signaled')
    a.mov_r32_membase_disp('eax', 'r12', 116)
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_wait_success')
    a.mov_membase_disp_imm32('r12', 112, 0, qword=False)
    a.mark('__darwin_gc_wait_success')
    a.xor_r32_r32('r13d', 'r13d')
    a.jmp('__darwin_gc_wait_unlock')
    a.mark('__darwin_gc_wait_timeout')
    a.mov_r32_imm32('r13d', 258)
    a.mark('__darwin_gc_wait_unlock')
    a.mov_r64_r64('rdi', 'r12')
    a.call('__darwin_pthread_mutex_unlock')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_fatal')
    a.mov_r32_r32('eax', 'r13d')
    a.add_rsp_imm8(0x20)
    for reg in ('r14', 'r13', 'r12', 'rsi', 'rdi'):
        a.pop_reg(reg)
    a.ret()

    a.mark('__darwin_gc_QueryPerformanceCounter')
    a.push_reg('rcx')
    a.call('__darwin_gc_clock')
    a.pop_reg('rcx')
    a.mov_membase_disp_r64('rcx', 0, 'rax')
    a.mov_r32_imm32('eax', 1)
    a.ret()
    a.mark('__darwin_gc_QueryPerformanceFrequency')
    a.mov_r64_imm64('rax', 1000000000)
    a.mov_membase_disp_r64('rcx', 0, 'rax')
    a.mov_r32_imm32('eax', 1)
    a.ret()
    a.mark('__darwin_gc_clock')
    for reg in ('rdi', 'rsi', 'r10'):
        a.push_reg(reg)
    a.sub_rsp_imm8(16)
    a.mov_r32_imm32('edi', 6)  # CLOCK_MONOTONIC
    a.lea_r64_membase_disp('rsi', 'rsp', 0)
    a.call('__darwin_clock_gettime')
    a.test_r32_r32('eax', 'eax')
    a.jcc('ne', '__darwin_gc_fatal')
    a.mov_r64_membase_disp('rax', 'rsp', 0)
    a.imul_r64_r64_imm('rax', 'rax', 1000000000)
    a.mov_r64_membase_disp('r10', 'rsp', 8)
    a.add_r64_r64('rax', 'r10')
    a.add_rsp_imm8(16)
    for reg in ('r10', 'rsi', 'rdi'):
        a.pop_reg(reg)
    a.ret()
    # A broken OS synchronization primitive cannot safely allow reclamation.
    a.mark('__darwin_gc_fatal')
    a.mov_r32_imm32('edi', 127)
    a.call('__darwin_exit')
    a.jmp('__darwin_gc_fatal')
