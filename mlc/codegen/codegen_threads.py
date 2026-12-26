"""Native Win64 threads, synchronization and shared-heap GC coordination."""

from __future__ import annotations

from ..constants import ERROR_STRUCT_ID, OBJ_STRUCT, OBJ_THREAD, TAG_PTR
from ..tools import enc_bool, enc_void


# Every OS thread has a small native context. Managed objects themselves live
# in the process-wide GC heap; tagged references stored here are published GC
# roots for the entry argument, logical id, result and temporary values.
THREAD_TYPE = 0
THREAD_STATUS = 4
THREAD_HANDLE = 8
THREAD_ID = 16
THREAD_CODE = 24
THREAD_STOP = 32
THREAD_RESULT = 40
THREAD_ROOTS = 48
THREAD_TMP0 = 56
THREAD_NEXT = 120
THREAD_GC_STATE = 128
# Cursor for the four allocation-handoff root slots at THREAD_TMP0+32.  These
# roots bridge the few instructions between allocator return and publication
# in a normal stack/global/object root.
THREAD_HANDOFF_CURSOR = 136
THREAD_ALLOC_CURSOR = THREAD_HANDOFF_CURSOR  # compatibility alias
THREAD_ARG = 144
THREAD_LOGICAL_ID = 152
THREAD_ARITY = 160
THREAD_HEAP_BYPASS_DEPTH = 168
# Thread-local allocation buffers are ranges carved from the process-wide GC
# heap.  The cursor always names either the current free-tail header or END.
THREAD_TLAB_START = 176
THREAD_TLAB_CURSOR = 184
THREAD_TLAB_END = 192
# Active Join() calls hold a reference while they use THREAD_HANDLE. Close()
# removes the handle first, then waits for this count before releasing it.
THREAD_HANDLE_USERS = 200
THREAD_CONTEXT_SIZE = 208
# Optional per-context count of actual recursive heap-monitor acquisitions.
THREAD_HEAP_LOCK_DEPTH = 208
THREAD_HEAP_PROFILE_KIND = 216

THREAD_CREATED = 0
THREAD_RUNNING = 1
THREAD_STOP_REQUESTED = 2
THREAD_COMPLETED = 3
THREAD_STOPPED = 4
THREAD_FAILED = 5
# Private publication/configuration states. Public Status() maps these to the
# closest stable lifecycle state and they never escape as new API strings.
THREAD_STARTING = 6
THREAD_CONFIGURING = 7

GC_THREAD_RUNNING = 0
GC_THREAD_PARKED = 1
GC_THREAD_NATIVE = 2
GC_THREAD_INACTIVE = 3
GC_THREAD_COLLECTOR = 4


class CodegenThreads:
    """Runtime emitters shared by Thread(...), thread methods and synchronization."""

    def _concurrent_context_extra(self):
        """Default contexts retain their original binary layout."""
        if self.heap_config.get('gc_lock_profile'):
            return 16
        return 8 if self.heap_config.get('gc_concurrent') else 0

    def ensure_thread_data(self) -> None:
        """Materialize global monitors, main context and GC counters once."""

        d = self.data
        if 'sync_monitor' not in d.labels:
            d.pad_align(8)
            # sizeof(CRITICAL_SECTION) == 40 on Win64.
            d.add_bytes('sync_monitor', b'\x00' * 40)
        if 'heap_monitor' not in d.labels:
            d.pad_align(8)
            d.add_bytes('heap_monitor', b'\x00' * 40)
        if 'gc_coord_monitor' not in d.labels:
            d.pad_align(8)
            d.add_bytes('gc_coord_monitor', b'\x00' * 40)
        if 'main_thread_context' not in d.labels:
            d.pad_align(8)
            d.add_bytes('main_thread_context', b'\x00' * (THREAD_CONTEXT_SIZE + self._concurrent_context_extra()))
        if 'thread_contexts_head' not in d.labels:
            d.add_u64('thread_contexts_head', 0)
        if 'gc_requested' not in d.labels:
            d.add_u64('gc_requested', 0)
        if 'managed_thread_count' not in d.labels:
            d.add_u64('managed_thread_count', 1)

    def emit_sync_init(self) -> None:
        """Initialize the main thread context and process-wide monitors."""

        self.ensure_thread_data()
        a = self.asm
        # The main thread participates in the same per-thread root protocol as
        # workers. gs:[0x28] therefore always points at a valid context while
        # MiniLang managed code is running.
        a.lea_rax_rip('main_thread_context')
        a.mov_gs_qword_28_rax()
        a.mov_membase_disp_imm32('rax', THREAD_TYPE, 0, qword=False)
        self.emit_gc_write_barrier('rax', THREAD_RESULT)
        a.mov_membase_disp_imm32('rax', THREAD_RESULT, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_ROOTS, 0, qword=True)
        for i in range(8):
            a.mov_membase_disp_imm32('rax', THREAD_TMP0 + i * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_NEXT, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_GC_STATE, GC_THREAD_RUNNING, qword=False)
        a.mov_membase_disp_imm32('rax', THREAD_HANDOFF_CURSOR, 0, qword=False)
        self.emit_gc_write_barrier('rax', THREAD_ARG)
        a.mov_membase_disp_imm32('rax', THREAD_ARG, enc_void(), qword=True)
        self.emit_gc_write_barrier('rax', THREAD_LOGICAL_ID)
        a.mov_membase_disp_imm32('rax', THREAD_LOGICAL_ID, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_ARITY, 0, qword=False)
        a.mov_membase_disp_imm32('rax', THREAD_HEAP_BYPASS_DEPTH, 0, qword=False)
        if self.heap_config.get('gc_concurrent'):
            a.mov_membase_disp_imm32('rax', THREAD_HEAP_LOCK_DEPTH, 0, qword=False)
        if self.heap_config.get('gc_lock_profile'):
            a.mov_membase_disp_imm32('rax', THREAD_HEAP_PROFILE_KIND, 0, qword=False)
        a.mov_membase_disp_imm32('rax', THREAD_TLAB_START, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TLAB_CURSOR, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TLAB_END, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_HANDLE_USERS, 0, qword=False)
        a.mov_rip_qword_rax('thread_contexts_head')
        a.xor_r32_r32('eax', 'eax')
        a.mov_rip_qword_rax('gc_requested')
        a.mov_rax_imm64(2 if self.heap_config.get('gc_concurrent') else 1)
        a.mov_rip_qword_rax('managed_thread_count')
        for monitor in ('sync_monitor', 'heap_monitor', 'gc_coord_monitor'):
            a.lea_rax_rip(monitor)
            a.mov_r64_r64('rcx', 'rax')
            a.mov_rax_rip_qword('iat_InitializeCriticalSection')
            a.call_rax()
        if self._uses_win_host_tls():
            imports = self.imports.setdefault('kernel32.dll', [])
            for symbol in ('TlsAlloc', 'TlsSetValue', 'TlsGetValue'):
                if symbol not in imports:
                    imports.append(symbol)
            a.call_rip_qword('iat_TlsAlloc')
            a.mov_rip_qword_rax('host_callback_tls_index')
            a.mov_rax_rip_qword('host_callback_tls_index')
            a.mov_r32_r32('ecx', 'eax')
            a.lea_r64_rip('rdx', 'main_thread_context')
            a.call_rip_qword('iat_TlsSetValue')
        if self.heap_config.get('gc_lock_profile'):
            self.ensure_gc_data()
            a.lea_r64_rip('rcx', 'gc_lock_profile_frequency')
            a.mov_rax_rip_qword('iat_QueryPerformanceFrequency')
            a.call_rax()

    def _uses_win_host_tls(self) -> bool:
        return (self.target == 'windows-x64' and self.native_threads_possible
                and not self.heap_config.get('library_mode'))

    def emit_win_host_callback_enter(self, frame, failed, running) -> None:
        """Find this runtime's context even while a DLL owns the GS slot."""
        self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
        a = self.asm
        a.mov_rax_gs_qword_28()
        a.mov_membase_disp_r64('rsp', frame, 'rax')
        a.mov_rax_rip_qword('host_callback_tls_index')
        a.mov_r32_r32('ecx', 'eax')
        a.call_rip_qword('iat_TlsGetValue')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', failed)
        a.mov_gs_qword_28_rax()
        a.mov_r32_membase_disp('r11d', 'rax', THREAD_GC_STATE)
        a.mov_membase_disp_r32('rsp', frame + 8, 'r11d')
        a.cmp_r32_imm('r11d', GC_THREAD_NATIVE)
        a.jcc('ne', running)
        a.call('fn_gc_native_leave')
        a.mark(running)

    def emit_win_host_callback_leave(self, frame, restored) -> None:
        a = self.asm
        a.mov_membase_disp_r64('rsp', frame + 16, 'rax')
        a.mov_r32_membase_disp('eax', 'rsp', frame + 8)
        a.cmp_r32_imm('eax', GC_THREAD_NATIVE)
        a.jcc('ne', restored)
        a.call('fn_gc_native_enter')
        a.mark(restored)
        a.mov_r64_membase_disp('rax', 'rsp', frame)
        a.mov_gs_qword_28_rax()
        a.mov_r64_membase_disp('rax', 'rsp', frame + 16)

    def emit_gc_safepoint_poll(self) -> None:
        """Emit a cheap conditional call to the cooperative GC slow path."""

        """Emit a cheap cooperative GC poll at a compiler-known safe boundary."""
        if not bool(getattr(self, 'native_threads_possible', True)):
            return
        self.used_helpers.add('fn_gc_safepoint')
        a = self.asm
        done = f'gc_poll_done_{self.new_label_id()}'
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', done)
        self.emit_gc_release_handoffs()
        a.call('fn_gc_safepoint')
        a.mark(done)

    def emit_thread_cancellation_poll(self) -> None:
        """Cooperatively stop workers at function and loop boundaries."""
        if not bool(getattr(self, 'native_threads_possible', True)):
            return
        if not bool(getattr(self, 'in_function', False)) or not getattr(self, 'func_ret_label', None):
            return
        a = self.asm
        lid = self.new_label_id()
        done = f'thread_cancel_done_{lid}'
        a.mov_r11_gs_qword_28()
        a.test_r64_r64('r11', 'r11')
        a.jcc('e', done)
        a.mov_r32_membase_disp('r10d', 'r11', THREAD_TYPE)
        a.cmp_r32_imm('r10d', OBJ_THREAD)
        a.jcc('ne', done)
        a.mov_r32_membase_disp('r10d', 'r11', THREAD_STATUS)
        a.cmp_r32_imm('r10d', THREAD_STOP_REQUESTED)
        a.jcc('ne', done)
        a.mov_rax_imm64(enc_void())
        a.jmp(self.func_ret_label)
        a.mark(done)

    def _emit_managed_thread_count_delta(self, delta: int) -> None:
        """Atomically add +/-1 to the active managed-thread count."""
        a = self.asm
        lid = self.new_label_id()
        retry = f'managed_thread_count_retry_{lid}'
        a.lea_r11_rip('managed_thread_count')
        a.mark(retry)
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.mov_r32_r32('edx', 'eax')
        if int(delta) >= 0:
            a.inc_r32('edx')
        else:
            a.dec_r32('edx')
        a.lock_cmpxchg_membase_disp_r32('r11', 0, 'edx')
        a.jcc('ne', retry)

    def emit_gc_safepoint_function(self) -> None:
        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_gc_safepoint')
        a.sub_rsp_imm8(0x28)
        lid = self.new_label_id()
        l_done = f'gcsafe_done_{lid}'
        l_wait = f'gcsafe_wait_{lid}'
        l_recheck = f'gcsafe_recheck_{lid}'
        l_park = f'gcsafe_park_{lid}'
        l_resume = f'gcsafe_resume_{lid}'
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_done)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_resume)
        a.mark(l_park)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_PARKED, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mark(l_wait)
        a.xor_r32_r32('ecx', 'ecx')
        a.mov_rax_rip_qword('iat_Sleep')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', l_wait)
        a.mark(l_recheck)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        # A new collection may begin after this thread observed the previous
        # request clear. Republish PARKED while holding the coordination lock;
        # otherwise the new collector waits on a RUNNING thread that is itself
        # waiting for gc_requested to clear.
        a.jcc('ne', l_park)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_RUNNING, qword=False)
        a.mark(l_resume)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        # Do not enter the unlocked wait loop while still published RUNNING.
        # Reacquire the monitor first so l_park can make the transition atomic
        # with respect to the collector's context scan.
        a.jcc('ne', l_recheck)
        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_gc_native_enter_function(self) -> None:
        """Emit the transition that marks a worker outside managed code."""

        self.used_helpers.add('fn_gc_safepoint')
        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_gc_native_enter')
        a.sub_rsp_imm8(0x28)
        lid = self.new_label_id()
        l_retry = f'gcnative_enter_retry_{lid}'
        l_ready = f'gcnative_enter_ready_{lid}'
        a.mark(l_retry)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_ready)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.call('fn_gc_safepoint')
        a.jmp(l_retry)
        a.mark(l_ready)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_NATIVE, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_gc_native_leave_function(self) -> None:
        """Emit re-entry into managed code, parking first when required."""

        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_gc_native_leave')
        # Preserve both legal Win64 return registers across coordination calls.
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')
        a.movsd_membase_disp_xmm('rsp', 0x28, 'xmm0')
        lid = self.new_label_id()
        l_wait = f'gcnative_leave_wait_{lid}'
        l_lock = f'gcnative_leave_lock_{lid}'
        l_running = f'gcnative_leave_running_{lid}'
        a.mark(l_lock)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_running)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_PARKED, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mark(l_wait)
        a.xor_r32_r32('ecx', 'ecx')
        a.mov_rax_rip_qword('iat_Sleep')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', l_wait)
        a.jmp(l_lock)
        a.mark(l_running)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_RUNNING, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mov_r64_membase_disp('rax', 'rsp', 0x20)
        a.movsd_xmm_membase_disp('xmm0', 'rsp', 0x28)
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_gc_managed_exit_function(self) -> None:
        """Emit removal of a terminating worker from GC participation."""

        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_gc_managed_exit')
        a.sub_rsp_imm8(0x28)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_r11_gs_qword_28()
        # No runtime helper is constructing values after the entry returns.
        # Keep the published result, but retire scratch/handoff roots at exit.
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 0 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 1 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 2 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 3 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 4 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 5 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 6 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TMP0 + 7 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_INACTIVE, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_heap_enter_function(self) -> None:
        """Emit re-entrant serialization for shared-heap mutation."""

        self.used_helpers.update({'fn_gc_safepoint', 'fn_gc_native_enter'})
        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_heap_enter')
        lid_fast = self.new_label_id()
        l_locked = f'heap_enter_locked_{lid_fast}'
        # A single active managed thread cannot race heap metadata. Remember
        # the bypass in TLS so fn_heap_leave remains correct if another worker
        # terminates while a genuinely locked outer operation is still active.
        if self.heap_config.get('darwin_callbacks'):
            # Foreign pthreads may enter at any instant. They cannot race the
            # single-thread lock bypass used by a closed managed-only program.
            a.jmp(l_locked)
        a.mov_rax_rip_qword('managed_thread_count')
        a.cmp_r64_imm('rax', 1)
        a.jcc('a', l_locked)
        a.mov_r11_gs_qword_28()
        a.mov_r32_membase_disp('r10d', 'r11', THREAD_HEAP_BYPASS_DEPTH)
        a.inc_r32('r10d')
        a.mov_membase_disp_r32('r11', THREAD_HEAP_BYPASS_DEPTH, 'r10d')
        a.ret()
        a.mark(l_locked)
        a.sub_rsp_imm8(0x28)
        lid = self.new_label_id()
        l_retry = f'heap_enter_retry_{lid}'
        l_owned = f'heap_enter_owned_{lid}'
        a.mark(l_retry)
        a.call('fn_gc_safepoint')
        a.call('fn_gc_native_enter')
        if self.heap_config.get('gc_lock_profile'):
            self.used_helpers.update(('fn_gc_lock_profile_clock', 'fn_gc_lock_profile_record'))
            l_clock = f'heap_enter_profile_clock_{lid}'
            l_enter = f'heap_enter_profile_enter_{lid}'
            a.mov_r11_gs_qword_28()
            a.lea_r64_rip('r10', 'main_thread_context')
            a.cmp_r64_r64('r11', 'r10')
            a.jcc('ne', l_clock)
            a.mov_r32_membase_disp('r10d', 'r11', THREAD_HEAP_PROFILE_KIND)
            a.test_r32_r32('r10d', 'r10d')
            a.jcc('e', l_clock)
            a.call('fn_gc_lock_profile_clock')
            a.mov_membase_disp_r64('rsp', 0x20, 'rax')
            a.jmp(l_enter)
            a.mark(l_clock)
            a.mov_membase_disp_imm32('rsp', 0x20, 0, qword=True)
            a.mark(l_enter)
        a.lea_rax_rip('heap_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        if self.heap_config.get('gc_lock_profile'):
            l_record_done = f'heap_enter_profile_done_{lid}'
            a.mov_r64_membase_disp('rax', 'rsp', 0x20)
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', l_record_done)
            a.call('fn_gc_lock_profile_clock')
            a.mov_r64_r64('r8', 'rax')
            a.mov_r64_membase_disp('rax', 'rsp', 0x20)
            a.cmp_r64_r64('r8', 'rax')
            a.jcc('b', l_record_done)
            a.mov_r64_r64('rdx', 'r8')
            a.sub_r64_r64('rdx', 'rax')
            a.mov_r11_gs_qword_28()
            a.mov_r32_membase_disp('ecx', 'r11', THREAD_HEAP_PROFILE_KIND)
            a.dec_r64('rcx')
            a.call('fn_gc_lock_profile_record')
            a.mark(l_record_done)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('gc_requested')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_owned)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.lea_rax_rip('heap_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.call('fn_gc_safepoint')
        a.jmp(l_retry)
        a.mark(l_owned)
        a.mov_r11_gs_qword_28()
        if self.heap_config.get('gc_concurrent'):
            a.mov_r32_membase_disp('r10d', 'r11', THREAD_HEAP_LOCK_DEPTH)
            a.inc_r32('r10d')
            a.mov_membase_disp_r32('r11', THREAD_HEAP_LOCK_DEPTH, 'r10d')
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_RUNNING, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_heap_leave_function(self) -> None:
        """Emit release of the heap monitor at outermost nesting depth."""

        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_heap_leave')
        lid = self.new_label_id()
        l_locked = f'heap_leave_locked_{lid}'
        a.mov_r11_gs_qword_28()
        a.mov_r32_membase_disp('r10d', 'r11', THREAD_HEAP_BYPASS_DEPTH)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_locked)
        a.dec_r32('r10d')
        a.mov_membase_disp_r32('r11', THREAD_HEAP_BYPASS_DEPTH, 'r10d')
        a.ret()
        a.mark(l_locked)
        if self.heap_config.get('gc_concurrent'):
            a.mov_r32_membase_disp('r10d', 'r11', THREAD_HEAP_LOCK_DEPTH)
            a.dec_r32('r10d')
            a.mov_membase_disp_r32('r11', THREAD_HEAP_LOCK_DEPTH, 'r10d')
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')
        a.movsd_membase_disp_xmm('rsp', 0x28, 'xmm0')
        a.lea_rax_rip('heap_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mov_r64_membase_disp('rax', 'rsp', 0x20)
        a.movsd_xmm_membase_disp('xmm0', 'rsp', 0x28)
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_gc_world_stop_function(self) -> None:
        """Emit the collector path that parks every other managed worker."""

        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_gc_world_stop')
        a.sub_rsp_imm8(0x38)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_r64('rsp', 0x30, 'r11')
        lid = self.new_label_id()
        l_wait = f'gcworld_wait_{lid}'
        l_scan = f'gcworld_scan_{lid}'
        l_next = f'gcworld_next_{lid}'
        l_not_ready = f'gcworld_not_ready_{lid}'
        l_ready = f'gcworld_ready_{lid}'
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_COLLECTOR, qword=False)
        a.mov_rax_imm64(1)
        a.mov_rip_qword_rax('gc_requested')
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mark(l_wait)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('thread_contexts_head')
        a.mov_r64_r64('r11', 'rax')
        a.mark(l_scan)
        a.test_r64_r64('r11', 'r11')
        a.jcc('e', l_ready)
        a.mov_r64_membase_disp('r10', 'rsp', 0x30)
        a.cmp_r64_r64('r11', 'r10')
        a.jcc('e', l_next)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_GC_STATE)
        a.cmp_r32_imm('eax', GC_THREAD_RUNNING)
        a.jcc('e', l_not_ready)
        a.mark(l_next)
        a.mov_r64_membase_disp('r11', 'r11', THREAD_NEXT)
        a.jmp(l_scan)
        a.mark(l_not_ready)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.xor_r32_r32('ecx', 'ecx')
        a.mov_rax_rip_qword('iat_Sleep')
        a.call_rax()
        a.jmp(l_wait)
        a.mark(l_ready)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_gc_world_resume_function(self) -> None:
        """Emit clearing of the GC request so parked workers can resume."""

        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_gc_world_resume')
        a.sub_rsp_imm8(0x28)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.xor_r32_r32('eax', 'eax')
        a.mov_rip_qword_rax('gc_requested')
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', THREAD_GC_STATE, GC_THREAD_RUNNING, qword=False)
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_sync_enter_function(self) -> None:
        """Emit entry into the monitor used by synchronized constructs."""

        self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_sync_enter')
        a.sub_rsp_imm8(0x28)
        a.call('fn_gc_native_enter')
        a.lea_rax_rip('sync_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        # A thread may have blocked on the user monitor. Do not execute managed
        # code until a concurrently active collection has resumed the world.
        a.call('fn_gc_native_leave')
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_sync_leave_function(self) -> None:
        """Emit exit from the monitor used by synchronized constructs."""

        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_sync_leave')
        # Preserve the MiniLang expression result in RAX across the WinAPI call.
        a.push_reg('rax')
        a.sub_rsp_imm8(0x20)
        a.lea_rax_rip('sync_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.add_rsp_imm8(0x20)
        a.pop_reg('rax')
        a.ret()

    def emit_thread_new_function(self) -> None:
        """Allocate a GC-owned Thread; the context registry is weak."""
        self.used_helpers.add('fn_alloc')
        self.ensure_thread_data()
        a = self.asm
        a.mark('fn_thread_new')
        a.sub_rsp_imm8(0x78)
        a.mov_membase_disp_r64('rsp', 0x38, 'rcx')
        a.mov_membase_disp_r64('rsp', 0x40, 'rdx')
        a.mov_membase_disp_r64('rsp', 0x48, 'r8')
        # Protect the logical id across managed allocation, including when the
        # constructor is nested in an expression with no named local.
        self.emit_gc_push_root_frame(0x50, 0x48, 0x50)
        a.mov_r32_imm32('ecx', THREAD_CONTEXT_SIZE + self._concurrent_context_extra())
        a.call('fn_alloc')
        a.mov_membase_disp_r64('rsp', 0x30, 'rax')
        # Managed storage may be recycled. Initialize every native field rather
        # than relying on the zero-filled pages of the old permanent arenas.
        a.mov_membase_disp_imm32('rax', THREAD_TYPE, OBJ_THREAD, qword=False)
        a.mov_membase_disp_imm32('rax', THREAD_STATUS, THREAD_CREATED, qword=False)
        a.mov_membase_disp_imm32('rax', THREAD_HANDLE, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_ID, 0, qword=True)
        a.mov_r64_membase_disp('r11', 'rsp', 0x38)
        self.emit_gc_write_barrier('rax', THREAD_CODE)
        a.mov_membase_disp_r64('rax', THREAD_CODE, 'r11')
        a.mov_membase_disp_imm32('rax', THREAD_STOP, 0, qword=True)
        self.emit_gc_write_barrier('rax', THREAD_RESULT)
        a.mov_membase_disp_imm32('rax', THREAD_RESULT, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_ROOTS, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 0 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 1 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 2 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 3 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 4 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 5 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 6 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TMP0 + 7 * 8, enc_void(), qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_GC_STATE, GC_THREAD_INACTIVE, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_HANDOFF_CURSOR, 0, qword=True)
        self.emit_gc_write_barrier('rax', THREAD_ARG)
        a.mov_membase_disp_imm32('rax', THREAD_ARG, enc_void(), qword=True)
        a.mov_r64_membase_disp('r11', 'rsp', 0x48)
        self.emit_gc_write_barrier('rax', THREAD_LOGICAL_ID)
        a.mov_membase_disp_r64('rax', THREAD_LOGICAL_ID, 'r11')
        a.mov_r64_membase_disp('r11', 'rsp', 0x40)
        a.mov_membase_disp_r64('rax', THREAD_ARITY, 'r11')
        a.mov_membase_disp_imm32('rax', THREAD_HEAP_BYPASS_DEPTH, 0, qword=True)
        if self.heap_config.get('gc_concurrent'):
            a.mov_membase_disp_imm32('rax', THREAD_HEAP_LOCK_DEPTH, 0, qword=False)
        a.mov_membase_disp_imm32('rax', THREAD_TLAB_START, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TLAB_CURSOR, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_TLAB_END, 0, qword=True)
        a.mov_membase_disp_imm32('rax', THREAD_HANDLE_USERS, 0, qword=True)
        # NEXT is a weak registry link, never a managed ownership edge. GC
        # prunes unreachable inactive contexts before recycling their blocks.
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_EnterCriticalSection')
        a.call_rax()
        a.mov_rax_rip_qword('thread_contexts_head')
        a.mov_r64_membase_disp('r11', 'rsp', 0x30)
        a.mov_membase_disp_r64('r11', THREAD_NEXT, 'rax')
        a.mov_r64_r64('rax', 'r11')
        a.mov_rip_qword_rax('thread_contexts_head')
        a.lea_rax_rip('gc_coord_monitor')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_LeaveCriticalSection')
        a.call_rax()
        a.mov_r64_membase_disp('rax', 'rsp', 0x30)
        self.emit_gc_pop_root_frame(0x50)
        a.add_rsp_imm8(0x78)
        a.ret()

    def emit_thread_start_function(self) -> None:
        """RCX=context, RDX=tagged argument, R8D=argument count; returns bool."""
        self.used_helpers.add('fn_thread_entry')
        a = self.asm
        a.mark('fn_thread_start')
        a.sub_rsp_imm8(0x58)
        a.mov_membase_disp_r64('rsp', 0x30, 'rcx')
        lid = self.new_label_id()
        l_not_created = f'thstart_not_created_{lid}'
        l_wrong_arity = f'thstart_wrong_arity_{lid}'
        l_create_fail = f'thstart_create_fail_{lid}'
        l_claim = f'thstart_claim_{lid}'
        l_claimed = f'thstart_claimed_{lid}'
        l_done = f'thstart_done_{lid}'
        a.mov_r32_membase_disp('eax', 'rcx', THREAD_ARITY)
        a.cmp_r32_r32('eax', 'r8d')
        a.jcc('ne', l_wrong_arity)
        # Claim the one-shot object with a private state. The public API treats
        # STARTING as alive, so Stop() may replace it with a pending stop request.
        a.mark(l_claim)
        a.mov_r32_imm32('eax', THREAD_CREATED)
        a.mov_r32_imm32('r11d', THREAD_STARTING)
        a.lock_cmpxchg_membase_disp_r32('rcx', THREAD_STATUS, 'r11d')
        a.cmp_r32_imm('eax', THREAD_CREATED)
        a.jcc('e', l_claimed)
        # SetLogicalId() holds CONFIGURING for only its value store. Waiting
        # here gives a concurrent Start deterministic, race-free semantics.
        a.cmp_r32_imm('eax', THREAD_CONFIGURING)
        a.jcc('ne', l_not_created)
        a.emit(b'\xF3\x90')  # PAUSE
        a.jmp(l_claim)
        a.mark(l_claimed)
        a.mov_membase_disp_imm32('rcx', THREAD_STOP, 0, qword=False)
        self.emit_gc_write_barrier('rcx', THREAD_ARG)
        a.mov_membase_disp_r64('rcx', THREAD_ARG, 'rdx')
        # Count the worker before CreateThread can enter managed execution.
        self._emit_managed_thread_count_delta(1)
        a.xor_r32_r32('eax', 'eax')
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')  # creation flags
        a.lea_r64_membase_disp('rax', 'rsp', 0x40)  # thread id destination
        a.mov_membase_disp_r64('rsp', 0x28, 'rax')
        a.xor_r32_r32('ecx', 'ecx')
        a.xor_r32_r32('edx', 'edx')
        a.lea_r8_rip('fn_thread_entry')
        a.mov_r64_membase_disp('r9', 'rsp', 0x30)
        a.mov_rax_rip_qword('iat_CreateThread')
        a.call_rax()
        a.mov_r64_membase_disp('r11', 'rsp', 0x30)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_create_fail)
        a.mov_membase_disp_r64('r11', THREAD_HANDLE, 'rax')
        a.mov_r32_membase_disp('eax', 'rsp', 0x40)
        a.mov_membase_disp_r32('r11', THREAD_ID, 'eax')
        # Publish Running only if Stop() did not already replace STARTING.
        a.mov_r32_imm32('eax', THREAD_STARTING)
        a.mov_r32_imm32('edx', THREAD_RUNNING)
        a.lock_cmpxchg_membase_disp_r32('r11', THREAD_STATUS, 'edx')
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)
        a.mark(l_create_fail)
        a.mov_r64_membase_disp('r11', 'rsp', 0x30)
        a.mov_membase_disp_imm32('r11', THREAD_STATUS, THREAD_FAILED, qword=False)
        self.emit_gc_write_barrier('r11', THREAD_ARG)
        a.mov_membase_disp_imm32('r11', THREAD_ARG, enc_void(), qword=True)
        self._emit_managed_thread_count_delta(-1)
        a.mark(l_wrong_arity)
        a.mark(l_not_created)
        a.mov_rax_imm64(enc_bool(False))
        a.mark(l_done)
        a.add_rsp_imm8(0x58)
        a.ret()

    def emit_thread_stop_function(self) -> None:
        """Emit cooperative stop-request publication for a Thread object."""

        a = self.asm
        a.mark('fn_thread_stop')
        lid = self.new_label_id()
        l_false = f'thstop_false_{lid}'
        l_starting = f'thstop_starting_{lid}'
        l_true = f'thstop_true_{lid}'
        l_retry = f'thstop_retry_{lid}'
        l_done = f'thstop_done_{lid}'
        a.mark(l_retry)
        a.mov_r32_imm32('eax', THREAD_RUNNING)
        a.mov_r32_imm32('edx', THREAD_STOP_REQUESTED)
        a.lock_cmpxchg_membase_disp_r32('rcx', THREAD_STATUS, 'edx')
        a.cmp_r32_imm('eax', THREAD_RUNNING)
        a.jcc('e', l_true)
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('e', l_starting)
        a.jmp(l_false)
        a.mark(l_starting)
        a.mov_r32_imm32('eax', THREAD_STARTING)
        a.mov_r32_imm32('edx', THREAD_STOP_REQUESTED)
        a.lock_cmpxchg_membase_disp_r32('rcx', THREAD_STATUS, 'edx')
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('e', l_true)
        a.cmp_r32_imm('eax', THREAD_RUNNING)
        a.jcc('e', l_retry)
        a.jmp(l_false)
        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)
        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.mark(l_done)
        a.ret()

    def emit_thread_join_function(self) -> None:
        """RCX=thread object, EDX=raw timeout milliseconds; returns bool."""
        self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
        a = self.asm
        a.mark('fn_thread_join')
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64('rsp', 0x20, 'rcx')
        a.mov_membase_disp_r64('rsp', 0x28, 'rdx')
        lid = self.new_label_id()
        l_false = f'thjoin_false_{lid}'
        l_wait_handle = f'thjoin_wait_handle_{lid}'
        l_have_published_state = f'thjoin_have_published_state_{lid}'
        l_ref_retry = f'thjoin_ref_retry_{lid}'
        l_ref_lost = f'thjoin_ref_lost_{lid}'
        l_ref_lost_retry = f'thjoin_ref_lost_retry_{lid}'
        l_release_retry = f'thjoin_release_retry_{lid}'
        l_done = f'thjoin_done_{lid}'
        a.call('fn_gc_native_enter')
        a.mark(l_wait_handle)
        a.mov_r64_membase_disp('r11', 'rsp', 0x20)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_STATUS)
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('ne', l_have_published_state)
        # Publication wait consumes the same timeout budget as the OS wait.
        a.mov_r32_membase_disp('edx', 'rsp', 0x28)
        a.test_r32_r32('edx', 'edx')
        a.jcc('e', l_false)
        a.mov_r32_imm32('ecx', 1)
        a.mov_rax_rip_qword('iat_Sleep')
        a.call_rax()
        a.mov_r32_membase_disp('edx', 'rsp', 0x28)
        a.cmp_r32_imm32('edx', -1)
        a.jcc('e', l_wait_handle)
        a.dec_r32('edx')
        a.mov_membase_disp_r32('rsp', 0x28, 'edx')
        a.jmp(l_wait_handle)
        a.mark(l_have_published_state)
        a.mov_r64_membase_disp('rax', 'r11', THREAD_HANDLE)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_false)
        a.mov_membase_disp_r64('rsp', 0x30, 'rax')
        # Pin the handle before entering the OS wait. Rechecking after the
        # increment closes the load-vs-Close race: a closer that already set the
        # field to zero may free the native handle, but this Join will not use it.
        a.mark(l_ref_retry)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_HANDLE_USERS)
        a.mov_r32_r32('edx', 'eax')
        a.inc_r32('edx')
        a.lock_cmpxchg_membase_disp_r32('r11', THREAD_HANDLE_USERS, 'edx')
        a.jcc('ne', l_ref_retry)
        a.mov_r64_membase_disp('r10', 'r11', THREAD_HANDLE)
        a.mov_r64_membase_disp('rax', 'rsp', 0x30)
        a.cmp_r64_r64('r10', 'rax')
        a.jcc('ne', l_ref_lost)
        a.mov_r64_r64('rcx', 'rax')
        a.mov_r32_membase_disp('edx', 'rsp', 0x28)
        a.mov_rax_rip_qword('iat_WaitForSingleObject')
        a.call_rax()
        # Close may release the handle as soon as the last user drops its
        # reference, so retain only the wait result before decrementing.
        a.mov_membase_disp_r32('rsp', 0x30, 'eax')
        a.mov_r64_membase_disp('r11', 'rsp', 0x20)
        a.mark(l_release_retry)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_HANDLE_USERS)
        a.mov_r32_r32('edx', 'eax')
        a.dec_r32('edx')
        a.lock_cmpxchg_membase_disp_r32('r11', THREAD_HANDLE_USERS, 'edx')
        a.jcc('ne', l_release_retry)
        a.call('fn_gc_native_leave')
        a.mov_r32_membase_disp('eax', 'rsp', 0x30)
        a.cmp_r32_imm('eax', 0)  # WAIT_OBJECT_0
        a.jcc('ne', l_false)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)
        a.mark(l_ref_lost)
        # The handle changed after our speculative reference increment. Drop
        # the reference without touching the saved native handle.
        a.mark(l_ref_lost_retry)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_HANDLE_USERS)
        a.mov_r32_r32('edx', 'eax')
        a.dec_r32('edx')
        a.lock_cmpxchg_membase_disp_r32('r11', THREAD_HANDLE_USERS, 'edx')
        a.jcc('ne', l_ref_lost_retry)
        a.jmp(l_false)
        a.mark(l_false)
        # If the handle was absent, balance the native transition before
        # returning. On the wait-failure path native_leave already ran.
        l_false_ready = f'thjoin_false_ready_{lid}'
        a.mov_r11_gs_qword_28()
        a.mov_r32_membase_disp('r10d', 'r11', THREAD_GC_STATE)
        a.cmp_r32_imm('r10d', GC_THREAD_NATIVE)
        a.jcc('ne', l_false_ready)
        a.call('fn_gc_native_leave')
        a.mark(l_false_ready)
        a.mov_rax_imm64(enc_bool(False))
        a.mark(l_done)
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_thread_alive_function(self) -> None:
        """Emit the lifecycle-state test behind Thread.IsAlive()."""

        a = self.asm
        a.mark('fn_thread_alive')
        lid = self.new_label_id()
        l_true = f'thalive_true_{lid}'
        l_done = f'thalive_done_{lid}'
        a.mov_r32_membase_disp('eax', 'rcx', THREAD_STATUS)
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('e', l_true)
        a.cmp_r32_imm('eax', THREAD_RUNNING)
        a.jcc('e', l_true)
        a.cmp_r32_imm('eax', THREAD_STOP_REQUESTED)
        a.jcc('e', l_true)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)
        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))
        a.mark(l_done)
        a.ret()

    def emit_thread_id_function(self) -> None:
        """Emit retrieval of a Thread object's native operating-system id."""

        a = self.asm
        a.mark('fn_thread_id')
        a.mov_r32_membase_disp('eax', 'rcx', THREAD_ID)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)
        a.ret()

    def emit_thread_logical_id_function(self) -> None:
        """Emit retrieval of a Thread object's managed logical id."""

        a = self.asm
        a.mark('fn_thread_logical_id')
        a.mov_r64_membase_disp('rax', 'rcx', THREAD_LOGICAL_ID)
        a.ret()

    def emit_thread_set_logical_id_function(self) -> None:
        """Set a user-defined id before Start(). RCX=context, RDX=value."""
        a = self.asm
        a.mark('fn_thread_set_logical_id')
        lid = self.new_label_id()
        l_false = f'thsetid_false_{lid}'
        l_done = f'thsetid_done_{lid}'
        a.mov_r32_imm32('eax', THREAD_CREATED)
        a.mov_r32_imm32('r11d', THREAD_CONFIGURING)
        a.lock_cmpxchg_membase_disp_r32('rcx', THREAD_STATUS, 'r11d')
        a.cmp_r32_imm('eax', THREAD_CREATED)
        a.jcc('ne', l_false)
        self.emit_gc_write_barrier('rcx', THREAD_LOGICAL_ID)
        a.mov_membase_disp_r64('rcx', THREAD_LOGICAL_ID, 'rdx')
        a.mov_membase_disp_imm32('rcx', THREAD_STATUS, THREAD_CREATED, qword=False)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)
        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.mark(l_done)
        a.ret()

    def emit_thread_result_function(self) -> None:
        """Emit retrieval of the tagged callback result."""

        a = self.asm
        a.mark('fn_thread_result')
        a.mov_r64_membase_disp('rax', 'rcx', THREAD_RESULT)
        a.ret()

    def emit_thread_current_logical_id_function(self) -> None:
        """Emit retrieval of the current worker's managed logical id."""

        a = self.asm
        a.mark('fn_thread_current_logical_id')
        a.mov_r11_gs_qword_28()
        a.mov_r64_membase_disp('rax', 'r11', THREAD_LOGICAL_ID)
        a.ret()

    def emit_thread_status_function(self) -> None:
        """Emit conversion of a lifecycle state to its stable status string."""

        for lbl, value in (
            ('obj_thread_created', 'Created'), ('obj_thread_running', 'Running'),
            ('obj_thread_stop_requested', 'StopRequested'), ('obj_thread_completed', 'Completed'),
            ('obj_thread_stopped', 'Stopped'), ('obj_thread_failed', 'Failed')):
            if lbl not in self.rdata.labels:
                self.rdata.add_obj_string(lbl, value)
        a = self.asm
        a.mark('fn_thread_status')
        lid = self.new_label_id()
        done = f'thstatus_done_{lid}'
        a.mov_r32_membase_disp('eax', 'rcx', THREAD_STATUS)
        labels = ('obj_thread_created', 'obj_thread_running', 'obj_thread_stop_requested',
                  'obj_thread_completed', 'obj_thread_stopped', 'obj_thread_failed')
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('e', f'thstatus_1_{lid}')
        a.cmp_r32_imm('eax', THREAD_CONFIGURING)
        a.jcc('e', f'thstatus_0_{lid}')
        for status, lbl in enumerate(labels):
            case = f'thstatus_{status}_{lid}'
            a.cmp_r32_imm('eax', status)
            a.jcc('e', case)
        a.lea_rax_rip('obj_thread_failed')
        a.jmp(done)
        for status, lbl in enumerate(labels):
            case = f'thstatus_{status}_{lid}'
            a.mark(case)
            a.lea_rax_rip(lbl)
            a.jmp(done)
        a.mark(done)
        a.ret()

    def emit_thread_close_function(self) -> None:
        """Emit native-handle cleanup after a Thread has terminated."""

        self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
        a = self.asm
        a.mark('fn_thread_close')
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64('rsp', 0x30, 'rcx')
        lid = self.new_label_id()
        l_false = f'thclose_false_{lid}'
        l_wait_users = f'thclose_wait_users_{lid}'
        l_wait_native = f'thclose_wait_native_{lid}'
        l_native_restore = f'thclose_native_restore_{lid}'
        l_done = f'thclose_done_{lid}'
        # Closing a never-started Thread atomically consumes its one-shot
        # lifecycle. Racing Start/SetLogicalId cannot republish cleared roots.
        a.mov_r32_membase_disp('eax', 'rcx', THREAD_STATUS)
        a.cmp_r32_imm('eax', THREAD_CREATED)
        a.jcc('ne', l_done + '_handle')
        a.mov_r32_imm32('edx', THREAD_STOPPED)
        a.lock_cmpxchg_membase_disp_r32('rcx', THREAD_STATUS, 'edx')
        a.jcc('ne', l_false)
        a.jmp(l_done + '_clear')
        a.mark(l_done + '_handle')
        a.cmp_r32_imm('eax', THREAD_CONFIGURING)
        a.jcc('e', l_false)
        a.cmp_r32_imm('eax', THREAD_RUNNING)
        a.jcc('e', l_false)
        a.cmp_r32_imm('eax', THREAD_STOP_REQUESTED)
        a.jcc('e', l_false)
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('e', l_false)
        # Atomically take ownership of the handle. At most one concurrent
        # Close() can wait, close and clear the registered roots.
        a.mov_r64_membase_disp('rax', 'rcx', THREAD_HANDLE)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_false)
        a.xor_r32_r32('edx', 'edx')
        a.lock_cmpxchg_membase_disp_r64('rcx', THREAD_HANDLE, 'rdx')
        a.jcc('ne', l_false)
        a.mov_membase_disp_r64('rsp', 0x28, 'rax')
        # Blocking waits must not leave this managed caller published as
        # RUNNING. The collector may otherwise wait for Close while the worker
        # waits at its final TLAB-retirement safepoint.
        a.call('fn_gc_native_enter')
        # Joins that acquired the old handle before our atomic claim remain
        # valid. Wait until all of them have left the OS wait before releasing
        # the native handle or its Linux control mapping.
        a.mark(l_wait_users)
        a.mov_r64_membase_disp('r11', 'rsp', 0x30)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_HANDLE_USERS)
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_wait_native)
        a.mov_r32_imm32('ecx', 1)
        a.mov_rax_rip_qword('iat_Sleep')
        a.call_rax()
        a.jmp(l_wait_users)
        # A terminal status can precede the worker's final native epilogue by
        # a few instructions. Close owns the handle now, so wait for the OS to
        # signal exit before clearing roots or releasing it.
        a.mark(l_wait_native)
        a.mov_r64_membase_disp('rcx', 'rsp', 0x28)
        a.mov_r32_imm32('edx', -1)  # INFINITE
        a.mov_rax_rip_qword('iat_WaitForSingleObject')
        a.call_rax()
        l_restore = f'thclose_restore_{lid}'
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_native_restore)
        a.mov_r64_membase_disp('rcx', 'rsp', 0x28)
        a.mov_rax_rip_qword('iat_CloseHandle')
        a.call_rax()
        a.call('fn_gc_native_leave')
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_restore)
        a.mark(l_done + '_clear')
        a.mov_r64_membase_disp('r11', 'rsp', 0x30)
        self.emit_gc_write_barrier('r11', THREAD_CODE)
        a.mov_membase_disp_imm32('r11', THREAD_CODE, enc_void(), qword=True)
        self.emit_gc_write_barrier('r11', THREAD_RESULT)
        a.mov_membase_disp_imm32('r11', THREAD_RESULT, enc_void(), qword=True)
        self.emit_gc_write_barrier('r11', THREAD_ARG)
        a.mov_membase_disp_imm32('r11', THREAD_ARG, enc_void(), qword=True)
        self.emit_gc_write_barrier('r11', THREAD_LOGICAL_ID)
        a.mov_membase_disp_imm32('r11', THREAD_LOGICAL_ID, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TLAB_START, 0, qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TLAB_CURSOR, 0, qword=True)
        a.mov_membase_disp_imm32('r11', THREAD_TLAB_END, 0, qword=True)
        for i in range(8):
            a.mov_membase_disp_imm32('r11', THREAD_TMP0 + i * 8, enc_void(), qword=True)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)
        a.mark(l_native_restore)
        a.call('fn_gc_native_leave')
        a.mark(l_restore)
        a.mov_r64_membase_disp('r11', 'rsp', 0x30)
        a.xor_r32_r32('eax', 'eax')
        a.mov_r64_membase_disp('rdx', 'rsp', 0x28)
        a.lock_cmpxchg_membase_disp_r64('r11', THREAD_HANDLE, 'rdx')
        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.mark(l_done)
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_thread_stop_requested_function(self) -> None:
        """Emit the current worker's cooperative cancellation check."""

        a = self.asm
        a.mark('fn_thread_stop_requested')
        lid = self.new_label_id()
        l_false = f'thsr_false_{lid}'
        l_done = f'thsr_done_{lid}'
        a.mov_r11_gs_qword_28()
        a.mov_r32_membase_disp('eax', 'r11', THREAD_TYPE)
        a.cmp_r32_imm('eax', OBJ_THREAD)
        a.jcc('ne', l_false)
        a.mov_r32_membase_disp('eax', 'r11', THREAD_STATUS)
        a.cmp_r32_imm('eax', THREAD_STOP_REQUESTED)
        a.jcc('ne', l_false)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)
        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.mark(l_done)
        a.ret()

    def emit_thread_alloc_function(self) -> None:
        """Compatibility label: every thread now uses the global allocator."""
        self.used_helpers.add('fn_alloc')
        a = self.asm
        a.mark('fn_thread_alloc')
        a.jmp('fn_alloc')

    def emit_thread_entry_function(self) -> None:
        """Emit the native-to-managed worker bridge and result publication."""

        # fn_alloc also emits the private TLAB-retirement helper used below.
        self.used_helpers.update({'fn_gc_native_leave', 'fn_gc_managed_exit', 'fn_alloc'})
        a = self.asm
        a.mark('fn_thread_entry')
        a.push_reg('rbx')
        a.push_reg('r12')
        a.sub_rsp_imm8(0x28)
        a.mov_r64_r64('r12', 'rcx')
        a.mov_r64_r64('rax', 'rcx')
        a.mov_gs_qword_28_rax()
        if self._uses_win_host_tls():
            a.mov_rax_rip_qword('host_callback_tls_index')
            a.mov_r32_r32('ecx', 'eax')
            a.mov_r64_r64('rdx', 'r12')
            a.call_rip_qword('iat_TlsSetValue')
        lid = self.new_label_id()
        l_finish = f'thentry_finish_{lid}'
        l_finalize = f'thentry_finalize_{lid}'
        l_wait_start = f'thentry_wait_start_{lid}'
        l_start_published = f'thentry_start_published_{lid}'

        # CreateThread may schedule the worker before Start() has stored the
        # returned handle. Do not enter managed code until publication ends.
        a.mark(l_wait_start)
        a.mov_r32_membase_disp('eax', 'r12', THREAD_STATUS)
        a.cmp_r32_imm('eax', THREAD_STARTING)
        a.jcc('ne', l_start_published)
        a.xor_r32_r32('ecx', 'ecx')
        a.mov_rax_rip_qword('iat_Sleep')
        a.call_rax()
        a.jmp(l_wait_start)
        a.mark(l_start_published)

        # User functions preserve RBX because the main runtime keeps stdout
        # there. Native worker entry points do not inherit the main thread's
        # register state, so initialize and preserve it explicitly.
        a.mov_rcx_imm32(0xFFFFFFF5)  # STD_OUTPUT_HANDLE = -11
        a.mov_rax_rip_qword('iat_GetStdHandle')
        a.call_rax()
        a.mov_rbx_rax()

        # Enter managed execution. A collection already in progress keeps this
        # worker parked before it can touch the shared heap.
        a.call('fn_gc_native_leave')

        # Invoke the capture-free MiniLang function with its published argument.
        a.mov_r64_imm64('r10', enc_void())
        a.mov_r64_membase_disp('rcx', 'r12', THREAD_ARG)
        # Once managed execution is running, the callee's parameter slot is the
        # precise root. No safepoint exists between this clear and its prologue.
        self.emit_gc_write_barrier('r12', THREAD_ARG)
        a.mov_membase_disp_imm32('r12', THREAD_ARG, enc_void(), qword=True)
        a.mov_r64_membase_disp('rax', 'r12', THREAD_CODE)
        a.call_rax()
        self.emit_gc_write_barrier('r12', THREAD_RESULT)
        a.mov_membase_disp_r64('r12', THREAD_RESULT, 'rax')
        # An automatically propagated MiniLang error marks the worker Failed.
        l_not_error = f'thentry_not_error_{lid}'
        a.mov_r64_r64('r11', 'rax')
        a.and_r64_imm('r11', 7)
        a.cmp_r64_imm('r11', TAG_PTR)
        a.jcc('ne', l_not_error)
        a.mov_r32_membase_disp('r11d', 'rax', 0)
        a.cmp_r32_imm('r11d', OBJ_STRUCT)
        a.jcc('ne', l_not_error)
        a.mov_r32_membase_disp('r11d', 'rax', 4)
        a.cmp_r32_imm('r11d', ERROR_STRUCT_ID)
        a.jcc('ne', l_not_error)
        a.mov_r32_imm32('edx', THREAD_FAILED)
        a.jmp(l_finalize)
        a.mark(l_not_error)
        a.mov_r32_imm32('edx', THREAD_COMPLETED)
        a.mark(l_finalize)
        # Atomically publish the terminal state without losing a Stop() racing
        # with function completion or error propagation.
        a.mov_r32_imm32('eax', THREAD_RUNNING)
        a.lock_cmpxchg_membase_disp_r32('r12', THREAD_STATUS, 'edx')
        a.cmp_r32_imm('eax', THREAD_STOP_REQUESTED)
        a.jcc('ne', l_finish)
        a.mov_membase_disp_imm32('r12', THREAD_STATUS, THREAD_STOPPED, qword=False)
        a.jmp(l_finish)
        a.mark(l_finish)
        # The stack-root chain is empty after the user function epilogue. Mark
        # the context inactive; its result belongs to reachable Thread objects.
        # GC may reap the weak entry only after native termination is complete.
        a.call('tlab_retire_internal')
        a.call('fn_gc_managed_exit')
        self._emit_managed_thread_count_delta(-1)
        a.xor_r32_r32('eax', 'eax')
        a.mov_gs_qword_28_rax()
        a.add_rsp_imm8(0x28)
        a.pop_reg('r12')
        a.pop_reg('rbx')
        a.ret()
