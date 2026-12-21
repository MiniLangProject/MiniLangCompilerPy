"""
Memory-related codegen mixin.

This module owns the *low-level* heap / GC machinery in the backend:
- heap init + allocator (fn_alloc)
- GC globals + shadow-stack root frames
- mark/sweep GC (fn_gc_collect)
- optional refcount stubs (currently disabled)

Allocation-using language builtins were split out into:
- codegen_builtins_alloc.py (CodegenBuiltinsAlloc)
  (input, box_float, value_to_string, string/array concatenation)
"""

from __future__ import annotations

from ..constants import (GC_BLOCK_FREE_BIT, GC_BLOCK_SIZE_MASK, GC_HEADER_SIZE, GC_OFF_BLOCK_SIZE, GC_OFF_NEXT_FREE,
                         GC_OFF_REFCOUNT, OBJ_ARRAY, OBJ_ARRAY_IMM, OBJ_BOX, OBJ_CLOSURE, OBJ_ENV, OBJ_ENV_LOCAL, OBJ_FUNCTION,
                         OBJ_STRUCT, OBJ_THREAD, )
from ..tools import align_up, enc_void

# ============================================================
# Memory / GC tuning knobs (edit these)
# ============================================================
# Windows memory granularity
MEM_PAGE_SIZE = 0x1000  # 4 KiB
MEM_RESERVE_GRANULARITY = 0x10000  # 64 KiB (VirtualAlloc allocation granularity)

# Initial committed heap; growth and tracing GC are handled below.
HEAP_SIZE_DEFAULT = 0x02000000  # 32 MiB initial commit
# Backward-compatible aliases (some code paths may still reference these names)
HEAP_COMMIT_DEFAULT = HEAP_SIZE_DEFAULT
HEAP_RESERVE_DEFAULT = 0x100000000  # 4 GiB default reserve (cheap on 64-bit; matches self-hosted backend)
HEAP_RESERVE_MIN = HEAP_SIZE_DEFAULT

# Heap growth (commits are page-based; min step avoids too many VirtualAlloc calls)
HEAP_GROW_MIN = 0x01000000  # 16 MiB

# Allocator / free-list
ALLOC_MIN_SPLIT = 32  # smallest remainder block when splitting free blocks (bytes)

# Thread-local allocation buffers.  A TLAB is a range inside the one shared
# heap, not a private heap.  Small objects split the range's always-valid free
# tail without taking the process-wide heap monitor; refills and retirement use
# the central allocator.  The duplicated context offsets are kept in sync with
# codegen_threads.py to avoid a circular mixin import.
TLAB_SIZE = 0x10000  # 64 KiB including GC block headers
# Keep the lock-free path aligned with the runtime's young-object class;
# larger arrays/strings/byte buffers retain exact central allocation handling.
TLAB_MAX_OBJECT_SIZE = 0x100
THREAD_HANDOFF_CURSOR_OFFSET = 136
THREAD_HANDOFF_ROOT_BASE_OFFSET = 88
THREAD_TLAB_START_OFFSET = 176
THREAD_TLAB_CURSOR_OFFSET = 184
THREAD_TLAB_END_OFFSET = 192
THREAD_HEAP_PROFILE_KIND_OFFSET = 216

# GC
GC_MARK_STACK_QWORDS = 33554432  # 256 MiB reserved maximum; 64 KiB initially committed
GC_DEFAULT_BYTES_LIMIT = 64 << 20  # 64 MiB periodic GC trigger (if enabled)
GC_DISABLE_PERIODIC_LIMIT = 0x7FFFFFFFFFFFFFFF
GC_YOUNG_DEFAULT_BYTES_LIMIT = 8 << 20  # small-object pressure trigger
GC_YOUNG_OBJECT_MAX_BYTES = 256  # only bias tiny/short-lived allocations

# Stable, allocation-free diagnostic indices exposed through gc_stat(index).
GC_STAT_LABELS = (
    'gc_collections', 'gc_live_bytes', 'gc_last_reclaimed', 'gc_largest_free',
    'gc_mark_peak', 'gc_central_requests', 'gc_free_probes', 'gc_tlab_refills',
    'gc_tlab_retired_bytes', 'gc_bytes_limit', 'gc_young_bytes_limit',
    'gc_adaptive', 'gc_central_bytes', 'gc_mark_capacity', 'gc_purged_bytes',
    'gc_thread_contexts',
)

# NOTE on refcount helpers:
# This file currently implements a compact mark/sweep GC header layout:
#   [header+0]  u64 block_size_and_flags
# Mark bits live in an out-of-line bitmap and free-list links live in the
# payload area of free blocks. There is no dedicated refcount field. Therefore
# incref/decref would corrupt GC metadata unless you redesign the runtime.
# Keep this disabled unless you implement a compatible layout.
MEMORY_ENABLE_REFCOUNT = False


def _mark_bitmap_bytes_for_heap_bytes(heap_bytes: int) -> int:
    """Return the number of bitmap bytes needed for ``heap_bytes`` of heap."""

    heap_bytes = max(0, int(heap_bytes))
    return (heap_bytes + 63) // 64


class CodegenMemory:
    def _heap_page_size(self):
        """VM commit, decommit and dead-page purge must share OS alignment."""
        return 0x4000 if self.target == "macos-arm64" else MEM_PAGE_SIZE

    """Codegen mixin for low-level heap allocation and mark/sweep GC.

    This module emits the allocator, heap grow/shrink support, and the collector
    itself. Higher-level language builtins that allocate (e.g. input(),
    value_to_string, concatenation helpers) are implemented in
    ``codegen_builtins_alloc.py``.
    """

    def _uses_gc_stats(self) -> bool:
        """Application calls/addresses are tracked before the shared helper tail."""
        if 'gc_stats_requested' in self.heap_config:
            return bool(self.heap_config['gc_stats_requested'])
        return 'fn_gc_stat' in getattr(self, 'used_helpers', set())

    # ------------------------------------------------------------------
    # Heap init (VirtualAlloc reserve+commit)
    # ------------------------------------------------------------------

    def __init__(self):
        self.asm = None

    def emit_heap_init(self, heap_size: int = HEAP_SIZE_DEFAULT) -> None:
        """
        Emit heap initialization for the native runtime.

        design (reserve + commit separated):
        - Reserve a large address range once:
            VirtualAlloc(NULL, reserve_bytes, MEM_RESERVE, PAGE_READWRITE)
        - Commit an initial subset:
            VirtualAlloc(base, commit_bytes, MEM_COMMIT, PAGE_READWRITE)

        Heap globals in .data:
        - heap_base        = reserved base
        - heap_ptr         = heap_base
        - heap_end         = heap_base + committed_bytes        (== committed_end)
        - heap_min_end     = heap_end                           (lower bound for shrink)
        - heap_reserve_end = heap_base + reserve_bytes          (fixed upper bound)

        Inputs / defaults:
        - If self.heap_config is present, use:
            reserve_bytes, commit_bytes
        - Otherwise fall back to HEAP_RESERVE_DEFAULT / HEAP_COMMIT_DEFAULT.

        Notes:
        - reserve_bytes is aligned up to MEM_RESERVE_GRANULARITY (64 KiB).
        - commit_bytes is aligned up to self._heap_page_size() (4 KiB).
        - If commit_bytes > reserve_bytes after alignment, commit is clamped to reserve.
        """
        self.ensure_gc_data()
        a = self.asm

        # Read heap config (optional; provided by compiler.py via CodegenCore)
        cfg = getattr(self, 'heap_config', None) or {}

        reserve_bytes = int(cfg.get('reserve_bytes') or HEAP_RESERVE_DEFAULT)
        commit_bytes = int(cfg.get('commit_bytes') or HEAP_COMMIT_DEFAULT)

        # Minimum committed heap size after shrink (defaults to initial commit)
        shrink_min_bytes = int(cfg.get('shrink_min_bytes') or cfg.get('heap_shrink_min_bytes') or commit_bytes)

        # Backwards-compat: if caller uses heap_size (old API) and no explicit config
        # was provided, treat heap_size as both reserve+commit.
        if (not cfg) and heap_size != HEAP_SIZE_DEFAULT:
            reserve_bytes = int(heap_size)
            commit_bytes = int(heap_size)

        # Align per Windows requirements
        reserve_bytes = align_up(reserve_bytes, MEM_RESERVE_GRANULARITY)
        commit_bytes = align_up(commit_bytes, self._heap_page_size())
        shrink_min_bytes = align_up(shrink_min_bytes, self._heap_page_size())
        if commit_bytes > reserve_bytes:
            commit_bytes = reserve_bytes
        if shrink_min_bytes > commit_bytes:
            shrink_min_bytes = commit_bytes

        bitmap_reserve_bytes = align_up(_mark_bitmap_bytes_for_heap_bytes(reserve_bytes), MEM_RESERVE_GRANULARITY)
        bitmap_commit_bytes = align_up(_mark_bitmap_bytes_for_heap_bytes(commit_bytes), self._heap_page_size())

        # ------------------------------------------------------------
        # 1) RESERVE: base = VirtualAlloc(NULL, reserve, MEM_RESERVE, PAGE_READWRITE)
        # ------------------------------------------------------------
        a.xor_ecx_ecx()  # rcx = NULL
        a.mov_rax_imm64(reserve_bytes)
        a.mov_rdx_rax()  # rdx = reserve size
        a.mov_r8d_imm32(0x2000)  # MEM_RESERVE
        a.mov_r9d_imm32(0x04)  # PAGE_READWRITE
        a.mov_rax_rip_qword('iat_VirtualAlloc')
        a.call_rax()

        # if rax == 0 => ExitProcess(1)
        a.test_r64_r64("rax", "rax")  # test rax,rax
        lbl_ok_res = f"heap_res_ok_{a.pos}"
        a.jcc('ne', lbl_ok_res)
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword('iat_ExitProcess')
        a.call_rax()
        a.mark(lbl_ok_res)

        # Persist base immediately (avoid relying on volatile/non-volatile regs here).
        # This also makes heap init resilient against any ABI mishaps early in startup.
        a.mov_rip_qword_rax('heap_base')
        a.mov_rip_qword_rax('heap_ptr')

        # ------------------------------------------------------------
        # 2) COMMIT: VirtualAlloc(base, commit, MEM_COMMIT, PAGE_READWRITE)
        # ------------------------------------------------------------
        # rcx = base  (reload from global to avoid relying on saved registers)
        a.mov_rax_rip_qword('heap_base')
        a.mov_r64_r64("rcx", "rax")
        a.mov_rax_imm64(commit_bytes)
        a.mov_rdx_rax()  # rdx = commit size
        a.mov_r8d_imm32(0x1000)  # MEM_COMMIT
        a.mov_r9d_imm32(0x04)  # PAGE_READWRITE
        a.mov_rax_rip_qword('iat_VirtualAlloc')
        a.call_rax()

        # if rax == 0 => ExitProcess(1)
        a.test_r64_r64("rax", "rax")
        lbl_ok_com = f"heap_com_ok_{a.pos}"
        a.jcc('ne', lbl_ok_com)
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword('iat_ExitProcess')
        a.call_rax()
        a.mark(lbl_ok_com)

        # ------------------------------------------------------------
        # 3) Initialize heap globals
        # ------------------------------------------------------------

        # heap_ptr = heap_base (heap_base was already stored right after reserve)
        a.mov_rax_rip_qword('heap_base')
        a.mov_rip_qword_rax('heap_ptr')

        # heap_end = heap_base + commit_bytes
        a.mov_r64_r64("rdx", "rax")  # rdx = base
        a.mov_rax_imm64(commit_bytes)
        a.add_r64_r64("rdx", "rax")
        a.mov_rip_qword_rdx('heap_end')

        # heap_min_end = base + shrink_min_bytes (lower bound for shrink)
        a.mov_rax_rip_qword('heap_base')
        a.mov_r64_r64("rdx", "rax")
        a.mov_rax_imm64(shrink_min_bytes)
        a.add_r64_r64("rdx", "rax")
        a.mov_rip_qword_rdx('heap_min_end')

        # heap_reserve_end = base + reserve_bytes
        a.mov_rax_rip_qword('heap_base')
        a.mov_r64_r64("rdx", "rax")
        a.mov_rax_imm64(reserve_bytes)
        a.add_r64_r64("rdx", "rax")
        a.mov_rip_qword_rdx('heap_reserve_end')

        # Store sizes (bytes) for diagnostics / self-healing
        a.mov_rax_imm64(commit_bytes)
        a.mov_rip_qword_rax('heap_commit_bytes')
        a.mov_rax_imm64(reserve_bytes)
        a.mov_rip_qword_rax('heap_reserve_bytes')

        # ------------------------------------------------------------
        # 4) Reserve+commit the GC mark bitmap alongside the heap.
        # One bitmap bit covers one 8-byte-aligned block header position.
        # ------------------------------------------------------------
        a.xor_ecx_ecx()  # rcx = NULL
        a.mov_rax_imm64(bitmap_reserve_bytes)
        a.mov_rdx_rax()
        a.mov_r8d_imm32(0x2000)  # MEM_RESERVE
        a.mov_r9d_imm32(0x04)  # PAGE_READWRITE
        a.mov_rax_rip_qword('iat_VirtualAlloc')
        a.call_rax()

        a.test_r64_r64("rax", "rax")
        lbl_ok_bm_res = f"heap_bm_res_ok_{a.pos}"
        a.jcc("ne", lbl_ok_bm_res)
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword('iat_ExitProcess')
        a.call_rax()
        a.mark(lbl_ok_bm_res)

        a.mov_rip_qword_rax('gc_mark_bits_base')

        a.mov_rax_rip_qword('gc_mark_bits_base')
        a.mov_r64_r64("rcx", "rax")
        a.mov_rax_imm64(bitmap_commit_bytes)
        a.mov_rdx_rax()
        a.mov_r8d_imm32(0x1000)  # MEM_COMMIT
        a.mov_r9d_imm32(0x04)  # PAGE_READWRITE
        a.mov_rax_rip_qword('iat_VirtualAlloc')
        a.call_rax()

        a.test_r64_r64("rax", "rax")
        lbl_ok_bm_com = f"heap_bm_com_ok_{a.pos}"
        a.jcc("ne", lbl_ok_bm_com)
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword('iat_ExitProcess')
        a.call_rax()
        a.mark(lbl_ok_bm_com)

        a.mov_rax_rip_qword('gc_mark_bits_base')
        a.mov_r64_r64("rdx", "rax")
        a.mov_rax_imm64(bitmap_commit_bytes)
        a.add_r64_r64("rdx", "rax")
        a.mov_rip_qword_rdx('gc_mark_bits_end')

        a.mov_rax_rip_qword('gc_mark_bits_base')
        a.mov_r64_r64("rdx", "rax")
        a.mov_rax_imm64(bitmap_reserve_bytes)
        a.add_r64_r64("rdx", "rax")
        a.mov_rip_qword_rdx('gc_mark_bits_reserve_end')
        # Reserve the existing maximum but initially commit only 64 KiB.
        a.xor_ecx_ecx()
        a.mov_rax_imm64(GC_MARK_STACK_QWORDS * 8)
        a.mov_rdx_rax()
        a.mov_r8d_imm32(0x2000)
        a.mov_r9d_imm32(4)
        a.mov_rax_rip_qword("iat_VirtualAlloc")
        a.call_rax()
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", "gc_stack_reserve_ok")
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword("iat_ExitProcess")
        a.call_rax()
        a.mark("gc_stack_reserve_ok")
        a.mov_rip_qword_rax("gc_mark_stack_base")
        a.mov_r64_r64("rcx", "rax")
        a.mov_rax_imm64(65536)
        a.mov_rdx_rax()
        a.mov_r8d_imm32(0x1000)
        a.mov_r9d_imm32(4)
        a.mov_rax_rip_qword("iat_VirtualAlloc")
        a.call_rax()
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", "gc_stack_commit_ok")
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword("iat_ExitProcess")
        a.call_rax()
        a.mark("gc_stack_commit_ok")
        a.mov_rax_imm64(8192)
        a.mov_rip_qword_rax("gc_mark_capacity")

    def emit_gc_init_globals(self, *, disable_periodic: bool = True) -> None:
        """
        Initialize GC-related global variables for the program.

        What it does:
        - Clears root list head and free list head.
        - Clears the mark stack top.
        - Optionally disables periodic GC by setting gc_bytes_limit very large.
        - Initializes gc_tmp0..gc_tmp7 to TAG_VOID to avoid accidental '0' looking like a pointer.

        Correctness notes:
        - gc_tmp slots are scanned as roots by the collector; never leave them uninitialized.
        """
        self.ensure_gc_data()
        a = self.asm

        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax('gc_roots_head')
        a.mov_rip_qword_rax('gc_free_head')
        a.mov_rip_qword_rax('gc_mark_top')

        # Optional periodic trigger
        if disable_periodic:
            a.mov_rax_imm64(0)
            a.mov_rip_qword_rax('gc_bytes_since')
            a.mov_rax_imm64(GC_DISABLE_PERIODIC_LIMIT)
            a.mov_rip_qword_rax('gc_bytes_limit')
            a.mov_rax_imm64(0)
            a.mov_rip_qword_rax('gc_young_bytes_since')
            a.mov_rax_imm64(GC_DISABLE_PERIODIC_LIMIT)
            a.mov_rip_qword_rax('gc_young_bytes_limit')

        # Clear gc_tmp0..7 to VOID (avoid accidental TAG_PTR=0 values)
        a.mov_rax_imm64(enc_void())
        for i in range(8):
            a.mov_rip_qword_rax(f'gc_tmp{i}')

    def emit_gc_clear_root_slots(self, root_base: int, root_top: int) -> None:
        """
        Clear shadow-stack root slots on the *native* stack to TAG_VOID.

        This is a safety helper used by statement/codegen scaffolding:
        - When a new stack frame is created, slots may contain stale values.
        - Clearing ensures the GC doesn't keep garbage alive due to old stack contents.

        Correctness requirements:
        - The [rsp+off] offsets must refer to the caller's root slot area (not Windows shadow space).
        """
        a = self.asm
        root_count = (int(root_top) - int(root_base)) // 8
        if root_count <= 0:
            return

        # Tiny frames are both smaller and faster as straight-line stores.  In
        # particular, this avoids saving all incoming argument registers just
        # to clear the environment slot of a leaf function.
        if root_count <= 4:
            for i in range(root_count):
                a.mov_membase_disp_imm32("rsp", int(root_base) + i * 8, enc_void(), qword=True)
            return

        # A compact counted loop keeps large function prologues from exploding
        # into hundreds of individual stores. The incoming arg registers are
        # still live here, so preserve them in shadow-space scratch first.
        lid = self.new_label_id()
        l_loop = f"gcclr_loop_{lid}"

        a.mov_membase_disp_r64("rsp", 0x00, "rcx")
        a.mov_membase_disp_r64("rsp", 0x08, "rdx")
        a.mov_membase_disp_r64("rsp", 0x10, "r8")
        a.mov_membase_disp_r64("rsp", 0x18, "r9")
        a.mov_r64_r64("r11", "r10")
        a.mov_rax_imm64(enc_void())
        a.lea_r64_membase_disp("r10", "rsp", int(root_base))
        a.mov_r32_imm32("ecx", root_count)
        a.mark(l_loop)
        a.mov_membase_disp_r64("r10", 0, "rax")
        a.add_r64_imm("r10", 8)
        a.dec_r32("ecx")
        a.jcc("ne", l_loop)
        a.mov_r64_membase_disp("rcx", "rsp", 0x00)
        a.mov_r64_membase_disp("rdx", "rsp", 0x08)
        a.mov_r64_membase_disp("r8", "rsp", 0x10)
        a.mov_r64_membase_disp("r9", "rsp", 0x18)
        a.mov_r64_r64("r10", "r11")

    def emit_gc_release_handoffs(self) -> None:
        """Retire allocation handoffs once precise roots own all live values."""
        if not bool(getattr(self, 'native_threads_possible', True)):
            return
        a = self.asm
        # Only call at compiler-known publication boundaries. Allocation
        # helpers may still need these roots while constructing an object.
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_imm32('r11', 88, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', 96, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', 104, enc_void(), qword=True)
        a.mov_membase_disp_imm32('r11', 112, enc_void(), qword=True)

    def emit_gc_push_root_frame(self, root_rec_off: int, root_base: int, root_top: int) -> None:
        """
        Push a shadow-stack root-frame record on the current thread context.

        Record layout at [rsp+root_rec_off]:
          +0   next pointer (previous head)
          +8   base address of root slots
          +16  count (number of qwords)

        The collector walks this list to discover roots.

        Correctness requirements:
        - root_base/root_top must describe an array of qword slots.
        - The record itself must stay live until emit_gc_pop_root_frame() is executed.
        """
        self.ensure_gc_data()
        a = self.asm
        root_count = (root_top - root_base) // 8
        threaded_roots = bool(getattr(self, 'native_threads_possible', True))
        if threaded_roots:
            a.mov_r11_gs_qword_28()

        # record:
        #   +0  next (previous head)
        #   +8  base (rsp + root_base)
        #  +16  count (qwords)
        if threaded_roots:
            a.mov_r64_membase_disp('rax', 'r11', 48)
        else:
            a.mov_rax_rip_qword('gc_roots_head')
        a.mov_rsp_disp32_rax(root_rec_off + 0)

        a.lea_r64_membase_disp("rax", "rsp", root_base)  # lea rax,[rsp+root_base]
        a.mov_rsp_disp32_rax(root_rec_off + 8)

        a.mov_rax_imm64(root_count)
        a.mov_rsp_disp32_rax(root_rec_off + 16)

        a.lea_r64_membase_disp("rax", "rsp", root_rec_off)  # lea rax,[rsp+root_rec_off]
        if threaded_roots:
            a.mov_membase_disp_r64('r11', 48, 'rax')
        else:
            a.mov_rip_qword_rax('gc_roots_head')

    def emit_gc_pop_root_frame(self, root_rec_off: int) -> None:
        """
        Pop the current shadow-stack root-frame record.

        Restores the current context root head from the record's next field.

        Correctness requirements:
        - root_rec_off must match the one used in emit_gc_push_root_frame().
        """
        self.ensure_gc_data()
        a = self.asm
        a.mov_r64_membase_disp("rdx", "rsp", root_rec_off + 0)
        if bool(getattr(self, 'native_threads_possible', True)):
            a.mov_r11_gs_qword_28()
            a.mov_membase_disp_r64('r11', 48, 'rdx')
        else:
            a.mov_rip_qword_rdx('gc_roots_head')

    def emit_alloc_function(self) -> None:
        """
        Emit fn_alloc(payload_bytes) -> object_payload_ptr.

        Calling convention:
        - RCX = payload bytes (excluding GC_HEADER_SIZE)
        - Returns RAX = pointer to payload (header + GC_HEADER_SIZE)

        Allocator strategy (free-list + bump + grow + GC retry):
        1) total = align8(payload + GC_HEADER_SIZE)
        2) Try free-list (first-fit):
           - walk gc_free_head (header pointers)
           - pick first block with block_size >= total
           - unlink it from the list
           - split if remainder >= ALLOC_MIN_SPLIT
        3) Otherwise bump allocate from heap_ptr (committed region):
           - if new_ptr > heap_end: call fn_heap_grow(new_ptr)
             - if grow fails: call fn_gc_collect once, then retry
             - if still fails: ExitProcess(1)
        4) Initialize header (size only; allocated blocks clear the free flag) and return payload pointer.

        Notes:
        - Free blocks are linked via [header+GC_HEADER_SIZE] (payload slot 0).
        - Splitting creates a new free block header at (old_header + total) and pushes
          it to the free-list head.
        """
        self.ensure_gc_data()

        a = self.asm

        # OOM diagnostics strings (rdata)
        if hasattr(self, "rdata"):
            r = self.rdata
            if "oom_hdr" not in r.labels:
                r.add_str("oom_hdr", "ERROR: out of memory (MiniLang heap exhausted)\n", add_newline=False)
            if "oom_requested" not in r.labels:
                r.add_str("oom_requested", "requested=", add_newline=False)
            if "oom_reserved" not in r.labels:
                r.add_str("oom_reserved", "reserved=", add_newline=False)
            if "oom_committed" not in r.labels:
                r.add_str("oom_committed", "committed=", add_newline=False)
            if "oom_used" not in r.labels:
                r.add_str("oom_used", "used=", add_newline=False)
            if "oom_nl" not in r.labels:
                r.add_str("oom_nl", "\n", add_newline=False)
        # ------------------------------------------------------------
        # Public TLAB wrapper
        # ------------------------------------------------------------
        # Small allocations split a free tail owned exclusively by the current
        # thread.  There are no calls or safepoints while the two headers and
        # cursor are updated, so the cooperative collector observes either the
        # old or the new fully formatted block chain.
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        periodic_collector = "fn_gc_collect"
        if self.heap_config.get('gc_concurrent'):
            periodic_collector = "fn_gc_concurrent_request"
            self.used_helpers.add(periodic_collector)
            self.ensure_concurrent_gc_data()
            self.used_helpers.update(["fn_gc_free_take", "fn_gc_free_push"])
        a.mark("fn_alloc")
        if self._uses_gc_stats():
            # Count public object requests once, including bump/TLAB hits.
            # Internal TLAB refills and retry jumps bypass this entry.
            a.lea_r64_membase_disp("r10", "rcx", GC_HEADER_SIZE + 7)
            a.and_r64_imm("r10", -8)
            a.lea_rax_rip("gc_object_requests")
            a.emit(bytes.fromhex("f0 48 ff 00" if threaded_heap else "48 ff 00"))
            a.lea_rax_rip("gc_object_requested_bytes")
            a.emit(bytes.fromhex("f0 4c 01 10" if threaded_heap else "4c 01 10"))
        # Closed single-threaded programs deliberately do not initialize the
        # GS allocation context.  Bypass TLAB code at compile time instead of
        # treating Windows' otherwise arbitrary TEB user-pointer slot as ours.
        if not threaded_heap:
            # Unfragmented small-object bump path: no calls, metadata repair,
            # or partial accounting before all capacity/GC checks succeed.
            a.cmp_r64_imm("rcx", 248)
            a.jcc("a", "alloc_single_slow")
            a.mov_rax_rip_qword("gc_free_head")
            a.test_r64_r64("rax", "rax")
            a.jcc("ne", "alloc_single_slow")
            a.lea_r64_membase_disp("r11", "rcx", 15)
            a.and_r64_imm("r11", -8)
            a.mov_rax_rip_qword("gc_bytes_since")
            a.mov_r64_r64("r8", "rax")
            a.add_r64_r64("r8", "r11")
            a.mov_rax_rip_qword("gc_bytes_limit")
            a.cmp_r64_r64("r8", "rax")
            a.jcc("ae", "alloc_single_slow")
            a.mov_rax_rip_qword("gc_young_bytes_since")
            a.mov_r64_r64("r9", "rax")
            a.add_r64_r64("r9", "r11")
            a.mov_rax_rip_qword("gc_young_bytes_limit")
            a.cmp_r64_r64("r9", "rax")
            a.jcc("ae", "alloc_single_slow")
            a.mov_rax_rip_qword("heap_ptr")
            a.mov_r64_r64("rdx", "rax")
            a.mov_r64_r64("r10", "rax")
            a.add_r64_r64("r10", "r11")
            a.mov_rax_rip_qword("heap_end")
            a.cmp_r64_r64("r10", "rax")
            a.jcc("a", "alloc_single_slow")
            a.mov_r64_r64("rax", "r8")
            a.mov_rip_qword_rax("gc_bytes_since")
            a.mov_r64_r64("rax", "r9")
            a.mov_rip_qword_rax("gc_young_bytes_since")
            a.mov_r64_r64("rax", "r10")
            a.mov_rip_qword_rax("heap_ptr")
            a.mov_membase_disp_r64("rdx", 0, "r11")
            a.lea_r64_membase_disp("rax", "rdx", 8)
            a.ret()
            a.mark("alloc_single_slow")
            a.xor_r32_r32("edx", "edx")
            a.jmp("alloc_slow_internal")
        lid_tlab = self.new_label_id()
        l_tlab_refill = f"tlab_refill_{lid_tlab}"
        l_tlab_consume = f"tlab_consume_{lid_tlab}"
        l_tlab_return = f"tlab_return_{lid_tlab}"
        l_tlab_refill_consume = f"tlab_refill_consume_{lid_tlab}"
        l_tlab_refill_return = f"tlab_refill_return_{lid_tlab}"
        l_alloc_direct = f"alloc_direct_slow_{lid_tlab}"

        # r10 = aligned block bytes, including the GC header.
        a.mov_r64_r64("r10", "rcx")
        a.add_r64_imm("r10", GC_HEADER_SIZE + 7)
        a.and_r64_imm("r10", -8)
        a.cmp_r64_imm("r10", TLAB_MAX_OBJECT_SIZE)
        a.jcc("a", l_alloc_direct)

        a.mov_r11_gs_qword_28()
        a.test_r64_r64("r11", "r11")
        a.jcc("e", l_alloc_direct)
        a.mov_r64_membase_disp("rax", "r11", THREAD_TLAB_CURSOR_OFFSET)
        a.test_r64_r64("rax", "rax")
        a.jcc("e", l_tlab_refill)
        a.mov_r64_membase_disp("rdx", "r11", THREAD_TLAB_END_OFFSET)
        a.cmp_r64_r64("rax", "rdx")
        a.jcc("ae", l_tlab_refill)

        # r8 = available tail bytes; rcx = remainder after this allocation.
        a.mov_r64_r64("r8", "rdx")
        a.sub_r64_r64("r8", "rax")
        a.cmp_r64_r64("r8", "r10")
        a.jcc("b", l_tlab_refill)
        a.mov_r64_r64("rcx", "r8")
        a.sub_r64_r64("rcx", "r10")
        a.test_r64_r64("rcx", "rcx")
        a.jcc("e", l_tlab_consume)
        a.cmp_r64_imm("rcx", ALLOC_MIN_SPLIT)
        a.jcc("b", l_tlab_consume)

        # Keep the remainder parseable as a free block, but do not publish it
        # in gc_free_head while the owning thread can still bump through it.
        a.mov_r64_r64("rdx", "rax")
        a.add_r64_r64("rdx", "r10")
        a.or_r64_imm("rcx", GC_BLOCK_FREE_BIT)
        a.mov_membase_disp_r64("rdx", 0, "rcx")
        a.mov_membase_disp_r64("rax", 0, "r10")
        a.mov_membase_disp_r64("r11", THREAD_TLAB_CURSOR_OFFSET, "rdx")
        a.jmp(l_tlab_return)

        # A sub-minimum remainder is harmless tail slack in the allocated
        # block, matching the central free-list allocator's no-split rule.
        a.mark(l_tlab_consume)
        a.mov_membase_disp_r64("rax", 0, "r8")
        a.mov_membase_disp_r64("r11", THREAD_TLAB_CURSOR_OFFSET, "rdx")

        a.mark(l_tlab_return)
        a.add_rax_imm8(GC_HEADER_SIZE)
        # Publish the result in the existing four-slot handoff ring until the
        # caller installs its precise managed root.
        a.mov_r32_membase_disp("r10d", "r11", THREAD_HANDOFF_CURSOR_OFFSET)
        a.and_r64_imm("r10", 3)
        a.mov_mem_bis_r64("r11", "r10", 8, THREAD_HANDOFF_ROOT_BASE_OFFSET, "rax")
        a.inc_r32("r10d")
        a.mov_membase_disp_r32("r11", THREAD_HANDOFF_CURSOR_OFFSET, "r10d")
        a.ret()

        # Retire any undersized old tail, reserve a fresh central block, and
        # turn its first portion into the requested object.  The central path
        # pre-accounts the whole range for periodic/young GC pressure.
        a.mark(l_tlab_refill)
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64("rsp", 0x20, "r10")
        a.call("tlab_retire_internal")
        a.mov_rcx_imm32(TLAB_SIZE - GC_HEADER_SIZE)
        a.mov_r32_imm32("edx", 1)  # TLAB refill / young-allocation batch
        a.call("alloc_slow_internal")
        a.lea_r64_membase_disp("rdx", "rax", -GC_HEADER_SIZE)  # block header
        a.mov_r64_membase_disp("r10", "rsp", 0x20)
        a.mov_r64_membase_disp("rcx", "rdx", 0)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.mov_r11_gs_qword_28()
        a.mov_membase_disp_r64("r11", THREAD_TLAB_START_OFFSET, "rdx")
        a.mov_r64_r64("r8", "rdx")
        a.add_r64_r64("r8", "rcx")
        a.mov_membase_disp_r64("r11", THREAD_TLAB_END_OFFSET, "r8")
        a.mov_r64_r64("r9", "rcx")
        a.sub_r64_r64("r9", "r10")
        a.cmp_r64_imm("r9", ALLOC_MIN_SPLIT)
        a.jcc("b", l_tlab_refill_consume)
        a.mov_r64_r64("r8", "rdx")
        a.add_r64_r64("r8", "r10")
        a.mov_r64_r64("rcx", "r9")
        a.or_r64_imm("rcx", GC_BLOCK_FREE_BIT)
        a.mov_membase_disp_r64("r8", 0, "rcx")
        a.mov_membase_disp_r64("rdx", 0, "r10")
        a.mov_membase_disp_r64("r11", THREAD_TLAB_CURSOR_OFFSET, "r8")
        a.jmp(l_tlab_refill_return)

        a.mark(l_tlab_refill_consume)
        # RCX is the actual central block size and R8 is its end.
        a.mov_membase_disp_r64("rdx", 0, "rcx")
        a.mov_membase_disp_r64("r11", THREAD_TLAB_CURSOR_OFFSET, "r8")
        a.mark(l_tlab_refill_return)
        a.lea_r64_membase_disp("rax", "rdx", GC_HEADER_SIZE)
        a.add_rsp_imm8(0x38)
        a.ret()

        # Large objects bypass TLABs and retain exact central-allocation
        # accounting.  RDX=0 distinguishes them from batched refills.
        a.mark(l_alloc_direct)
        a.xor_r32_r32("edx", "edx")
        a.jmp("alloc_slow_internal")

        # ------------------------------------------------------------
        # TLAB retirement
        # ------------------------------------------------------------
        # This private helper returns a live free tail to gc_free_head.  If a
        # collection wins while fn_heap_enter parks us, the collector clears
        # all TLAB cursors and rebuilds the free list; the locked recheck then
        # avoids inserting the block twice.
        a.mark("tlab_retire_internal")
        if not threaded_heap:
            a.ret()
        lid_retire = self.new_label_id()
        l_retire_clear = f"tlab_retire_clear_{lid_retire}"
        l_retire_locked_empty = f"tlab_retire_locked_empty_{lid_retire}"
        l_retire_link = f"tlab_retire_link_{lid_retire}"
        l_retire_publish = f"tlab_retire_publish_{lid_retire}"
        l_retire_done = f"tlab_retire_done_{lid_retire}"
        a.sub_rsp_imm8(0x28)
        a.mov_r11_gs_qword_28()
        a.test_r64_r64("r11", "r11")
        a.jcc("e", l_retire_done)
        a.mov_r64_membase_disp("r8", "r11", THREAD_TLAB_CURSOR_OFFSET)
        a.mov_r64_membase_disp("r9", "r11", THREAD_TLAB_END_OFFSET)
        a.test_r64_r64("r8", "r8")
        a.jcc("e", l_retire_clear)
        a.cmp_r64_r64("r8", "r9")
        a.jcc("ae", l_retire_clear)
        if threaded_heap:
            a.call("fn_heap_enter")
        a.mov_r11_gs_qword_28()
        a.mov_r64_membase_disp("r8", "r11", THREAD_TLAB_CURSOR_OFFSET)
        a.mov_r64_membase_disp("r9", "r11", THREAD_TLAB_END_OFFSET)
        a.test_r64_r64("r8", "r8")
        a.jcc("e", l_retire_locked_empty)
        a.cmp_r64_r64("r8", "r9")
        a.jcc("ae", l_retire_locked_empty)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_START_OFFSET, 0, qword=True)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_CURSOR_OFFSET, 0, qword=True)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_END_OFFSET, 0, qword=True)
        a.mov_r64_r64("r10", "r9")
        a.sub_r64_r64("r10", "r8")
        # Account for explicitly retired private tails.
        if self._uses_gc_stats():
            a.mov_rax_rip_qword("gc_tlab_retired_bytes")
            a.add_r64_r64("rax", "r10")
            a.mov_rip_qword_rax("gc_tlab_retired_bytes")
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax("gc_free_miss_size")
        a.mov_rip_qword_rax("gc_free_search_size")
        a.mov_rax_rip_qword("gc_free_head")
        if self.heap_config.get('gc_concurrent'):
            a.or_r64_imm("r10", GC_BLOCK_FREE_BIT)
            a.mov_membase_disp_r64("r8", 0, "r10")
            a.mov_r64_r64("rax", "r8")
            a.call("fn_gc_free_push")
            a.jmp(l_retire_publish + "_done")
        # A central TLAB refill splits its range from the front of a free block
        # and leaves the right remainder at the list head.  When that head is
        # still adjacent, fold the private tail into it instead of retaining
        # two fragments until the next complete sweep.
        a.cmp_r64_r64("r9", "rax")
        a.jcc("ne", l_retire_link)
        a.mov_r64_membase_disp("rcx", "rax", 0)
        a.test_r64_imm32("rcx", GC_BLOCK_FREE_BIT)
        a.jcc("e", l_retire_link)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.add_r64_r64("r10", "rcx")
        a.mov_r64_membase_disp("rax", "rax", GC_OFF_NEXT_FREE)
        a.jmp(l_retire_publish)

        a.mark(l_retire_link)
        a.mark(l_retire_publish)
        a.or_r64_imm("r10", GC_BLOCK_FREE_BIT)
        a.mov_membase_disp_r64("r8", 0, "r10")
        a.mov_membase_disp_r64("r8", GC_OFF_NEXT_FREE, "rax")
        a.mov_r64_r64("rax", "r8")
        a.mov_rip_qword_rax("gc_free_head")
        a.mark(l_retire_publish + "_done")
        if threaded_heap:
            a.call("fn_heap_leave")
        a.jmp(l_retire_done)

        a.mark(l_retire_locked_empty)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_START_OFFSET, 0, qword=True)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_CURSOR_OFFSET, 0, qword=True)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_END_OFFSET, 0, qword=True)
        if threaded_heap:
            a.call("fn_heap_leave")
        a.jmp(l_retire_done)

        a.mark(l_retire_clear)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_START_OFFSET, 0, qword=True)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_CURSOR_OFFSET, 0, qword=True)
        a.mov_membase_disp_imm32("r11", THREAD_TLAB_END_OFFSET, 0, qword=True)
        a.mark(l_retire_done)
        a.add_rsp_imm8(0x28)
        a.ret()

        # ------------------------------------------------------------
        # Central slow allocator
        # ------------------------------------------------------------
        a.mark("alloc_slow_internal")

        # Win64 ABI: reserve 32B shadow space + locals, keep 16-byte alignment for calls.
        # Entry RSP is 8 mod 16. Sub 0x58 => 0 mod 16.
        a.sub_rsp_imm8(0x58)

        # save original requested payload bytes (RCX) for OOM diagnostics
        a.mov_r64_r64("rax", "rcx")
        a.mov_rsp_disp32_rax(0x38)
        # RDX is set by the public wrapper: 1 means the request reserves a
        # batch of young allocations for a TLAB, 0 means an ordinary object.
        a.mov_membase_disp_r64("rsp", 0x48, "rdx")
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
            if self.heap_config.get('gc_lock_profile'):
                # RDX was saved above: 1 denotes a TLAB refill, 0 a direct
                # central allocation. The marker is private to this thread.
                lid_profile = self.new_label_id()
                l_profile_direct = f'alloc_profile_direct_{lid_profile}'
                l_profile_ready = f'alloc_profile_ready_{lid_profile}'
                a.mov_r11_gs_qword_28()
                a.test_r64_r64('rdx', 'rdx')
                a.jcc('e', l_profile_direct)
                a.mov_r32_imm32('r10d', 1)
                a.jmp(l_profile_ready)
                a.mark(l_profile_direct)
                a.mov_r32_imm32('r10d', 2)
                a.mark(l_profile_ready)
                a.mov_membase_disp_r32('r11', THREAD_HEAP_PROFILE_KIND_OFFSET, 'r10d')
            a.call('fn_heap_enter')
            if self.heap_config.get('gc_lock_profile'):
                a.mov_r11_gs_qword_28()
                a.mov_membase_disp_imm32('r11', THREAD_HEAP_PROFILE_KIND_OFFSET, 0, qword=False)

        # ------------------------------------------------------------
        # Heap sanity / self-heal
        #
        # We've seen rare cases where heap_end / heap_reserve_end gets corrupted
        # very early (before the first real allocation), which makes the allocator
        # think the heap is exhausted. Repair obvious invariant violations here:
        #   heap_reserve_end > heap_base
        #   heap_end in [heap_base, heap_reserve_end]
        #   heap_ptr in [heap_base, heap_end]
        #
        # We can recompute ends from the remembered size globals and (re)commit
        # the initial range via VirtualAlloc(MEM_COMMIT).
        # ------------------------------------------------------------
        lid_fix = self.new_label_id()
        l_fix_ok = f"alloc_heap_ok_{lid_fix}"
        l_fix_do = f"alloc_heap_fix_{lid_fix}"
        l_fix_done = f"alloc_heap_fix_done_{lid_fix}"
        l_fix_res_ok = f"alloc_heap_fix_res_ok_{lid_fix}"
        l_fix_end_ok = f"alloc_heap_fix_end_ok_{lid_fix}"
        l_fix_ptr_ok = f"alloc_heap_fix_ptr_ok_{lid_fix}"

        # r10 = heap_base
        a.mov_rax_rip_qword("heap_base")
        a.mov_r64_r64("r10", "rax")
        # r11 = heap_reserve_end
        a.mov_rax_rip_qword("heap_reserve_end")
        a.mov_r64_r64("r11", "rax")

        # require reserve_end > base
        a.cmp_r64_r64("r11", "r10")
        a.jcc("a", l_fix_res_ok)
        a.jmp(l_fix_do)
        a.mark(l_fix_res_ok)

        # rax = heap_end
        a.mov_rax_rip_qword("heap_end")
        # require end >= base
        a.cmp_r64_r64("rax", "r10")
        a.jcc("ae", l_fix_end_ok)
        a.jmp(l_fix_do)
        a.mark(l_fix_end_ok)

        # require end <= reserve_end
        a.cmp_r64_r64("rax", "r11")
        a.jcc("be", l_fix_ptr_ok)
        a.jmp(l_fix_do)

        a.mark(l_fix_ptr_ok)
        # rdx = heap_ptr
        a.mov_rdx_rip_qword("heap_ptr")
        # require ptr >= base
        a.cmp_r64_r64("rdx", "r10")
        a.jcc("ae", l_fix_ok)
        a.jmp(l_fix_do)

        a.mark(l_fix_ok)
        # require ptr <= end (rax)
        a.cmp_r64_r64("rdx", "rax")
        a.jcc("be", l_fix_done)

        # fallthrough to fix
        a.mark(l_fix_do)

        # Recompute reserve_end = base + heap_reserve_bytes
        a.mov_rax_rip_qword("heap_reserve_bytes")
        a.add_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("heap_reserve_end")
        a.mov_r64_r64("r11", "rax")

        # Recompute end = base + commit_bytes (robust against corrupted heap_commit_bytes)
        # rdx = reserve_bytes = reserve_end - base
        a.mov_r64_r64("rdx", "r11")
        a.sub_r64_r64("rdx", "r10")

        # rax = commit_candidate (bytes)
        a.mov_rax_rip_qword("heap_commit_bytes")

        # if commit_candidate == 0 -> default
        a.test_r64_r64("rax", "rax")
        a.jcc("nz", f"alloc_heap_fix_commit_nonzero_{lid_fix}")
        a.jmp(f"alloc_heap_fix_commit_default_{lid_fix}")
        a.mark(f"alloc_heap_fix_commit_nonzero_{lid_fix}")

        # if commit_candidate <= reserve_bytes -> ok
        a.cmp_r64_r64("rax", "rdx")
        a.jcc("be", f"alloc_heap_fix_commit_ok_{lid_fix}")

        # default commit = min(HEAP_COMMIT_DEFAULT, reserve_bytes)
        a.mark(f"alloc_heap_fix_commit_default_{lid_fix}")
        a.mov_rax_imm64(HEAP_COMMIT_DEFAULT)
        a.cmp_r64_r64("rax", "rdx")
        a.jcc("be", f"alloc_heap_fix_commit_ok_{lid_fix}")
        a.mov_r64_r64("rax", "rdx")

        a.mark(f"alloc_heap_fix_commit_ok_{lid_fix}")
        # end = base + commit
        a.add_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("heap_end")

        # Fix heap_ptr into [base,end]
        a.mov_rdx_rip_qword("heap_ptr")
        a.cmp_r64_r64("rdx", "r10")
        a.jcc("ae", f"alloc_heap_fix_ptr_ge_base_{lid_fix}")
        a.mov_r64_r64("rdx", "r10")
        a.mark(f"alloc_heap_fix_ptr_ge_base_{lid_fix}")
        a.cmp_r64_r64("rdx", "rax")
        a.jcc("be", f"alloc_heap_fix_ptr_le_end_{lid_fix}")
        a.mov_r64_r64("rdx", "rax")
        a.mark(f"alloc_heap_fix_ptr_le_end_{lid_fix}")
        a.mov_rip_qword_rdx("heap_ptr")

        # Ensure [base,end) is committed (idempotent)
        # VirtualAlloc(base, end-base, MEM_COMMIT, PAGE_READWRITE)
        a.mov_r64_r64("rcx", "r10")
        a.mov_r64_r64("rdx", "rax")
        a.sub_r64_r64("rdx", "r10")
        a.mov_r8d_imm32(0x1000)  # MEM_COMMIT
        a.mov_r9d_imm32(0x04)    # PAGE_READWRITE
        a.mov_rax_rip_qword("iat_VirtualAlloc")
        a.call_rax()
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", l_fix_done)
        # commit failed -> hard fail
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword("iat_ExitProcess")
        a.call_rax()

        a.mark(l_fix_done)

        # Restore RCX (requested payload bytes) for the actual allocation path
        a.mov_r64_membase_disp("rcx", "rsp", 0x38)

        # total = align8(payload + GC_HEADER_SIZE)  (in RCX)
        a.add_rcx_imm8(GC_HEADER_SIZE)
        a.add_rcx_imm8(7)
        a.and_r64_imm("rcx", -8)

        # locals:
        #   [rsp+0x20] total
        #   [rsp+0x28] prev (free-list)
        #   [rsp+0x30] tried_gc flag (0/1)
        #   [rsp+0x40] periodic_accounted flag (0/1)  (avoid double-count on alloc_retry)
        a.mov_r64_r64("rax", "rcx")
        a.mov_rsp_disp32_rax(0x20)
        a.mov_rax_imm64(0)
        a.mov_rsp_disp32_rax(0x30)

        a.mov_rax_imm64(0)
        a.mov_rsp_disp32_rax(0x40)

        lid0 = self.new_label_id()
        l_retry = f"alloc_retry_{lid0}"
        l_periodic_done = f"alloc_periodic_done_{lid0}"
        l_young_skip = f"alloc_young_skip_{lid0}"
        l_young_account = f"alloc_young_account_{lid0}"
        l_try_free = f"alloc_try_free_{lid0}"
        l_free_loop = f"alloc_free_loop_{lid0}"
        l_free_advance = f"alloc_free_adv_{lid0}"
        l_free_found = f"alloc_free_found_{lid0}"
        l_free_head = f"alloc_free_head_{lid0}"
        l_free_unlinked = f"alloc_free_unlinked_{lid0}"
        l_free_nosplit = f"alloc_free_nosplit_{lid0}"
        l_free_return = f"alloc_free_return_{lid0}"
        l_bump = f"alloc_bump_{lid0}"
        l_grow = f"alloc_grow_{lid0}"
        l_after_gc = f"alloc_after_gc_{lid0}"
        l_ok = f"alloc_ok_{lid0}"
        l_oom = f"alloc_oom_{lid0}"

        # Count each central request once, including prepaid batches, not retries.
        if self._uses_gc_stats():
            a.mov_rax_rip_qword("gc_central_requests")
            a.add_rax_imm8(1)
            a.mov_rip_qword_rax("gc_central_requests")
            a.mov_rax_rip_qword("gc_central_bytes")
            a.add_r64_r64("rax", "rcx")
            a.mov_rip_qword_rax("gc_central_bytes")
            a.mov_r64_membase_disp("rax", "rsp", 0x48)
            a.test_r64_r64("rax", "rax")
            a.jcc("e", l_retry + "_counted")
            a.mov_rax_rip_qword("gc_tlab_refills")
            a.add_rax_imm8(1)
            a.mov_rip_qword_rax("gc_tlab_refills")
            a.mark(l_retry + "_counted")
        a.mark(l_retry)

        # Reload total into RCX
        a.mov_r64_membase_disp("rcx", "rsp", 0x20)

        # ------------------------------------------------------------
        # Periodic GC trigger (allocation pressure)
        # ------------------------------------------------------------
        # Account allocation bytes once per fn_alloc call; alloc_retry must not double-count.
        a.mov_r64_membase_disp("r11", "rsp", 0x40)
        a.test_r64_r64("r11", "r11")
        a.jcc("nz", l_periodic_done)

        # gc_bytes_since += total
        a.mov_rax_rip_qword("gc_bytes_since")
        a.mov_r64_r64("rdx", "rax")
        a.add_r64_r64("rdx", "rcx")
        a.mov_r64_r64("rax", "rdx")
        a.mov_rip_qword_rax("gc_bytes_since")

        # Small-object pressure trigger: bias collections toward bursts of tiny
        # allocations that are likely to die young, while keeping the collector
        # semantics unchanged (still a full mark/sweep collection).
        a.mov_r64_membase_disp("r11", "rsp", 0x48)
        a.test_r64_r64("r11", "r11")
        a.jcc("ne", l_young_account)
        a.cmp_r64_imm("rcx", GC_YOUNG_OBJECT_MAX_BYTES)
        a.jcc("a", l_young_skip)
        a.mark(l_young_account)
        a.mov_rax_rip_qword("gc_young_bytes_since")
        a.mov_r64_r64("r10", "rax")
        a.add_r64_r64("r10", "rcx")
        a.mov_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("gc_young_bytes_since")
        a.mov_rax_rip_qword("gc_young_bytes_limit")
        a.cmp_r64_r64("r10", "rax")
        a.jcc("b", l_young_skip)
        a.call(periodic_collector)
        a.mov_r64_membase_disp("rcx", "rsp", 0x20)
        a.mov_rax_rip_qword("gc_bytes_since")
        a.mov_r64_r64("rdx", "rax")
        a.mark(l_young_skip)

        # if gc_bytes_since >= gc_bytes_limit: collect
        a.mov_rax_rip_qword("gc_bytes_limit")
        a.cmp_r64_r64("rdx", "rax")
        a.jcc("b", l_periodic_done)
        a.call(periodic_collector)

        a.mark(l_periodic_done)
        a.mov_rax_imm64(1)
        a.mov_rsp_disp32_rax(0x40)

        # Reload total into RCX (call may clobber)
        a.mov_r64_membase_disp("rcx", "rsp", 0x20)

        # ------------------------------------------------------------
        # 1) Try free list (first-fit)
        # ------------------------------------------------------------
        a.mark(l_try_free)
        if self.heap_config.get('gc_concurrent'):
            a.mov_r64_membase_disp("rdx", "rsp", 0x48)
            a.call("fn_gc_free_take")
            a.test_r64_r64("r8", "r8")
            a.jcc("e", l_bump)
            # Partial TLABs reserve their actual capacity. A request may have
            # reset pressure counters, so saturate rather than underflow them.
            a.mov_r64_membase_disp("r9", "rsp", 0x20)
            a.sub_r64_r64("r9", "rcx")
            a.jcc("e", l_free_unlinked)
            a.mov_membase_disp_r64("rsp", 0x20, "rcx")
            counters = ["gc_bytes_since", "gc_young_bytes_since"]
            if self._uses_gc_stats():
                counters.append("gc_central_bytes")
            for name in counters:
                a.mov_rax_rip_qword(name)
                a.cmp_r64_r64("rax", "r9")
                a.jcc("ae", l_try_free + "_adjust_" + name)
                a.mov_r64_r64("rax", "r9")
                a.mark(l_try_free + "_adjust_" + name)
                a.sub_r64_r64("rax", "r9")
                a.mov_rip_qword_rax(name)
            a.jmp(l_free_unlinked)
        a.mov_rax_rip_qword("gc_free_miss_size")
        a.test_r64_r64("rax", "rax")
        a.jcc("e", l_try_free + "_search")
        a.cmp_r64_r64("rcx", "rax")
        a.jcc("ae", l_bump)
        a.mark(l_try_free + "_search")

        # Try the head without cursor bookkeeping on the common successful
        # path. Only a failed head probe consults the exact-size prefix cache.
        a.mov_rax_rip_qword("gc_free_head")
        a.mov_r64_r64("r8", "rax")
        a.xor_r32_r32("eax", "eax")
        a.mov_rsp_disp32_rax(0x28)
        a.mark(l_free_loop)
        a.test_r64_r64("r8", "r8")
        a.jcc("z", l_bump)  # no free blocks -> bump
        # Measure actual free-list nodes examined.
        if self._uses_gc_stats():
            a.mov_rax_rip_qword("gc_free_probes")
            a.add_rax_imm8(1)
            a.mov_rip_qword_rax("gc_free_probes")

        # rdx = cur.block_size
        a.mov_r64_membase_disp("rdx", "r8", 0)
        a.and_r64_imm("rdx", GC_BLOCK_SIZE_MASK)

        # if block_size < total -> advance
        a.cmp_r64_r64("rdx", "rcx")
        a.jcc("b", l_free_advance)

        # found suitable block at r8
        a.jmp(l_free_found)

        a.mark(l_free_advance)
        # A zero predecessor means this was the initial head probe. A cached
        # predecessor skips only a prefix proven undersized for this exact
        # request. Every request still examines new split blocks at the head.
        a.mov_r64_membase_disp("rax", "rsp", 0x28)
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", l_free_advance + "_next")
        a.mov_rax_rip_qword("gc_free_search_size")
        a.cmp_r64_r64("rax", "rcx")
        a.jcc("ne", l_free_advance + "_next")
        a.mov_rax_rip_qword("gc_free_search_prev")
        a.mov_rsp_disp32_rax(0x28)
        a.mov_r64_membase_disp("r8", "rax", GC_OFF_NEXT_FREE)
        a.jmp(l_free_loop)
        a.mark(l_free_advance + "_next")
        # prev = cur
        a.mov_r64_r64("rax", "r8")
        a.mov_rsp_disp32_rax(0x28)
        # cur = cur.next_free
        a.mov_r64_membase_disp("r8", "r8", GC_OFF_NEXT_FREE)
        a.jmp(l_free_loop)

        a.mark(l_free_found)
        # r9 = next = cur.next_free
        a.mov_r64_membase_disp("r9", "r8", GC_OFF_NEXT_FREE)
        # r10 = prev
        a.mov_r64_membase_disp("r10", "rsp", 0x28)
        a.test_r64_r64("r10", "r10")
        a.jcc("z", l_free_head)

        # prev.next_free = next
        a.mov_membase_disp_r64("r10", GC_OFF_NEXT_FREE, "r9")
        a.mov_r64_r64("rax", "rcx")
        a.mov_rip_qword_rax("gc_free_search_size")
        a.mov_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("gc_free_search_prev")
        a.jmp(l_free_unlinked)

        a.mark(l_free_head)
        # gc_free_head = next
        a.mov_r64_r64("rax", "r9")
        a.mov_rip_qword_rax("gc_free_head")

        # A head allocation has no skipped prefix. Invalidate any cursor
        # from a different request before this block can be recycled.
        a.xor_r32_r32("eax", "eax")
        a.mov_rip_qword_rax("gc_free_search_size")
        a.mark(l_free_unlinked)

        # r11 = remainder = block_size - total
        a.mov_r64_r64("r11", "rdx")
        a.sub_r64_r64("r11", "rcx")

        # if remainder < ALLOC_MIN_SPLIT -> no split
        a.cmp_r64_imm("r11", ALLOC_MIN_SPLIT)
        a.jcc("b", l_free_nosplit)

        # Split:
        # new_free = cur + total
        a.mov_r64_r64("rdx", "r8")
        a.add_r64_r64("rdx", "rcx")  # rdx = new_free header

        # new_free.block_size = remainder
        a.or_r64_imm("r11", GC_BLOCK_FREE_BIT)
        a.mov_membase_disp_r64("rdx", 0, "r11")

        # push new_free to free-list head:
        if self.heap_config.get('gc_concurrent'):
            a.mov_r64_r64("rax", "rdx")
            a.call("fn_gc_free_push")
            a.mov_membase_disp_r64("r8", 0, "rcx")
            a.jmp(l_free_return)
        a.mov_rax_rip_qword("gc_free_head")
        a.mov_membase_disp_r64("rdx", GC_OFF_NEXT_FREE, "rax")  # new_free.next = old_head
        a.mov_r64_r64("rax", "rdx")
        a.mov_rip_qword_rax("gc_free_head")
        # shrink allocated block_size to total
        a.mov_membase_disp_r64("r8", 0, "rcx")
        a.jmp(l_free_return)

        a.mark(l_free_nosplit)
        # No split: the whole free block becomes the allocation, including the
        # small tail slack. Preserve the original block size in the header.
        a.mov_membase_disp_r64("r8", 0, "rdx")

        a.mark(l_free_return)

        # return payload ptr = cur + GC_HEADER_SIZE
        a.mov_r64_r64("rax", "r8")
        a.add_rax_imm8(GC_HEADER_SIZE)
        if threaded_heap:
            # Keep recent allocation results as per-thread handoff roots until
            # the caller publishes them into a precise stack/global root.
            a.mov_r11_gs_qword_28()
            a.mov_r32_membase_disp("r10d", "r11", 136)
            a.and_r64_imm("r10", 3)
            a.mov_mem_bis_r64("r11", "r10", 8, 88, "rax")
            a.inc_r32("r10d")
            a.mov_membase_disp_r32("r11", 136, "r10d")
        if threaded_heap:
            a.call('fn_heap_leave')
        a.add_rsp_imm8(0x58)
        a.ret()

        # ------------------------------------------------------------
        # 2) Bump allocate (commit-on-demand)
        # ------------------------------------------------------------
        a.mark(l_bump)
        a.mov_rax_rip_qword("gc_free_miss_size")
        a.test_r64_r64("rax", "rax")
        a.jcc("e", l_bump + "_remember")
        a.cmp_r64_r64("rcx", "rax")
        a.jcc("ae", l_bump + "_remember_done")
        a.mark(l_bump + "_remember")
        a.mov_r64_r64("rax", "rcx")
        a.mov_rip_qword_rax("gc_free_miss_size")
        a.mark(l_bump + "_remember_done")

        # rdx = header_base = heap_ptr
        a.mov_rax_rip_qword("heap_ptr")
        a.mov_rdx_rax()

        # r10 = new_ptr = header_base + total
        a.mov_r10_rax()
        a.add_r64_r64("r10", "rcx")

        # r11 = heap_end (committed_end)
        a.mov_rax_rip_qword("heap_end")
        a.mov_r64_r64("r11", "rax")

        # if new_ptr <= heap_end -> ok
        a.cmp_r64_r64("r10", "r11")
        a.jcc("be", l_ok)

        # ------------------------------------------------------------
        # Need to grow committed heap OR run an emergency GC
        # ------------------------------------------------------------
        a.mark(l_grow)

        # Virtual address space is already reserved. Commit the next configured
        # growth quantum before forcing a full-graph collection. Periodic GC
        # remains governed by gc_bytes_limit at the top of fn_alloc; collecting
        # at every committed boundary made --gc-limit ineffective for large
        # live graphs (for example a 369-MiB retained BSP with 16-MiB growth).
        a.mov_r64_r64("rcx", "r10")
        a.call("fn_heap_grow")
        a.test_r64_r64("rax", "rax")
        a.jcc("nz", l_retry)  # Growth successful -> retry free-list/bump

        # Growth can fail only at the reserved ceiling. Give GC one emergency
        # chance to recover unreachable blocks before reporting OOM.
        a.mov_r64_membase_disp("rax", "rsp", 0x30)
        a.test_r64_r64("rax", "rax")
        a.jcc("nz", l_oom)
        a.mov_rax_imm64(1)
        a.mov_rsp_disp32_rax(0x30)
        a.call("fn_gc_collect")
        a.jmp(l_retry)

        # OOM hard fail
        a.mark(l_oom)
        # --- OOM diagnostics ---
        # get stderr handle (STD_ERROR_HANDLE = -12)
        a.mov_rcx_imm32(-12)
        a.mov_rax_rip_qword("iat_GetStdHandle")
        a.call_rax()
        a.mov_rsp_disp32_rax(0x40)
        off, ln = self.rdata.labels["oom_hdr"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_hdr")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_requested"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_requested")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        a.mov_r64_membase_disp("rax", "rsp", 0x38)  # raw requested bytes
        a.shl_r64_imm8("rax", 3)
        a.or_r64_imm("rax", 1)  # TAG_INT
        # print tagged int currently in RAX via fn_int_to_dec + WriteFile
        a.mov_r64_r64("rcx", "rax")
        a.call("fn_int_to_dec")
        a.mov_r8d_edx()
        a.mov_r64_r64("rdx", "rax")
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_nl"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_nl")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_reserved"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_reserved")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        a.call("fn_heap_bytes_reserved")
        # print tagged int currently in RAX via fn_int_to_dec + WriteFile
        a.mov_r64_r64("rcx", "rax")
        a.call("fn_int_to_dec")
        a.mov_r8d_edx()
        a.mov_r64_r64("rdx", "rax")
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_nl"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_nl")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_committed"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_committed")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        a.call("fn_heap_bytes_committed")
        # print tagged int currently in RAX via fn_int_to_dec + WriteFile
        a.mov_r64_r64("rcx", "rax")
        a.call("fn_int_to_dec")
        a.mov_r8d_edx()
        a.mov_r64_r64("rdx", "rax")
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_nl"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_nl")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_used"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_used")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        a.call("fn_heap_bytes_used")
        # print tagged int currently in RAX via fn_int_to_dec + WriteFile
        a.mov_r64_r64("rcx", "rax")
        a.call("fn_int_to_dec")
        a.mov_r8d_edx()
        a.mov_r64_r64("rdx", "rax")
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        off, ln = self.rdata.labels["oom_nl"]
        a.mov_r64_membase_disp("rcx", "rsp", 0x40)  # handle
        a.lea_rdx_rip("oom_nl")
        a.mov_r8d_imm32(ln)
        a.lea_r64_membase_disp("r9", "rsp", 0x30)  # Valid stack pointer for lpNumberOfBytesWritten
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)  # lpOverlapped = NULL
        a.mov_rax_rip_qword("iat_WriteFile")
        a.call_rax()
        # --- end OOM diagnostics ---

        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword("iat_ExitProcess")
        a.call_rax()

        # bump ok: update heap_ptr and init header
        a.mark(l_ok)

        # heap_ptr = new_ptr
        a.mov_rax_r10()
        a.mov_rip_qword_rax("heap_ptr")

        # init header at [header_base]:
        #   [0] = block_size (total), low flag bits cleared for allocated blocks
        a.mov_membase_disp_r64("rdx", 0, "rcx")

        # return payload ptr = header_base + GC_HEADER_SIZE
        a.mov_r64_r64("rax", "rdx")
        a.add_rax_imm8(GC_HEADER_SIZE)
        if threaded_heap:
            a.mov_r11_gs_qword_28()
            a.mov_r32_membase_disp("r10d", "r11", 136)
            a.and_r64_imm("r10", 3)
            a.mov_mem_bis_r64("r11", "r10", 8, 88, "rax")
            a.inc_r32("r10d")
            a.mov_membase_disp_r32("r11", 136, "r10d")

        if threaded_heap:
            a.call('fn_heap_leave')
        a.add_rsp_imm8(0x58)
        a.ret()

    def ensure_gc_data(self) -> None:
        """
        Ensure required GC/heap globals exist in the .data section.

        Safe to call multiple times; it only creates missing labels.

        Creates:
        - gc_roots_head, gc_free_head
        - gc_bytes_since, gc_bytes_limit
        - gc_young_bytes_since, gc_young_bytes_limit
        - gc_tmp0..gc_tmp7
        - gc_mark_top, gc_mark_stack
        - gc_mark_bits_base, gc_mark_bits_end, gc_mark_bits_reserve_end
        - heap_base, heap_ptr, heap_end, heap_reserve_end, heap_min_end

        Correctness notes:
        - Any label referenced by generated assembly MUST be defined here (or elsewhere),
          otherwise the PE patcher will error with "Unknown patch target".
        """
        d = self.data
        bss = getattr(self, 'bss', None)

        # Shadow stack + free list
        if 'gc_roots_head' not in d.labels:
            # Naturally aligned scalar diagnostics are safe to sample from
            # another thread; multiple reads are not a transactional snapshot.
            d.pad_align(8)
            d.add_u64('gc_roots_head', 0)
        if 'gc_free_head' not in d.labels:
            d.add_u64('gc_free_head', 0)
        # Exact-size continuation cursor; invalidated when new holes appear.
        for name in ('gc_free_search_size', 'gc_free_search_prev', 'gc_mark_low_usage'):
            if name not in d.labels:
                d.add_u64(name, 0)

        # Optional allocation counters (soft trigger).  Command-line heap/GC
        # settings arrive through heap_config.  Historically --gc-limit and
        # --no-gc-periodic were parsed but these data initializers ignored the
        # values, leaving every executable at the 64 MiB / 8 MiB defaults.  A
        # large long-lived graph then paid a full mark/sweep every 8 MiB of
        # short-lived allocation.  Keep the old defaults when no option is
        # supplied, but make an explicit --gc-limit govern both full-GC
        # pressure counters, matching the runtime gc_set_limit() builtin.
        cfg = getattr(self, 'heap_config', None) or {}
        periodic_disabled = bool(cfg.get('gc_disable_periodic', False))
        configured_limit = cfg.get('gc_bytes_limit')
        periodic_limit = GC_DEFAULT_BYTES_LIMIT
        young_limit = GC_YOUNG_DEFAULT_BYTES_LIMIT
        if configured_limit is not None:
            periodic_limit = max(1, int(configured_limit))
            young_limit = periodic_limit
        if periodic_disabled:
            periodic_limit = GC_DISABLE_PERIODIC_LIMIT
            young_limit = GC_DISABLE_PERIODIC_LIMIT
        if 'gc_bytes_since' not in d.labels:
            d.add_u64('gc_bytes_since', 0)
        if 'gc_bytes_limit' not in d.labels:
            d.add_u64('gc_bytes_limit', periodic_limit)
        if 'gc_young_bytes_since' not in d.labels:
            d.add_u64('gc_young_bytes_since', 0)
        if 'gc_young_bytes_limit' not in d.labels:
            d.add_u64('gc_young_bytes_limit', young_limit)

        for name in self._gc_stat_labels():
            if name not in d.labels:
                value = int(not periodic_disabled and configured_limit is None) if name == 'gc_adaptive' else 0
                d.add_u64(name, value)
        for name in ('gc_pause_started', 'gc_pause_clock_value', 'gc_pause_frequency'):
            if name not in d.labels:
                d.add_u64(name, 0)
        if self.heap_config.get('gc_lock_profile'):
            for name in ('gc_lock_profile_frequency', 'gc_lock_profile_snapshot_start',
                         'gc_lock_profile_bitmap_start', 'gc_lock_profile_merge_start',
                         'gc_lock_profile_snapshot_phase_start'):
                if name not in d.labels:
                    d.add_u64(name, 0)
            if 'gc_lock_profile_data' not in d.labels:
                d.pad_align(8)
                # Eight categories, six qwords each. See gc_lock_stat().
                d.add_bytes('gc_lock_profile_data', b'\x00' * (8 * 6 * 8))
            if 'gc_lock_profile_outliers' not in d.labels:
                d.pad_align(8)
                # Last 16 >=2 ms events per category: (duration, end QPC tick).
                d.add_bytes('gc_lock_profile_outliers', b'\x00' * (8 * 16 * 2 * 8))
        if 'gc_free_miss_size' not in d.labels:
            d.add_u64('gc_free_miss_size', 0)

        # Temp roots (important: must not look like TAG_PTR=0)
        for i in range(8):
            name = f'gc_tmp{i}'
            if name not in d.labels:
                d.add_u64(name, enc_void())

        # Mark stack (iterative)
        if 'gc_mark_top' not in d.labels:
            d.add_u64('gc_mark_top', 0)
        if 'gc_mark_bits_base' not in d.labels:
            d.add_u64('gc_mark_bits_base', 0)
        if 'gc_mark_bits_end' not in d.labels:
            d.add_u64('gc_mark_bits_end', 0)
        if 'gc_mark_bits_reserve_end' not in d.labels:
            d.add_u64('gc_mark_bits_reserve_end', 0)

        # Heap globals (used by allocator / heap grow paths)
        if 'heap_base' not in d.labels:
            d.add_u64('heap_base', 0)
        if 'heap_ptr' not in d.labels:
            d.add_u64('heap_ptr', 0)
        if 'heap_end' not in d.labels:
            d.add_u64('heap_end', 0)
        if 'heap_reserve_end' not in d.labels:
            d.add_u64('heap_reserve_end', 0)
        if 'heap_min_end' not in d.labels:
            d.add_u64('heap_min_end', 0)

        # Remember initial heap sizes for diagnostics / self-healing
        if 'heap_commit_bytes' not in d.labels:
            d.add_u64('heap_commit_bytes', 0)
        if 'heap_reserve_bytes' not in d.labels:
            d.add_u64('heap_reserve_bytes', 0)

        # The worklist lives outside the managed heap: GC growth cannot recurse.
        if bss is not None:
            if 'gc_mark_stack_base' not in bss.labels:
                bss.reserve('gc_mark_stack_base', 8, align=8)
        elif 'gc_mark_stack_base' not in d.labels:
            d.add_u64('gc_mark_stack_base', 0)

    def emit_runtime_alignment(self) -> None:
        """Isolate hot runtime entries/loops on a 32-byte instruction-fetch boundary."""
        base = int((getattr(self, 'heap_config', None) or {}).get('cg_object_text_base', 0))
        while (base + self.asm.pos) & 31:
            self.asm.nop()

    def _emit_gc_satb_leaf_call(self):
        """Bypass ordinary call spills: this leaf preserves registers and never polls.

        Barrier pushes temporarily move RSP. A normal expression-temp spill here
        would address the caller's frame at the wrong offset and corrupt it.
        """
        callback = self.asm._before_call
        self.asm._before_call = None
        try:
            self.asm.call("fn_gc_satb_record")
        finally:
            self.asm._before_call = callback

    def _gc_stat_labels(self):
        """Reserve all indices, including disabled collector-specific metrics."""
        extra = ('gc_concurrent_completed', 'gc_concurrent_phase', 'gc_concurrent_pause_ticks',
                 'gc_concurrent_pause_max', 'gc_concurrent_overflows', 'gc_concurrent_marked')
        totals = ('gc_object_requests', 'gc_object_requested_bytes', 'gc_pause_total_ns',
                  'gc_pause_max_ns', 'gc_pause_last_ns')
        return GC_STAT_LABELS + extra + totals

    def emit_gc_pause_clock(self, prefix):
        """Read a monotonic clock without managed allocation; collector regs are saved."""
        a = self.asm
        failed, done = prefix + '_failed', prefix + '_done'
        if self.is_elf_target:
            # Linux x86-64 clock_gettime(CLOCK_MONOTONIC, stack timespec).
            a.mov_r32_imm32('edi', 1)
            a.lea_r64_membase_disp('rsi', 'rsp', 8)
            a.mov_rax_imm64(228)
            a.emit(bytes.fromhex('0f 05'))
            a.test_r64_r64('rax', 'rax')
            a.jcc('ne', failed)
            a.mov_r64_membase_disp('rax', 'rsp', 8)
            a.imul_r64_r64_imm('rax', 'rax', 1000000000)
            a.mov_r64_membase_disp('r10', 'rsp', 16)
            a.add_r64_r64('rax', 'r10')
        else:
            a.mov_rax_rip_qword('gc_pause_frequency')
            a.test_r64_r64('rax', 'rax')
            a.jcc('ne', prefix + '_frequency_ready')
            a.lea_r64_rip('rcx', 'gc_pause_frequency')
            a.mov_rax_rip_qword('iat_QueryPerformanceFrequency')
            a.call_rax()
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', failed)
            a.mark(prefix + '_frequency_ready')
            a.lea_r64_rip('rcx', 'gc_pause_clock_value')
            a.mov_rax_rip_qword('iat_QueryPerformanceCounter')
            a.call_rax()
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', failed)
            a.mov_rax_rip_qword('gc_pause_clock_value')
        a.jmp(done)
        a.mark(failed)
        a.xor_r32_r32('eax', 'eax')
        a.mark(done)

    def emit_gc_pause_finish(self):
        """Record collector work after rendezvous and before mutators resume."""
        a = self.asm
        self.emit_gc_pause_clock('gc_pause_end_clock')
        a.mov_r64_r64('r10', 'rax')
        a.mov_rax_rip_qword('gc_pause_started')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'gc_pause_record_done')
        a.cmp_r64_r64('r10', 'rax')
        a.jcc('b', 'gc_pause_record_done')
        a.sub_r64_r64('r10', 'rax')
        a.mov_r64_r64('rax', 'r10')
        if not self.is_elf_target:
            # Convert the elapsed interval, not absolute QPC uptime. The wide
            # product avoids overflow even for unusually long collections.
            a.lea_r11_rip('gc_pause_frequency')
            a.mov_r64_membase_disp('r10', 'r11', 0)
            a.test_r64_r64('r10', 'r10')
            a.jcc('e', 'gc_pause_record_done')
            a.mov_rcx_imm32(1000000000)
            a.mul_r64('rcx')
            a.div_r64('r10')
        a.mov_rip_qword_rax('gc_pause_last_ns')
        a.mov_r64_r64('rdx', 'rax')
        a.mov_rax_rip_qword('gc_pause_total_ns')
        a.add_r64_r64('rax', 'rdx')
        a.mov_rip_qword_rax('gc_pause_total_ns')
        a.mov_rax_rip_qword('gc_pause_max_ns')
        a.cmp_r64_r64('rax', 'rdx')
        a.jcc('ae', 'gc_pause_record_done')
        a.mov_r64_r64('rax', 'rdx')
        a.mov_rip_qword_rax('gc_pause_max_ns')
        a.mark('gc_pause_record_done')

    def emit_gc_write_barrier(self, base, displacement):
        """Log one overwritten tagged field while preserving registers and FLAGS."""
        a = self.asm
        if bool(self.heap_config.get("gc_concurrent", False)) == False:
            return
        self.used_helpers.add("fn_gc_satb_record")
        a.emit(bytes.fromhex("9c"))
        a.push_reg("rax")
        a.mov_r64_membase_disp("rax", base, displacement)
        self._emit_gc_satb_leaf_call()
        a.pop_reg("rax")
        a.emit(bytes.fromhex("9d"))
        return

    def emit_gc_write_barrier_index(self, base, index, displacement):
        """Log one indexed array slot before storing the replacement value."""
        a = self.asm
        if bool(self.heap_config.get("gc_concurrent", False)) == False:
            return
        self.used_helpers.add("fn_gc_satb_record")
        a.emit(bytes.fromhex("9c"))
        a.push_reg("rax")
        a.mov_r64_mem_bis("rax", base, index, 8, displacement)
        self._emit_gc_satb_leaf_call()
        a.pop_reg("rax")
        a.emit(bytes.fromhex("9d"))
        return

    # Preserve every destination reference before copyArray overwrites a range.
    # This helper has no safepoints; a new snapshot cannot begin halfway through
    # the inactive fast path or between logging and the following bulk copy.
    def emit_gc_write_barrier_range(self):
        """Log destination slots before an allocation-free copyArray bulk write."""
        a = self.asm
        if bool(self.heap_config.get("gc_concurrent", False)) == False:
            return
        self.used_helpers.add("fn_gc_satb_record")
        lid = self.new_label_id()
        a.emit(bytes.fromhex("9c"))
        a.push_reg("rax")
        a.push_reg("rcx")
        a.push_reg("r9")
        a.mov_rax_rip_qword("gc_satb_active")
        a.test_r64_r64("rax", "rax")
        a.jcc("e", "satb_range_done_" + str(lid))
        a.mov_r64_r64("r9", "r8")
        a.shr_r64_imm8("r9", 3)
        a.mark("satb_range_loop_" + str(lid))
        a.test_r64_r64("r9", "r9")
        a.jcc("e", "satb_range_done_" + str(lid))
        a.mov_r64_membase_disp("rax", "rcx", 0)
        self._emit_gc_satb_leaf_call()
        a.add_r64_imm("rcx", 8)
        a.dec_r64("r9")
        a.jmp("satb_range_loop_" + str(lid))
        a.mark("satb_range_done_" + str(lid))
        a.pop_reg("r9")
        a.pop_reg("rcx")
        a.pop_reg("rax")
        a.emit(bytes.fromhex("9d"))
        return

    def emit_gc_concurrent_pause_begin(self):
        """Start a timed world-stop handshake with the heap monitor already held."""
        a = self.asm
        a.lea_r64_rip("rcx", "gc_concurrent_pause_start")
        a.mov_rax_rip_qword("iat_QueryPerformanceCounter")
        a.call_rax()
        a.call("fn_gc_world_stop")
        return

    def emit_gc_concurrent_pause_end(self):
        """Account handshake ticks, resume managed threads and release the monitor."""
        a = self.asm
        lid = self.new_label_id()
        a.lea_r64_membase_disp("rcx", "rsp", 0x20)
        a.mov_rax_rip_qword("iat_QueryPerformanceCounter")
        a.call_rax()
        a.mov_r64_membase_disp("rdx", "rsp", 0x20)
        a.mov_rax_rip_qword("gc_concurrent_pause_start")
        a.sub_r64_r64("rdx", "rax")
        a.mov_rax_rip_qword("gc_concurrent_pause_ticks")
        a.add_r64_r64("rax", "rdx")
        a.mov_rip_qword_rax("gc_concurrent_pause_ticks")
        a.mov_rax_rip_qword("gc_concurrent_pause_max")
        a.cmp_r64_r64("rdx", "rax")
        a.jcc("be", "gc_pause_max_done_" + str(lid))
        a.mov_rip_qword_rdx("gc_concurrent_pause_max")
        a.mark("gc_pause_max_done_" + str(lid))
        a.call("fn_gc_world_resume")
        a.call("fn_heap_leave")
        return

    # Emit mark/sweep collection. The default stops the world throughout; the
    # optional SATB worker resumes it after roots and sweeps an isolated frontier.
    def emit_gc_reuse_test(self, pointer, target):
        """Branch for a snapshot-free address, clobbering only RAX/R8/R9/flags."""
        a = self.asm
        done = "gc_reuse_test_" + str(self.new_label_id())
        # The minimum also disables all bitmap reads on metadata OOM.
        a.mov_rax_rip_qword("gc_reuse_min")
        a.cmp_r64_r64(pointer, "rax")
        a.jcc("b", done)
        a.mov_r64_r64("r8", pointer)
        a.mov_rax_rip_qword("heap_base")
        a.sub_r64_r64("r8", "rax")
        a.shr_r64_imm8("r8", 3)
        a.mov_r64_r64("r9", "r8")
        a.shr_r64_imm8("r9", 6)
        a.mov_rax_rip_qword("gc_reuse_bits")
        a.mov_r64_mem_bis("rax", "rax", "r9", 8, 0)
        a.bt_r64_r64("rax", "r8")
        a.jcc("b", target)
        a.mark(done)

    def emit_gc_collect_function(self):
        """Emit a full-stop cycle or the SATB worker's isolated-frontier cycle."""
        a = self.asm
        self.ensure_gc_data()
        if hasattr(self, "rdata"):
            if "gc_ms_overflow" not in self.rdata.labels:
                self.rdata.add_str("gc_ms_overflow", "ERROR: GC mark stack overflow\n", add_newline=False)
        threaded_gc = self.native_threads_possible
        concurrent_gc = bool(self.heap_config.get("gc_concurrent", False))
        measure_pause = self._uses_gc_stats() and not concurrent_gc and self.target in ("linux-x64", "windows-x64")
        if measure_pause and not self.is_elf_target:
            self.add_import_symbol('kernel32.dll', 'QueryPerformanceCounter')
            self.add_import_symbol('kernel32.dll', 'QueryPerformanceFrequency')
        collector_label = "fn_gc_collect"
        sweep_frontier_label = "heap_ptr"
        free_head_label = "gc_free_head"
        if concurrent_gc:
            collector_label = "fn_gc_concurrent_cycle"
            sweep_frontier_label = "gc_concurrent_frontier"
            free_head_label = "gc_concurrent_free_head"
            self.used_helpers.add("fn_gc_satb_pop")
        shrink_enabled = bool(self.heap_config.get("shrink_enabled", False))
        shrink_threshold = int(self.heap_config.get("shrink_threshold_bytes", 0))
        # Match Python's `configured_value or 4 MiB` semantics. A missing entry is
        # represented as integer zero by the compact self-hosted config reader.
        if shrink_threshold <= 0:
            shrink_threshold = 4 << 20
        if threaded_gc:
            self.used_helpers.add("fn_heap_enter")
            self.used_helpers.add("fn_heap_leave")
            self.used_helpers.add("fn_gc_world_stop")
            self.used_helpers.add("fn_gc_world_resume")
        a.mark(collector_label)

        # Preserve non-volatile regs used by collector.
        a.push_rbx()
        a.push_rbp()
        a.push_reg("rsi")
        a.push_r12()
        a.push_r13()
        a.push_r14()
        a.push_r15()
        a.push_reg("rdi")
        a.sub_rsp_imm8(0x28)
        if threaded_gc:
            a.call("fn_heap_enter")
            if concurrent_gc:
                # The central free list and frontier are frozen by the heap
                # monitor. Private TLAB allocations may continue while this
                # immutable exclusion snapshot is prepared.
                self.emit_gc_lock_profile_begin('gc_lock_profile_snapshot_start')
                a.mov_rax_rip_qword("heap_ptr")
                a.mov_rip_qword_rax("gc_concurrent_frontier")
                self.used_helpers.update(["fn_gc_reuse_snapshot", "fn_gc_reuse_end", "fn_gc_reuse_publish"])
                a.call("fn_gc_reuse_snapshot")
                self.emit_gc_lock_profile_finish('gc_lock_profile_snapshot_start', 2)
                # Only this collector reads or writes the mark bitmap. Clear
                # its used prefix before asking mutators to park; existing
                # private TLAB allocations may continue under this monitor.
                self.emit_gc_lock_profile_begin('gc_lock_profile_bitmap_start')
                a.mov_rax_rip_qword("heap_base")
                a.mov_r64_r64("rbp", "rax")
                a.mov_rax_rip_qword("gc_mark_bits_base")
                a.mov_r64_r64("rdi", "rax")
                a.mov_rax_rip_qword("heap_ptr")
                a.sub_r64_r64("rax", "rbp")
                a.add_r64_imm("rax", 63)
                a.shr_r64_imm8("rax", 6)
                a.mov_r64_r64("rcx", "rax")
                a.xor_r32_r32("eax", "eax")
                a.rep_stosb()
                self.emit_gc_lock_profile_finish('gc_lock_profile_bitmap_start', 3)
                self.emit_gc_concurrent_pause_begin()
            else:
                a.call("fn_gc_world_stop")

        if measure_pause:
            self.emit_gc_pause_clock('gc_pause_begin_clock')
            a.mov_rip_qword_rax('gc_pause_started')

        lid = self.new_label_id()
        L_MARK_VALUE = "gc_mark_value_" + str(lid)
        L_MARK_VALUE_RET = "gc_mark_value_ret_" + str(lid)
        L_BODY = "gc_body_" + str(lid)
        L_MARK_LOOP = "gc_mark_loop_" + str(lid)
        L_MARK_DONE = "gc_mark_done_" + str(lid)
        L_SCAN_ARRAY = "gc_scan_array_" + str(lid)
        L_SCAN_ARRAY_LOOP = "gc_scan_array_loop_" + str(lid)
        L_SCAN_ARRAY_DONE = "gc_scan_array_done_" + str(lid)
        L_SCAN_STRUCT = "gc_scan_struct_" + str(lid)
        L_SCAN_STRUCT_LOOP = "gc_scan_struct_loop_" + str(lid)
        L_SCAN_STRUCT_DONE = "gc_scan_struct_done_" + str(lid)
        L_SCAN_FUNCTION = "gc_scan_function_" + str(lid)
        L_SCAN_ENV = "gc_scan_env_" + str(lid)
        L_SCAN_ENV_LOCAL = "gc_scan_env_local_" + str(lid)
        L_SCAN_ENV_LOOP = "gc_scan_env_loop_" + str(lid)
        L_SCAN_ENV_DONE = "gc_scan_env_done_" + str(lid)
        L_SCAN_BOX = "gc_scan_box_" + str(lid)
        L_MS_OVERFLOW = "gc_mark_stack_overflow_" + str(lid)
        L_ROOT_FRAMES = "gc_root_frames_" + str(lid)
        L_ROOT_FRAME_LOOP = "gc_root_frame_loop_" + str(lid)
        L_ROOT_FRAME_SLOTS = "gc_root_frame_slots_" + str(lid)
        L_ROOT_FRAME_SLOTS_LOOP = "gc_root_frame_slots_loop_" + str(lid)
        L_ROOT_FRAME_NEXT = "gc_root_frame_next_" + str(lid)
        L_CONTEXT_LOOP = "gc_context_loop_" + str(lid)
        L_CONTEXT_NEXT = "gc_context_next_" + str(lid)
        L_SWEEP_LOOP = "gc_sweep_loop_" + str(lid)
        L_SWEEP_LIVE = "gc_sweep_live_" + str(lid)
        L_SWEEP_DEAD = "gc_sweep_dead_" + str(lid)
        L_SWEEP_DONE = "gc_sweep_done_" + str(lid)
        L_REBUILD_LOOP = "gc_rebuild_loop_" + str(lid)
        L_REBUILD_LIVE = "gc_rebuild_live_" + str(lid)
        L_REBUILD_NEXT = "gc_rebuild_next_" + str(lid)
        L_REBUILD_DONE = "gc_rebuild_done_" + str(lid)
        L_REBUILD2_LOOP = "gc_rebuild2_loop_" + str(lid)
        L_REBUILD2_LIVE = "gc_rebuild2_live_" + str(lid)
        L_REBUILD2_NEXT = "gc_rebuild2_next_" + str(lid)
        L_REBUILD2_DONE = "gc_rebuild2_done_" + str(lid)
        L_REBUILD2_AFTER = "gc_rebuild2_after_" + str(lid)
        L_COAL_LOOP = "gc_coal_loop_" + str(lid)
        L_COAL_DONE = "gc_coal_done_" + str(lid)
        L_COAL2_LOOP = "gc_coal2_loop_" + str(lid)
        L_COAL2_DONE = "gc_coal2_done_" + str(lid)
        L_TRIM_SKIP = "gc_trim_skip_" + str(lid)
        L_TRIM_DONE = "gc_trim_done_" + str(lid)

        if concurrent_gc:
            # Existing free ranges remain excluded, including later splits.
            a.xor_r32_r32("eax", "eax")
            for name in ["gc_concurrent_free_head", "gc_concurrent_free_tail", "gc_satb_count", "gc_satb_overflow", "gc_concurrent_marked"]:
                a.mov_rip_qword_rax(name)
        # Reset collection-local counters while holding the heap/world monitor.
        a.mov_rax_rip_qword("gc_collections")
        a.add_rax_imm8(1)
        a.mov_rip_qword_rax("gc_collections")
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax("gc_live_bytes")
        a.mov_rip_qword_rax("gc_last_reclaimed")
        a.mov_rip_qword_rax("gc_largest_free")
        a.mov_rip_qword_rax("gc_mark_peak")
        a.mov_rip_qword_rax("gc_free_miss_size")
        a.mov_rip_qword_rax("gc_free_search_size")
        a.mov_rip_qword_rax("gc_purged_bytes")
        # Stable OS-reserved worklist address, committed on demand.
        a.mov_rax_rip_qword("gc_mark_stack_base")
        a.mov_r64_r64("r12", "rax")
        a.mov_rax_rip_qword("heap_base")
        a.mov_r64_r64("rbp", "rax")
        a.mov_rax_rip_qword("gc_mark_bits_base")
        a.mov_r64_r64("rsi", "rax")

        # A fresh bitmap is essential: stale bits from plausible interior
        # pointers can become real headers after a free-list split. Concurrent
        # collection already cleared it before the world-stop handshake.
        if not concurrent_gc:
            a.mov_rax_rip_qword("heap_ptr")
            a.sub_r64_r64("rax", "rbp")
            a.add_r64_imm("rax", 63)
            a.shr_r64_imm8("rax", 6)
            a.mov_r64_r64("rcx", "rax")
            a.mov_r64_r64("rdi", "rsi")
            a.xor_r32_r32("eax", "eax")
            a.rep_stosb()

        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax("gc_mark_top")

        # Jump over local helper body.
        a.jmp(L_BODY)

        concurrent_gc_bound_label = "heap_end"
        if concurrent_gc:
            concurrent_gc_bound_label = "gc_concurrent_frontier"

        # local helper: mark tagged value in RAX
        self.emit_runtime_alignment()
        a.mark(L_MARK_VALUE)
        # The tag test preserves RAX and avoids the copy/mask dependency chain.
        a.test_r64_imm32("rax", 7)
        a.jcc("ne", L_MARK_VALUE_RET)

        a.mov_r64_r64("r11", "rax")
        a.mov_r64_r64("rdx", "r11")

        a.lea_r64_membase_disp("rax", "rbp", GC_HEADER_SIZE)
        a.cmp_r64_r64("rdx", "rax")
        a.jcc("b", L_MARK_VALUE_RET)

        a.mov_rax_rip_qword(concurrent_gc_bound_label)
        a.cmp_r64_r64("rdx", "rax")
        a.jcc("ae", L_MARK_VALUE_RET)

        a.sub_r64_imm("rdx", GC_HEADER_SIZE)
        if concurrent_gc:
            # Do not even read a protected header: a mutator may be splitting
            # it or initializing a new object while the worker traces roots.
            self.emit_gc_reuse_test("rdx", L_MARK_VALUE_RET)
            a.mov_rax_rip_qword(concurrent_gc_bound_label)
        # A value reached through another edge has already been checked and
        # traced. Test its bitmap bit before touching the object header again.
        # The word and index stay live across validation for the first visit.
        a.mov_r64_r64("r8", "rdx")
        a.sub_r64_r64("r8", "rbp")
        a.shr_r64_imm8("r8", 3)
        a.mov_r64_r64("r9", "r8")
        a.shr_r64_imm8("r9", 6)
        a.mov_r64_mem_bis("rcx", "rsi", "r9", 8, 0)
        a.bt_r64_r64("rcx", "r8")
        a.jcc("b", L_MARK_VALUE_RET)
        a.mov_r64_membase_disp("r10", "rdx", 0)
        a.test_r64_imm32("r10", GC_BLOCK_FREE_BIT)
        a.jcc("ne", L_MARK_VALUE_RET)

        a.and_r64_imm("r10", GC_BLOCK_SIZE_MASK)
        a.cmp_r64_imm("r10", GC_HEADER_SIZE + 8)
        a.jcc("b", L_MARK_VALUE_RET)
        a.add_r64_r64("r10", "rdx")
        a.cmp_r64_r64("r10", "rdx")
        a.jcc("b", L_MARK_VALUE_RET)
        # Reuse heap_end from the bounds check: no call or allocation intervenes.
        a.cmp_r64_r64("r10", "rax")
        a.jcc("a", L_MARK_VALUE_RET)

        # One bit per 8 heap bytes. Register BTS masks the index modulo 64;
        # page-aligned bitmap commitment covers the final aligned word as well.
        # Only the collector writes mark bits, including in concurrent mode.
        a.bts_r64_r64("rcx", "r8")
        a.mov_mem_bis_r64("rsi", "r9", 8, 0, "rcx")
        # Only pointer-bearing objects need worklist entries; leaves remain marked.
        a.movzx_r32_membase_disp("ecx", "r11", 0)
        a.cmp_r32_imm("ecx", OBJ_ARRAY)
        a.jcc("e", L_MARK_VALUE + "_push")
        a.cmp_r32_imm("ecx", OBJ_STRUCT)
        a.jcc("e", L_MARK_VALUE + "_push")
        a.cmp_r32_imm("ecx", OBJ_CLOSURE)
        a.jcc("e", L_MARK_VALUE + "_push")
        a.cmp_r32_imm("ecx", OBJ_ENV)
        a.jcc("e", L_MARK_VALUE + "_push")
        a.cmp_r32_imm("ecx", OBJ_ENV_LOCAL)
        a.jcc("e", L_MARK_VALUE + "_push")
        a.cmp_r32_imm("ecx", OBJ_BOX)
        a.jcc("e", L_MARK_VALUE + "_push")
        if threaded_gc:
            a.cmp_r32_imm("ecx", OBJ_THREAD)
            a.jcc("e", L_MARK_VALUE + "_push")
        a.jmp(L_MARK_VALUE_RET)
        a.mark(L_MARK_VALUE + "_push")

        a.mov_rax_rip_qword("gc_mark_top")
        a.mov_r64_r64("r10", "rax")
        a.mov_rax_rip_qword("gc_mark_capacity")
        a.cmp_r64_r64("r10", "rax")
        a.jcc("b", L_MARK_VALUE + "_capacity_ok")
        a.cmp_r64_imm("r10", GC_MARK_STACK_QWORDS)
        a.jcc("ae", L_MS_OVERFLOW)
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64("rsp", 0x20, "r10")
        a.mov_membase_disp_r64("rsp", 0x28, "r11")
        a.shl_rax_imm8(3)
        a.mov_r64_r64("rdx", "rax")
        a.mov_r64_r64("rcx", "r12")
        a.add_r64_r64("rcx", "rax")
        a.mov_r8d_imm32(0x1000)
        a.mov_r9d_imm32(4)
        a.mov_rax_rip_qword("iat_VirtualAlloc")
        a.call_rax()
        a.test_r64_r64("rax", "rax")
        a.jcc("ne", L_MARK_VALUE + "_grown")
        a.add_rsp_imm8(0x38)
        a.jmp(L_MS_OVERFLOW)
        a.mark(L_MARK_VALUE + "_grown")
        a.mov_r64_membase_disp("r10", "rsp", 0x20)
        a.mov_r64_membase_disp("r11", "rsp", 0x28)
        a.add_rsp_imm8(0x38)
        a.mov_rax_rip_qword("gc_mark_capacity")
        a.shl_rax_imm8(1)
        a.mov_rip_qword_rax("gc_mark_capacity")
        a.mark(L_MARK_VALUE + "_capacity_ok")

        a.mov_mem_bis_r64("r12", "r10", 8, 0, "r11")
        a.inc_r64("r10")
        a.mov_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("gc_mark_top")

        # Peak is sampled before popping, after each monotonic run of pushes.
        a.mark(L_MARK_VALUE_RET)
        a.ret()

        a.mark(L_MS_OVERFLOW)
        if hasattr(self, "rdata"):
            ln = self.rdata.labels["gc_ms_overflow"][1]
            a.mov_rcx_imm32(-12)
            a.mov_rax_rip_qword("iat_GetStdHandle")
            a.call_rax()
            a.mov_r64_r64("rcx", "rax")
            a.lea_rdx_rip("gc_ms_overflow")
            a.mov_r8d_imm32(ln)
            a.lea_r64_membase_disp("r9", "rsp", 0x28)
            a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
            a.mov_rax_rip_qword("iat_WriteFile")
            a.call_rax()
        a.mov_rcx_imm32(1)
        a.mov_rax_rip_qword("iat_ExitProcess")
        a.call_rax()

        a.mark(L_BODY)
        # R15 holds the pending-work peak throughout marking; RBX counts roots.
        a.xor_r32_r32("r15d", "r15d")

        # Shared runtime-helper scratch remains part of the precise root set.
        for i in range(0, 7 + 1):
            a.mov_rax_rip_qword("gc_tmp" + str(i))
            a.call(L_MARK_VALUE)

        # Roots: global slots
        if isinstance(self.global_slots, list) and len(self.global_slots) > 0:
            for gi in range(0, len(self.global_slots) - 1 + 1):
                glb = self.global_slots[gi]
                if not isinstance(glb, str) or glb == "":
                    continue
                a.mov_rax_rip_qword(glb)
                a.call(L_MARK_VALUE)

        # Native modules register private global slots before initialization.
        # The list can grow without baking a DLL's private root count into the
        # host, so replacing a compatible DLL preserves collector reachability.
        if 'ml_native_roots_head' in self.data.labels:
            a.mov_rax_rip_qword('ml_native_roots_head')
            a.mov_r64_r64('r13', 'rax')
            a.mark(L_BODY + '_native_roots')
            a.test_r64_r64('r13', 'r13')
            a.jcc('e', L_ROOT_FRAMES)
            a.mov_r64_membase_disp('r14', 'r13', 8)
            a.mov_r64_membase_disp('rbx', 'r13', 16)
            a.mark(L_BODY + '_native_root_slot')
            a.test_r64_r64('rbx', 'rbx')
            a.jcc('e', L_BODY + '_native_roots_next')
            a.mov_r64_membase_disp('rax', 'r14', 0)
            a.mov_r64_membase_disp('rax', 'rax', 0)
            a.call(L_MARK_VALUE)
            a.add_r64_imm('r14', 8)
            a.dec_r64('rbx')
            a.jmp(L_BODY + '_native_root_slot')
            a.mark(L_BODY + '_native_roots_next')
            a.mov_r64_membase_disp('r13', 'r13', 0)
            a.jmp(L_BODY + '_native_roots')

        a.mark(L_ROOT_FRAMES)
        if threaded_gc:
            a.mov_rax_rip_qword("thread_contexts_head")
            a.mov_r64_r64("rdi", "rax")
            a.mark(L_CONTEXT_LOOP)
            a.test_r64_r64("rdi", "rdi")
            a.jcc("e", L_MARK_LOOP + "_entry")
            # The registry is weak for inactive objects. A native epilogue can
            # outlive the inactive publication: retain the context until the OS
            # has actually signalled completion. Never wait for a running worker.
            a.mov_r32_membase_disp("eax", "rdi", 128)
            a.cmp_r32_imm("eax", 3)
            a.jcc("ne", L_CONTEXT_LOOP + "_active")
            a.mov_r64_membase_disp("rcx", "rdi", 8)
            a.test_r64_r64("rcx", "rcx")
            a.jcc("e", L_CONTEXT_NEXT)
            a.xor_r32_r32("edx", "edx")
            a.mov_rax_rip_qword("iat_WaitForSingleObject")
            a.call_rax()
            a.test_r32_r32("eax", "eax")
            a.jcc("e", L_CONTEXT_NEXT)
            a.mark(L_CONTEXT_LOOP + "_active")
            a.mov_r64_r64("rax", "rdi")
            a.call(L_MARK_VALUE)
            # Stop-the-world collection revokes every private allocation range before
            # sweep/coalescing; resumed threads must refill from the rebuilt heap.
            a.mov_membase_disp_imm32("rdi", THREAD_TLAB_START_OFFSET, 0, qword=True)
            a.mov_membase_disp_imm32("rdi", THREAD_TLAB_CURSOR_OFFSET, 0, qword=True)
            a.mov_membase_disp_imm32("rdi", THREAD_TLAB_END_OFFSET, 0, qword=True)
            a.mov_r64_membase_disp("rax", "rdi", 24)
            a.call(L_MARK_VALUE)
            a.mov_r64_membase_disp("rax", "rdi", 40)
            a.call(L_MARK_VALUE)
            a.mov_r64_membase_disp("rax", "rdi", 144)
            a.call(L_MARK_VALUE)
            a.mov_r64_membase_disp("rax", "rdi", 152)
            a.call(L_MARK_VALUE)
            for i in range(0, 7 + 1):
                a.mov_r64_membase_disp("rax", "rdi", 56 + i * 8)
                a.call(L_MARK_VALUE)
            a.mov_r64_membase_disp("r13", "rdi", 48)
        else:
            a.mov_rax_rip_qword("gc_roots_head")
            a.mov_r64_r64("r13", "rax")
        a.mark(L_ROOT_FRAME_LOOP)
        a.test_r64_r64("r13", "r13")
        if threaded_gc:
            a.jcc("e", L_CONTEXT_NEXT)
        else:
            a.jcc("e", L_MARK_LOOP + "_entry")

        a.mov_r64_membase_disp("r14", "r13", 8)
        a.mov_r64_membase_disp("rbx", "r13", 16)

        a.mark(L_ROOT_FRAME_SLOTS)
        a.mark(L_ROOT_FRAME_SLOTS_LOOP)
        a.test_r64_r64("rbx", "rbx")
        a.jcc("e", L_ROOT_FRAME_NEXT)
        a.mov_r64_membase_disp("rax", "r14", 0)
        a.call(L_MARK_VALUE)
        a.add_r64_imm("r14", 8)
        a.dec_r64("rbx")
        a.jmp(L_ROOT_FRAME_SLOTS_LOOP)

        a.mark(L_ROOT_FRAME_NEXT)
        a.mov_r64_membase_disp("rax", "r13", 0)
        a.mov_r64_r64("r13", "rax")
        a.jmp(L_ROOT_FRAME_LOOP)

        if threaded_gc:
            a.mark(L_CONTEXT_NEXT)
            a.mov_r64_membase_disp("rdi", "rdi", 120)
            a.jmp(L_CONTEXT_LOOP)

        a.mark(L_MARK_LOOP + "_entry")
        if concurrent_gc:
            a.mov_rax_imm64(1)
            a.mov_rip_qword_rax("gc_satb_active")
            a.mov_rip_qword_rax("gc_concurrent_phase")
            self.emit_gc_concurrent_pause_end()
            a.call("fn_gc_reuse_publish")

        # mark loop
        self.emit_runtime_alignment()
        a.mark(L_MARK_LOOP)
        if concurrent_gc and self.heap_config.get('gc_frame_requested'):
            self.emit_concurrent_gc_frame_tick()
        if concurrent_gc:
            a.mov_rax_rip_qword("gc_satb_overflow")
            a.test_r64_r64("rax", "rax")
            a.jcc("ne", L_MARK_DONE)
            # Drain deleted edges continuously, rather than deferring their graph to
            # the final handshake. This keeps remark independent of mutation volume.
            a.call("fn_gc_satb_pop")
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_MARK_LOOP + "_logged_done")
            a.call(L_MARK_VALUE)
            a.jmp(L_MARK_LOOP)
            a.mark(L_MARK_LOOP + "_logged_done")
        a.mov_rax_rip_qword("gc_mark_top")
        a.mov_r64_r64("r10", "rax")
        # Trimming also needs the peak when application diagnostics are absent.
        # Sampling once per pop preserves the exact maximum without stores per push.
        if self._uses_gc_stats() or shrink_enabled:
            a.cmp_r64_r64("r10", "r15")
            a.jcc("be", L_MARK_LOOP + "_peak_done")
            a.mov_r64_r64("r15", "r10")
            a.mark(L_MARK_LOOP + "_peak_done")
        a.test_r64_r64("r10", "r10")
        a.jcc("e", L_MARK_DONE)

        if concurrent_gc:
            a.mov_rax_rip_qword("gc_concurrent_marked")
            a.inc_r64("rax")
            a.mov_rip_qword_rax("gc_concurrent_marked")
        a.dec_r64("r10")
        a.mov_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("gc_mark_top")
        a.mov_r64_mem_bis("r11", "r12", "r10", 8, 0)
        a.mov_r64_r64("rax", "r11")

        a.movzx_r32_membase_disp("ecx", "rax", 0)
        a.cmp_r32_imm("ecx", OBJ_ARRAY)
        a.jcc("e", L_SCAN_ARRAY)
        a.cmp_r32_imm("ecx", OBJ_STRUCT)
        a.jcc("e", L_SCAN_STRUCT)
        a.cmp_r32_imm("ecx", OBJ_CLOSURE)
        a.jcc("e", L_SCAN_FUNCTION)
        a.cmp_r32_imm("ecx", OBJ_ENV)
        a.jcc("e", L_SCAN_ENV)
        a.cmp_r32_imm("ecx", OBJ_ENV_LOCAL)
        a.jcc("e", L_SCAN_ENV_LOCAL)
        a.cmp_r32_imm("ecx", OBJ_BOX)
        a.jcc("e", L_SCAN_BOX)
        if threaded_gc:
            a.cmp_r32_imm("ecx", OBJ_THREAD)
            a.jcc("e", L_MARK_LOOP + "_thread")
        a.jmp(L_MARK_LOOP)
        if threaded_gc:

            # Only tagged payload fields belong to the object's managed graph.
            # Native handles, stack links and weak NEXT links must never be traced.
            a.mark(L_MARK_LOOP + "_thread")
            a.mov_r64_membase_disp("rcx", "r11", GC_OFF_BLOCK_SIZE)
            a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
            a.cmp_r64_imm("rcx", GC_HEADER_SIZE + 208)
            a.jcc("b", L_MARK_LOOP)
            a.mov_r64_r64("rdi", "r11")
            a.mov_r64_membase_disp("rax", "rdi", 40)
            a.call(L_MARK_VALUE)
            a.mov_r64_membase_disp("rax", "rdi", 144)
            a.call(L_MARK_VALUE)
            a.mov_r64_membase_disp("rax", "rdi", 152)
            a.call(L_MARK_VALUE)
            a.jmp(L_MARK_LOOP)

        a.mark(L_SCAN_ARRAY)
        # Raw native values can conservatively resemble interior heap pointers.
        # Bound embedded counts to the candidate block before scanning payloads.
        a.mov_r64_membase_disp("rcx", "rax", GC_OFF_BLOCK_SIZE)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.sub_r64_imm("rcx", GC_HEADER_SIZE + 8)
        a.shr_r64_imm8("rcx", 3)
        a.mov_r32_membase_disp("edx", "rax", 4)
        a.cmp_r32_r32("edx", "ecx")
        a.jcc("a", L_MARK_LOOP)
        a.lea_r64_membase_disp("rbx", "rax", 8)
        a.mov_r32_r32("r14d", "edx")
        a.xor_r32_r32("r13d", "r13d")
        a.mark(L_SCAN_ARRAY_LOOP)
        a.cmp_r32_r32("r13d", "r14d")
        a.jcc("ge", L_SCAN_ARRAY_DONE)
        a.mov_r64_mem_bis("rax", "rbx", "r13", 8, 0)
        a.call(L_MARK_VALUE)
        a.inc_r32("r13d")
        a.jmp(L_SCAN_ARRAY_LOOP)
        a.mark(L_SCAN_ARRAY_DONE)
        a.jmp(L_MARK_LOOP)

        a.mark(L_SCAN_STRUCT)
        # Only declared reference slots in binary structs contain Values.
        binary_layouts = [(self.struct_id[name], layout)
                          for name, layout in (getattr(self, 'extern_structs', {}) or {}).items()
                          if layout.get('binary') and name in self.struct_id]
        if binary_layouts:
            a.mov_r32_membase_disp('ecx', 'rax', 4)
            for sid, layout in binary_layouts:
                a.cmp_r32_imm('ecx', sid)
                a.jcc('e', f'gc_binary_scan_{sid}')
            a.jmp('gc_regular_struct_scan')
            for sid, layout in binary_layouts:
                a.mark(f'gc_binary_scan_{sid}')
                ref_offsets = [int(offset) for typ, offset in zip(layout['types'], layout['offsets'])
                               if str(typ).lower() in ('bytes', 'string', 'array') or str(typ).lower().startswith('array<')]
                if ref_offsets:
                    a.mov_r64_r64('rbx', 'rax')
                    for offset in ref_offsets:
                        a.mov_r64_membase_disp('rax', 'rbx', 8 + offset)
                        a.call(L_MARK_VALUE)
                a.jmp(L_MARK_LOOP)
            a.mark('gc_regular_struct_scan')
        a.mov_r64_membase_disp("rdx", "rax", GC_OFF_BLOCK_SIZE)
        a.and_r64_imm("rdx", GC_BLOCK_SIZE_MASK)
        a.sub_r64_imm("rdx", GC_HEADER_SIZE + 8)
        a.shr_r64_imm8("rdx", 3)
        a.lea_r64_membase_disp("rbx", "rax", 8)
        a.mov_r32_r32("r14d", "edx")
        a.xor_r32_r32("r13d", "r13d")
        a.mark(L_SCAN_STRUCT_LOOP)
        a.cmp_r32_r32("r13d", "r14d")
        a.jcc("ge", L_SCAN_STRUCT_DONE)
        a.mov_r64_mem_bis("rax", "rbx", "r13", 8, 0)
        a.call(L_MARK_VALUE)
        a.inc_r32("r13d")
        a.jmp(L_SCAN_STRUCT_LOOP)
        a.mark(L_SCAN_STRUCT_DONE)
        a.jmp(L_MARK_LOOP)

        a.mark(L_SCAN_FUNCTION)
        a.mov_r64_membase_disp("rcx", "r11", GC_OFF_BLOCK_SIZE)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.cmp_r64_imm("rcx", GC_HEADER_SIZE + 24)
        a.jcc("b", L_MARK_LOOP)
        a.mov_r64_membase_disp("rax", "r11", 16)
        a.call(L_MARK_VALUE)
        a.jmp(L_MARK_LOOP)

        a.mark(L_SCAN_ENV)
        a.mov_r64_membase_disp("rcx", "r11", GC_OFF_BLOCK_SIZE)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.cmp_r64_imm("rcx", GC_HEADER_SIZE + 16)
        a.jcc("b", L_MARK_LOOP)
        a.sub_r64_imm("rcx", GC_HEADER_SIZE + 16)
        a.shr_r64_imm8("rcx", 3)
        a.mov_r32_membase_disp("edx", "r11", 4)
        a.cmp_r32_r32("edx", "ecx")
        a.jcc("a", L_MARK_LOOP)
        a.mov_r64_r64("rdi", "r11")
        a.mov_r64_membase_disp("rax", "rdi", 8)
        a.call(L_MARK_VALUE)
        a.mov_r32_membase_disp("edx", "rdi", 4)
        a.lea_r64_membase_disp("rbx", "rdi", 16)
        a.mov_r32_r32("r14d", "edx")
        a.xor_r32_r32("r13d", "r13d")
        a.mark(L_SCAN_ENV_LOOP)
        a.cmp_r32_r32("r13d", "r14d")
        a.jcc("ge", L_SCAN_ENV_DONE)
        a.mov_r64_mem_bis("rax", "rbx", "r13", 8, 0)
        a.call(L_MARK_VALUE)
        a.inc_r32("r13d")
        a.jmp(L_SCAN_ENV_LOOP)
        a.mark(L_SCAN_ENV_DONE)
        a.jmp(L_MARK_LOOP)

        a.mark(L_SCAN_ENV_LOCAL)
        a.mov_r64_membase_disp("rcx", "r11", GC_OFF_BLOCK_SIZE)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.sub_r64_imm("rcx", GC_HEADER_SIZE + 8)
        a.shr_r64_imm8("rcx", 3)
        a.mov_r32_membase_disp("edx", "r11", 4)
        a.cmp_r32_r32("edx", "ecx")
        a.jcc("a", L_MARK_LOOP)
        a.mov_r64_r64("rdi", "r11")
        a.lea_r64_membase_disp("rbx", "rdi", 8)
        a.mov_r32_r32("r14d", "edx")
        a.xor_r32_r32("r13d", "r13d")
        a.jmp(L_SCAN_ENV_LOOP)

        a.mark(L_SCAN_BOX)
        a.mov_r64_membase_disp("rcx", "r11", GC_OFF_BLOCK_SIZE)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.cmp_r64_imm("rcx", GC_HEADER_SIZE + 16)
        a.jcc("b", L_MARK_LOOP)
        a.mov_r64_membase_disp("rax", "r11", 8)
        a.call(L_MARK_VALUE)
        a.jmp(L_MARK_LOOP)

        a.mark(L_MARK_DONE)
        if concurrent_gc:
            a.call("fn_heap_enter")
            self.emit_gc_concurrent_pause_begin()
            a.mov_rax_rip_qword("gc_satb_overflow")
            a.test_r64_r64("rax", "rax")
            a.jcc("ne", L_MARK_DONE + "_snapshot_ready")
            a.mov_rax_rip_qword("gc_satb_count")
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_MARK_DONE + "_snapshot_ready")
            self.emit_gc_concurrent_pause_end()
            a.jmp(L_MARK_LOOP)
            a.mark(L_MARK_DONE + "_snapshot_ready")
            a.xor_r32_r32("eax", "eax")
            a.mov_rip_qword_rax("gc_satb_active")
            a.mov_rax_rip_qword("gc_satb_overflow")
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_MARK_DONE + "_overflow_done")
            # On log overflow retain every allocated snapshot block. The worker can
            # perform this linear fallback after resuming the game; reclaim none.
            a.mov_rax_rip_qword("gc_concurrent_overflows")
            a.inc_r64("rax")
            a.mov_rip_qword_rax("gc_concurrent_overflows")
            a.mov_rax_imm64(4)
            a.mov_rip_qword_rax("gc_concurrent_phase")
            self.emit_gc_concurrent_pause_end()
            a.mov_r64_r64("rbx", "rbp")
            a.mov_rax_rip_qword("gc_concurrent_frontier")
            a.mov_r64_r64("r14", "rax")
            a.mark(L_MARK_DONE + "_retain_loop")
            a.cmp_r64_r64("rbx", "r14")
            a.jcc("ae", L_MARK_DONE + "_retain_done")
            self.emit_gc_reuse_test("rbx", L_MARK_DONE + "_retain_reuse")
            a.mov_r64_membase_disp("r10", "rbx", 0)
            a.test_r64_imm32("r10", GC_BLOCK_FREE_BIT)
            a.jcc("ne", L_MARK_DONE + "_retain_next")
            a.mov_r64_r64("r8", "rbx")
            a.sub_r64_r64("r8", "rbp")
            a.shr_r64_imm8("r8", 3)
            a.mov_r64_r64("r9", "r8")
            a.shr_r64_imm8("r9", 6)
            a.mov_r64_mem_bis("rax", "rsi", "r9", 8, 0)
            a.bts_r64_r64("rax", "r8")
            a.mov_mem_bis_r64("rsi", "r9", 8, 0, "rax")
            a.mark(L_MARK_DONE + "_retain_next")
            a.and_r64_imm("r10", GC_BLOCK_SIZE_MASK)
            a.add_r64_r64("rbx", "r10")
            a.jmp(L_MARK_DONE + "_retain_loop")
            a.mark(L_MARK_DONE + "_retain_reuse")
            a.mov_r64_r64("rax", "rbx")
            a.call("fn_gc_reuse_end")
            a.mov_r64_r64("rbx", "rax")
            a.jmp(L_MARK_DONE + "_retain_loop")
            a.mark(L_MARK_DONE + "_retain_done")
            a.call("fn_heap_enter")
            self.emit_gc_concurrent_pause_begin()
            a.mark(L_MARK_DONE + "_overflow_done")
        if threaded_gc:

            # Reap weak registry entries before sweep can recycle their storage.
            # Running/native-epilogue contexts were rooted above. A retained Thread
            # keeps status/result/identity readable; an unreachable one also closes
            # its terminated native handle. Close failure conservatively retains
            # and traces the object for a later retry, never a dangling handle.
            a.xor_r32_r32("eax", "eax")
            a.mov_rip_qword_rax("gc_thread_contexts")
            a.lea_rax_rip("thread_contexts_head")
            a.mov_r64_r64("rbx", "rax")
            a.mov_r64_membase_disp("rdi", "rbx", 0)
            a.mark(L_MARK_DONE + "_weak_loop")
            a.test_r64_r64("rdi", "rdi")
            a.jcc("e", L_MARK_DONE + "_weak_done")
            a.lea_rax_rip("main_thread_context")
            a.cmp_r64_r64("rdi", "rax")
            a.jcc("e", L_MARK_DONE + "_weak_next")
            if self.target == 'macos-arm64':
                # Temporarily attached foreign pthreads own native contexts.
                # Their registry entry is removed explicitly before C returns;
                # it must never be treated as an object in the heap bitmap.
                a.mov_r32_membase_disp('eax', 'rdi', 0)
                a.test_r32_r32('eax', 'eax')
                a.jcc('e', L_MARK_DONE + '_weak_next')
            if concurrent_gc:
                a.mov_rax_rip_qword("gc_concurrent_frontier")
                a.cmp_r64_r64("rdi", "rax")
                a.jcc("ae", L_MARK_DONE + "_weak_live")
                self.emit_gc_reuse_test("rdi", L_MARK_DONE + "_weak_live")
            a.lea_r64_membase_disp("r8", "rdi", -GC_HEADER_SIZE)
            a.sub_r64_r64("r8", "rbp")
            a.shr_r64_imm8("r8", 3)
            a.mov_r64_r64("r9", "r8")
            a.shr_r64_imm8("r9", 6)
            a.mov_r64_mem_bis("rax", "rsi", "r9", 8, 0)
            a.bt_r64_r64("rax", "r8")
            a.jcc("b", L_MARK_DONE + "_weak_live")
            a.mov_r64_membase_disp("rcx", "rdi", 8)
            a.test_r64_r64("rcx", "rcx")
            a.jcc("e", L_MARK_DONE + "_weak_unlink")
            a.mov_rax_rip_qword("iat_CloseHandle")
            a.call_rax()
            a.test_r32_r32("eax", "eax")
            a.jcc("ne", L_MARK_DONE + "_weak_unlink")
            a.mov_r64_r64("rax", "rdi")
            a.call(L_MARK_VALUE)
            if concurrent_gc:
                a.mov_rax_imm64(1)
                a.mov_rip_qword_rax("gc_satb_active")
                self.emit_gc_concurrent_pause_end()
            a.jmp(L_MARK_LOOP)
            a.mark(L_MARK_DONE + "_weak_unlink")
            a.mov_r64_membase_disp("rdi", "rdi", 120)
            a.mov_membase_disp_r64("rbx", 0, "rdi")
            a.jmp(L_MARK_DONE + "_weak_loop")
            a.mark(L_MARK_DONE + "_weak_live")
            a.mov_rax_rip_qword("gc_thread_contexts")
            a.inc_r64("rax")
            a.mov_rip_qword_rax("gc_thread_contexts")
            a.mark(L_MARK_DONE + "_weak_next")
            a.lea_r64_membase_disp("rbx", "rdi", 120)
            a.mov_r64_membase_disp("rdi", "rbx", 0)
            a.jmp(L_MARK_DONE + "_weak_loop")
            a.mark(L_MARK_DONE + "_weak_done")
        a.mov_r64_r64("rax", "r15")
        a.mov_rip_qword_rax("gc_mark_peak")

        if concurrent_gc:
            a.mov_rax_imm64(2)
            a.mov_rip_qword_rax("gc_concurrent_phase")
            self.emit_gc_concurrent_pause_end()

        # Sweep pass 1: keep bitmap marks intact and compute the new live heap end.
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax(free_head_label)
        a.mov_rax_rip_qword("heap_base")
        a.mov_r64_r64("rbx", "rax")
        a.mov_rax_rip_qword(sweep_frontier_label)
        a.mov_r64_r64("r14", "rax")
        a.mov_r64_r64("r15", "rbx")

        # Accumulate statistics in registers; publish once after the sweep.
        a.xor_r32_r32("r12d", "r12d")
        a.xor_r32_r32("r13d", "r13d")
        self.emit_runtime_alignment()
        a.mark(L_SWEEP_LOOP)
        if concurrent_gc and self.heap_config.get('gc_frame_requested'):
            self.emit_concurrent_gc_frame_tick()
        a.cmp_r64_r64("rbx", "r14")
        a.jcc("ae", L_SWEEP_DONE)

        if concurrent_gc:
            self.emit_gc_reuse_test("rbx", L_SWEEP_LOOP + "_reuse")

        a.mov_r64_membase_disp("r10", "rbx", 0)
        a.test_r64_r64("r10", "r10")
        a.jcc("e", L_SWEEP_DONE)
        a.and_r64_imm("r10", GC_BLOCK_SIZE_MASK)

        a.mov_r64_r64("r8", "rbx")
        a.sub_r64_r64("r8", "rbp")
        a.shr_r64_imm8("r8", 3)
        a.mov_r64_r64("r9", "r8")
        a.shr_r64_imm8("r9", 6)
        a.mov_r64_mem_bis("rax", "rsi", "r9", 8, 0)
        a.bt_r64_r64("rax", "r8")
        a.jcc("b", L_SWEEP_LIVE)

        # Exclude already-free blocks and unused TLAB tails from reclaimed bytes.
        if self._uses_gc_stats():
            a.mov_r64_membase_disp("rdx", "rbx", 0)
            a.test_r64_imm32("rdx", GC_BLOCK_FREE_BIT)
            a.jcc("ne", L_SWEEP_LOOP + "_dead_free")
            a.add_r64_r64("r13", "r10")
            a.mark(L_SWEEP_LOOP + "_dead_free")
        a.add_r64_r64("rbx", "r10")
        a.jmp(L_SWEEP_LOOP)

        a.mark(L_SWEEP_LIVE)
        # Count reachable block bytes, including headers, not the heap frontier.
        a.add_r64_r64("r12", "r10")
        a.mov_r64_r64("rdx", "rbx")
        a.add_r64_r64("rdx", "r10")
        a.cmp_r64_r64("rdx", "r15")
        a.jcc("be", L_SWEEP_DEAD)
        a.mov_r64_r64("r15", "rdx")

        a.mark(L_SWEEP_DEAD)
        a.add_r64_r64("rbx", "r10")
        a.jmp(L_SWEEP_LOOP)

        if concurrent_gc:
            a.mark(L_SWEEP_LOOP + "_reuse")
            a.mov_r64_r64("rax", "rbx")
            a.call("fn_gc_reuse_end")
            a.mov_r64_r64("rbx", "rax")
            a.jmp(L_SWEEP_LOOP)
        a.mark(L_SWEEP_DONE)
        a.mov_r64_r64("rax", "r12")
        a.mov_rip_qword_rax("gc_live_bytes")
        a.mov_r64_r64("rax", "r13")
        a.mov_rip_qword_rax("gc_last_reclaimed")
        a.mov_r64_r64("rax", "r15")
        if concurrent_gc == False:
            a.mov_rip_qword_rax("heap_ptr")

        # Sweep pass 2: rebuild free list from the side bitmap and clear live bits.
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax(free_head_label)
        a.mov_rax_rip_qword("heap_base")
        a.mov_r64_r64("rbx", "rax")
        a.mov_rax_rip_qword(sweep_frontier_label)
        a.mov_r64_r64("r14", "rax")

        self.emit_runtime_alignment()
        a.mark(L_REBUILD2_LOOP)
        if concurrent_gc and self.heap_config.get('gc_frame_requested'):
            self.emit_concurrent_gc_frame_tick()
        a.cmp_r64_r64("rbx", "r14")
        a.jcc("ae", L_REBUILD2_DONE)

        if concurrent_gc:
            self.emit_gc_reuse_test("rbx", L_REBUILD2_LOOP + "_reuse")

        a.mov_r64_membase_disp("r10", "rbx", 0)
        a.test_r64_r64("r10", "r10")
        a.jcc("e", L_REBUILD2_DONE)
        a.and_r64_imm("r10", GC_BLOCK_SIZE_MASK)

        a.mov_r64_r64("r8", "rbx")
        a.sub_r64_r64("r8", "rbp")
        a.shr_r64_imm8("r8", 3)
        a.mov_r64_r64("r9", "r8")
        a.shr_r64_imm8("r9", 6)
        a.mov_r64_mem_bis("rax", "rsi", "r9", 8, 0)
        a.bt_r64_r64("rax", "r8")
        a.jcc("b", L_REBUILD2_LIVE)

        a.mark(L_COAL2_LOOP)
        a.mov_r64_r64("r11", "rbx")
        a.add_r64_r64("r11", "r10")
        a.cmp_r64_r64("r11", "r14")
        a.jcc("ae", L_COAL2_DONE)

        if concurrent_gc:
            self.emit_gc_reuse_test("r11", L_COAL2_DONE)

        a.mov_r64_membase_disp("rcx", "r11", 0)
        a.test_r64_r64("rcx", "rcx")
        a.jcc("e", L_COAL2_DONE)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)

        a.mov_r64_r64("r8", "r11")
        a.sub_r64_r64("r8", "rbp")
        a.shr_r64_imm8("r8", 3)
        a.mov_r64_r64("r9", "r8")
        a.shr_r64_imm8("r9", 6)
        a.mov_r64_mem_bis("rax", "rsi", "r9", 8, 0)
        a.bt_r64_r64("rax", "r8")
        a.jcc("b", L_COAL2_DONE)

        a.mov_r64_membase_disp("rcx", "r11", 0)
        a.and_r64_imm("rcx", GC_BLOCK_SIZE_MASK)
        a.add_r64_r64("r10", "rcx")
        a.jmp(L_COAL2_LOOP)

        a.mark(L_COAL2_DONE)
        # Largest reusable hole after GC, excluding the untouched heap tail.
        a.mov_rax_rip_qword("gc_largest_free")
        a.cmp_r64_r64("r10", "rax")
        a.jcc("be", L_MARK_DONE + "_largest_done")
        a.mov_r64_r64("rax", "r10")
        a.mov_rip_qword_rax("gc_largest_free")
        a.mark(L_MARK_DONE + "_largest_done")
        # Discard full dead payload pages only; headers, links and live edges stay mapped.
        if shrink_enabled:
            a.lea_r64_membase_disp("rcx", "rbx", 16 + self._heap_page_size() - 1)
            a.and_r64_imm("rcx", -self._heap_page_size())
            a.mov_r64_r64("rdx", "rbx")
            a.add_r64_r64("rdx", "r10")
            a.and_r64_imm("rdx", -self._heap_page_size())
            a.cmp_r64_r64("rdx", "rcx")
            a.jcc("be", L_MARK_DONE + "_purge_done")
            a.sub_r64_r64("rdx", "rcx")
            a.cmp_r64_imm("rdx", shrink_threshold)
            a.jcc("b", L_MARK_DONE + "_purge_done")
            a.mov_membase_disp_r64("rsp", 0x20, "r10")
            a.mov_r64_r64("r13", "rdx")
            a.mov_r8d_imm32(0x80000)
            a.mov_r9d_imm32(4)
            a.mov_rax_rip_qword("iat_VirtualAlloc")
            a.call_rax()
            a.mov_r64_membase_disp("r10", "rsp", 0x20)
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_MARK_DONE + "_purge_done")
            a.mov_rax_rip_qword("gc_purged_bytes")
            a.add_r64_r64("rax", "r13")
            a.mov_rip_qword_rax("gc_purged_bytes")
            a.mark(L_MARK_DONE + "_purge_done")
        a.mov_r64_r64("rax", "r10")
        a.or_r64_imm("rax", GC_BLOCK_FREE_BIT)
        a.mov_membase_disp_r64("rbx", 0, "rax")
        a.mov_rax_rip_qword(free_head_label)
        if concurrent_gc:
            a.test_r64_r64("rax", "rax")
            a.jcc("ne", L_COAL2_DONE + "_tail_done")
            a.mov_r64_r64("rdx", "rbx")
            a.mov_rip_qword_rdx("gc_concurrent_free_tail")
            a.mark(L_COAL2_DONE + "_tail_done")
        a.mov_membase_disp_r64("rbx", GC_OFF_NEXT_FREE, "rax")
        a.mov_r64_r64("rax", "rbx")
        a.mov_rip_qword_rax(free_head_label)
        a.jmp(L_REBUILD2_NEXT)

        a.mark(L_REBUILD2_LIVE)
        # The bitmap is bulk-cleared at GC entry; per-live-object clearing is redundant.
        a.mov_membase_disp_r64("rbx", 0, "r10")

        a.mark(L_REBUILD2_NEXT)
        a.add_r64_r64("rbx", "r10")
        a.jmp(L_REBUILD2_LOOP)

        if concurrent_gc:
            a.mark(L_REBUILD2_LOOP + "_reuse")
            a.mov_r64_r64("rax", "rbx")
            a.call("fn_gc_reuse_end")
            a.mov_r64_r64("rbx", "rax")
            a.jmp(L_REBUILD2_LOOP)
        a.mark(L_REBUILD2_DONE)
        a.jmp(L_REBUILD2_AFTER)

        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax(free_head_label)
        a.mov_rax_rip_qword("heap_base")
        a.mov_r64_r64("rbx", "rax")
        a.mov_rax_rip_qword(sweep_frontier_label)
        a.mov_r64_r64("r14", "rax")

        a.mark(L_REBUILD_LOOP)
        if concurrent_gc and self.heap_config.get('gc_frame_requested'):
            self.emit_concurrent_gc_frame_tick()
        a.cmp_r64_r64("rbx", "r14")
        a.jcc("ae", L_REBUILD_DONE)

        a.mov_r64_membase_disp("r10", "rbx", 0)
        a.test_r64_r64("r10", "r10")
        a.jcc("e", L_REBUILD_DONE)

        a.lea_r64_membase_disp("rdx", "rbx", GC_HEADER_SIZE)
        a.mov_r32_membase_disp("ecx", "rdx", 0)
        a.test_r32_r32("ecx", "ecx")
        # Live blocks stay out of the rebuilt free list.
        a.jcc("ne", L_REBUILD_NEXT)

        # Merge adjacent dead blocks before linking one maximal free range.
        a.mark(L_COAL_LOOP)
        a.mov_r64_r64("r11", "rbx")
        a.add_r64_r64("r11", "r10")
        a.cmp_r64_r64("r11", "r14")
        a.jcc("ae", L_COAL_DONE)

        a.lea_r64_membase_disp("rdx", "r11", GC_HEADER_SIZE)
        a.mov_r32_membase_disp("ecx", "rdx", 0)
        a.test_r32_r32("ecx", "ecx")
        a.jcc("ne", L_COAL_DONE)

        a.mov_r64_membase_disp("rcx", "r11", 0)
        a.add_r64_r64("r10", "rcx")
        a.mov_membase_disp_r64("rbx", 0, "r10")
        a.jmp(L_COAL_LOOP)

        a.mark(L_COAL_DONE)
        # Link the maximal coalesced range into the rebuilt free list.
        a.mov_rax_rip_qword(free_head_label)
        a.mov_membase_disp_r64("rbx", 8, "rax")
        a.mov_r64_r64("rax", "rbx")
        a.mov_rip_qword_rax(free_head_label)

        a.mark(L_REBUILD_NEXT)
        # r10 contains the complete coalesced size, so one step skips every merge.
        a.add_r64_r64("rbx", "r10")
        a.jmp(L_REBUILD_LOOP)

        a.mark(L_REBUILD_DONE)
        a.mark(L_REBUILD2_AFTER)

        if shrink_enabled:
            # Trim committed pages above the live heap frontier after rebuilding the
            # free list. The lower bound and threshold mirror the Python backend so
            # both compilers retain identical runtime behavior and target bytes.
            a.mov_rax_rip_qword(concurrent_gc_bound_label)
            a.mov_r64_r64("r11", "rax")
            a.mov_rax_rip_qword(sweep_frontier_label)
            a.mov_r64_r64("r10", "rax")
            a.add_r64_imm("r10", self._heap_page_size() - 1)
            a.and_r64_imm("r10", -self._heap_page_size())

            a.mov_rax_rip_qword("heap_min_end")
            a.cmp_r64_r64("r10", "rax")
            a.jcc("ae", L_TRIM_DONE)
            a.mov_r64_r64("r10", "rax")
            a.mark(L_TRIM_DONE)

            a.cmp_r64_r64("r10", "r11")
            a.jcc("ae", L_TRIM_SKIP)
            a.mov_r64_r64("rdx", "r11")
            a.sub_r64_r64("rdx", "r10")
            a.cmp_r64_imm("rdx", shrink_threshold)
            a.jcc("b", L_TRIM_SKIP)

            # VirtualFree/madvise may clobber volatile registers; r13 preserves the
            # new committed end until the platform adapter returns.
            a.mov_r64_r64("r13", "r10")
            a.mov_r64_r64("rcx", "r10")
            a.mov_r8d_imm32(0x4000)
            a.mov_rax_rip_qword("iat_VirtualFree")
            a.call_rax()
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_TRIM_SKIP)
            a.mov_r64_r64("rax", "r13")
            a.mov_rip_qword_rax("heap_end")
            a.mark(L_TRIM_SKIP)

            # --heap-shrink also trims out-of-heap GC metadata. Keep bitmap coverage
            # for the full committed heap, not merely its live prefix.
            a.mov_rax_rip_qword(concurrent_gc_bound_label)
            a.mov_rdx_rip_qword("heap_base")
            a.sub_r64_r64("rax", "rdx")
            a.add_r64_imm("rax", 63)
            a.shr_r64_imm8("rax", 6)
            a.add_r64_imm("rax", self._heap_page_size() - 1)
            a.and_r64_imm("rax", -self._heap_page_size())
            a.mov_rdx_rip_qword("gc_mark_bits_base")
            a.add_r64_r64("rax", "rdx")
            a.mov_r64_r64("r13", "rax")
            a.mov_rdx_rip_qword("gc_mark_bits_end")
            a.sub_r64_r64("rdx", "rax")
            a.cmp_r64_imm("rdx", 65536)
            a.jcc("b", L_TRIM_SKIP + "_bitmap_done")
            a.mov_r64_r64("rcx", "rax")
            a.mov_r8d_imm32(0x4000)
            a.mov_rax_rip_qword("iat_VirtualFree")
            a.call_rax()
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_TRIM_SKIP + "_bitmap_done")
            a.mov_r64_r64("rax", "r13")
            a.mov_rip_qword_rax("gc_mark_bits_end")
            a.mark(L_TRIM_SKIP + "_bitmap_done")
            # Eight consecutive collections using at most a quarter of capacity
            # provide hysteresis. Retain twice the observed peak (at least 64 KiB)
            # so a transient dip does not cause commit/decommit thrashing.
            a.mov_rax_rip_qword("gc_mark_capacity")
            a.cmp_r64_imm("rax", 8192)
            a.jcc("be", L_TRIM_SKIP + "_work_reset")
            a.shr_r64_imm8("rax", 2)
            a.mov_rdx_rip_qword("gc_mark_peak")
            a.cmp_r64_r64("rdx", "rax")
            a.jcc("a", L_TRIM_SKIP + "_work_reset")
            a.mov_rax_rip_qword("gc_mark_low_usage")
            a.inc_r64("rax")
            a.mov_rip_qword_rax("gc_mark_low_usage")
            a.cmp_r64_imm("rax", 8)
            a.jcc("b", L_TRIM_SKIP + "_work_done")
            a.shl_r64_imm8("rdx", 1)
            a.mov_r64_imm64("r14", 8192)
            a.mark(L_TRIM_SKIP + "_work_size")
            a.cmp_r64_r64("r14", "rdx")
            a.jcc("ae", L_TRIM_SKIP + "_work_release")
            a.shl_r64_imm8("r14", 1)
            a.jmp(L_TRIM_SKIP + "_work_size")
            a.mark(L_TRIM_SKIP + "_work_release")
            a.mov_rax_rip_qword("gc_mark_stack_base")
            a.mov_r64_r64("rcx", "r14")
            a.shl_r64_imm8("rcx", 3)
            a.add_r64_r64("rcx", "rax")
            a.mov_rdx_rip_qword("gc_mark_capacity")
            a.sub_r64_r64("rdx", "r14")
            a.shl_r64_imm8("rdx", 3)
            a.mov_r8d_imm32(0x4000)
            a.mov_rax_rip_qword("iat_VirtualFree")
            a.call_rax()
            a.test_r64_r64("rax", "rax")
            a.jcc("e", L_TRIM_SKIP + "_work_reset")
            a.mov_r64_r64("rax", "r14")
            a.mov_rip_qword_rax("gc_mark_capacity")
            a.mark(L_TRIM_SKIP + "_work_reset")
            a.xor_r32_r32("eax", "eax")
            a.mov_rip_qword_rax("gc_mark_low_usage")
            a.mark(L_TRIM_SKIP + "_work_done")

        if concurrent_gc:
            # Free-bin publication and completion state are protected by the
            # heap monitor. Mutators may keep running; central allocations wait
            # only for this monitor instead of a second world-stop handshake.
            a.call("fn_heap_enter")
            self.emit_gc_lock_profile_begin('gc_lock_profile_merge_start')
            self.used_helpers.update(["fn_gc_free_merge", "fn_gc_free_stats"])
            a.mov_rax_rip_qword("gc_concurrent_free_head")
            a.call("fn_gc_free_merge")
            a.xor_r32_r32("eax", "eax")
            a.mov_rip_qword_rax("gc_free_miss_size")
            a.mov_rip_qword_rax("gc_free_search_size")
            a.mov_rip_qword_rax("gc_free_search_prev")
            if self._uses_gc_stats():
                # Sample actual current bins, including partial TLAB splits.
                a.call("fn_gc_free_stats")
                a.mov_r64_r64("rax", "rcx")
                a.mov_rip_qword_rax("gc_largest_free")
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax("gc_bytes_since")
        a.mov_rip_qword_rax("gc_young_bytes_since")

        # Adapt only defaults; explicit CLI/runtime limits remain fixed.
        a.mov_rax_rip_qword("gc_adaptive")
        a.test_r64_r64("rax", "rax")
        a.jcc("e", L_MARK_DONE + "_adaptive_done")
        a.mov_rax_rip_qword("gc_live_bytes")
        a.shr_r64_imm8("rax", 1)
        a.cmp_r64_imm("rax", 67108864)
        a.jcc("ae", L_MARK_DONE + "_gc_bytes_limit_floor")
        a.mov_rax_imm64(67108864)
        a.mark(L_MARK_DONE + "_gc_bytes_limit_floor")
        a.cmp_r64_imm("rax", 268435456)
        a.jcc("be", L_MARK_DONE + "_gc_bytes_limit_cap")
        a.mov_rax_imm64(268435456)
        a.mark(L_MARK_DONE + "_gc_bytes_limit_cap")
        a.mov_rip_qword_rax("gc_bytes_limit")
        a.mov_rax_rip_qword("gc_live_bytes")
        a.shr_r64_imm8("rax", 2)
        a.cmp_r64_imm("rax", 8388608)
        a.jcc("ae", L_MARK_DONE + "_gc_young_bytes_limit_floor")
        a.mov_rax_imm64(8388608)
        a.mark(L_MARK_DONE + "_gc_young_bytes_limit_floor")
        a.cmp_r64_imm("rax", 67108864)
        a.jcc("be", L_MARK_DONE + "_gc_young_bytes_limit_cap")
        a.mov_rax_imm64(67108864)
        a.mark(L_MARK_DONE + "_gc_young_bytes_limit_cap")
        a.mov_rip_qword_rax("gc_young_bytes_limit")
        a.mark(L_MARK_DONE + "_adaptive_done")

        if measure_pause:
            self.emit_gc_pause_finish()
        if concurrent_gc:
            a.mov_rax_rip_qword("gc_concurrent_completed")
            a.inc_r64("rax")
            a.mov_rip_qword_rax("gc_concurrent_completed")
            a.xor_r32_r32("eax", "eax")
            a.mov_rip_qword_rax("gc_concurrent_phase")
            # Signal under the monitor, before another request can reset the event.
            a.mov_rax_rip_qword("gc_concurrent_done")
            a.mov_r64_r64("rcx", "rax")
            a.mov_rax_rip_qword("iat_SetEvent")
            a.call_rax()
            self.emit_gc_lock_profile_finish('gc_lock_profile_merge_start', 4)
            a.call("fn_heap_leave")
        elif threaded_gc:
            a.call("fn_gc_world_resume")
            a.call("fn_heap_leave")

        a.add_rsp_imm8(0x28)
        a.pop_reg("rdi")
        a.pop_r15()
        a.pop_r14()
        a.pop_r13()
        a.pop_r12()
        a.pop_reg("rsi")
        a.pop_rbp()
        a.pop_rbx()

        a.ret()
        return

    def emit_incref_function(self) -> None:
        """
        Emit fn_incref(value) (OPTIONAL / DISABLED BY DEFAULT).

        This project currently uses mark/sweep headers with no refcount field.
        If MEMORY_ENABLE_REFCOUNT is False, this function returns immediately.

        If you want refcounting:
        - Redesign the GC header layout to include a refcount field.
        - Update incref/decref AND the collector to respect it.
        """
        a = self.asm
        a.mark('fn_incref')
        if not MEMORY_ENABLE_REFCOUNT:
            a.ret()
            return
        lid = self.new_label_id()
        l_ret = f"incref_ret_{lid}"

        # tag check: (rcx & 7) == TAG_PTR(0)
        a.mov_r64_r64("rax", "rcx")  # mov rax,rcx
        a.and_r64_imm("rax", 7)  # and rax,7
        a.cmp_r64_imm("rax", 0)  # cmp rax,0
        a.jcc('ne', l_ret)

        # rdx = rcx (ptr)
        a.mov_r64_r64("rdx", "rcx")  # mov rdx,rcx

        # if rdx < heap_base -> ret
        a.mov_rax_rip_qword('heap_base')
        a.cmp_r64_r64("rdx", "rax")  # cmp rdx,rax
        a.jcc('b', l_ret)

        # if rdx >= heap_end -> ret
        a.mov_rax_rip_qword('heap_end')
        a.cmp_r64_r64("rdx", "rax")  # cmp rdx,rax
        a.jcc('ae', l_ret)

        # inc qword [rdx+GC_OFF_REFCOUNT] (refcount alias)
        a.inc_membase_disp_qword("rdx", GC_OFF_REFCOUNT)

        a.mark(l_ret)
        a.ret()

    def emit_decref_function(self) -> None:
        """
        Emit fn_decref(value) (OPTIONAL / DISABLED BY DEFAULT).

        This project currently uses mark/sweep headers with no refcount field.
        If MEMORY_ENABLE_REFCOUNT is False, this function returns immediately.

        If you want refcounting:
        - Redesign the GC header layout to include a refcount field.
        - Update incref/decref AND the collector to respect it.
        """
        a = self.asm
        a.mark('fn_decref')
        if not MEMORY_ENABLE_REFCOUNT:
            a.ret()
            return
        lid = self.new_label_id()
        l_ret = f"decref_ret_{lid}"
        l_push = f"decref_push_{lid}"

        # tag check: (rcx & 7) == TAG_PTR(0)
        a.mov_r64_r64("rax", "rcx")  # mov rax,rcx
        a.and_r64_imm("rax", 7)  # and rax,7
        a.cmp_r64_imm("rax", 0)  # cmp rax,0
        a.jcc('ne', l_ret)

        # rdx = rcx (ptr)
        a.mov_r64_r64("rdx", "rcx")  # mov rdx,rcx

        # if rdx < heap_base -> ret
        a.mov_rax_rip_qword('heap_base')
        a.cmp_r64_r64("rdx", "rax")  # cmp rdx,rax
        a.jcc('b', l_ret)

        # if rdx >= heap_end -> ret
        a.mov_rax_rip_qword('heap_end')
        a.cmp_r64_r64("rdx", "rax")  # cmp rdx,rax
        a.jcc('ae', l_ret)

        # if refcount == 0 -> ret (avoid underflow)
        a.mov_r64_membase_disp("rax", "rdx", GC_OFF_REFCOUNT)
        a.test_r64_r64("rax", "rax")  # test rax,rax
        a.jcc('e', l_ret)

        # dec qword [rdx+GC_OFF_REFCOUNT]
        a.dec_membase_disp_qword("rdx", GC_OFF_REFCOUNT)

        # if refcount != 0 -> ret
        a.mov_r64_membase_disp("rax", "rdx", GC_OFF_REFCOUNT)
        a.test_r64_r64("rax", "rax")  # test rax,rax
        a.jcc('ne', l_ret)

        # refcount == 0 -> push block header into gc_free_head
        a.mark(l_push)
        # r9 = header = rdx - GC_HEADER_SIZE
        a.lea_r64_membase_disp("r9", "rdx", -GC_HEADER_SIZE)

        # rax = gc_free_head
        a.mov_rax_rip_qword('gc_free_head')

        # set the free flag and link the block into the free list
        a.mov_r64_membase_disp("r10", "r9", 0)
        a.or_r64_imm("r10", GC_BLOCK_FREE_BIT)
        a.mov_membase_disp_r64("r9", 0, "r10")
        a.mov_membase_disp_r64("r9", GC_OFF_NEXT_FREE, "rax")

        # gc_free_head = r9
        a.mov_r64_r64("rax", "r9")  # mov rax,r9
        a.mov_rip_qword_rax('gc_free_head')

        a.mark(l_ret)
        a.ret()

    def emit_heap_count_function(self) -> None:
        """Emit fn_heap_count() -> tagged int.

        Counts *allocated* heap blocks in the range [heap_base, heap_ptr):
        blocks whose inline size word does not carry the free-block flag.
        """
        self.ensure_gc_data()
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
        a = self.asm
        a.mark('fn_heap_count')
        if threaded_heap:
            a.sub_rsp_imm8(0x28)
            a.call('fn_heap_enter')

        lid = self.new_label_id()
        L_LOOP = f"heap_count_loop_{lid}"
        L_LIVE = f"heap_count_live_{lid}"
        L_DONE = f"heap_count_done_{lid}"
        # r10 = scan = heap_base
        a.mov_rax_rip_qword('heap_base')
        a.mov_r10_rax()

        # r11 = end = heap_ptr
        a.mov_rax_rip_qword('heap_ptr')
        a.mov_r64_r64("r11", "rax")

        # r8 = count = 0
        a.xor_r64_r64('r8', 'r8')

        a.mark(L_LOOP)
        # if scan >= end: done
        a.cmp_r64_r64('r10', 'r11')
        a.jcc('ae', L_DONE)

        # rcx = block_size_and_flags
        a.mov_r64_membase_disp('rcx', 'r10', 0)
        a.test_r64_imm32('rcx', GC_BLOCK_FREE_BIT)
        a.jcc('e', L_LIVE)

        a.and_r64_imm('rcx', GC_BLOCK_SIZE_MASK)
        a.add_r64_r64('r10', 'rcx')
        a.jmp(L_LOOP)

        a.mark(L_LIVE)
        a.inc_r64("r8")
        a.mov_r64_membase_disp('rcx', 'r10', 0)
        a.and_r64_imm('rcx', GC_BLOCK_SIZE_MASK)
        a.add_r64_r64('r10', 'rcx')
        a.jmp(L_LOOP)

        a.mark(L_DONE)
        # return enc_int(count)
        a.mov_r64_r64('rax', 'r8')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)  # TAG_INT
        if threaded_heap:
            a.call('fn_heap_leave')
            a.add_rsp_imm8(0x28)
        a.ret()

    def emit_gc_stat_function(self) -> None:
        """Read one diagnostic counter without allocating; invalid indices return void."""
        self.ensure_gc_data()
        a = self.asm
        lid = self.new_label_id()
        done = f"gc_stat_done_{lid}"
        invalid = f"gc_stat_invalid_{lid}"
        a.mark('fn_gc_stat')
        a.mov_r64_r64("rax", "rcx")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", 1)
        a.jcc("ne", invalid)
        a.sar_r64_imm8("rcx", 3)
        for index, name in enumerate(self._gc_stat_labels()):
            if 16 <= index <= 21 and not self.heap_config.get('gc_concurrent'):
                continue
            if index >= 24 and (self.heap_config.get('gc_concurrent') or self.target not in ('linux-x64', 'windows-x64')):
                continue
            next_label = f"gc_stat_next_{lid}_{index}"
            a.cmp_r64_imm("rcx", index)
            a.jcc("ne", next_label)
            a.mov_rax_rip_qword(name)
            a.shl_rax_imm8(3)
            a.or_rax_imm8(1)
            a.jmp(done)
            a.mark(next_label)
        a.mark(invalid)
        a.mov_rax_imm64(enc_void())
        a.mark(done)
        a.ret()

    def emit_gc_lock_profile_clock_function(self) -> None:
        """Return a QPC tick without managed allocation (Win64 ABI)."""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_gc_lock_profile_clock')
        a.sub_rsp_imm8(0x28)
        a.lea_r64_membase_disp('rcx', 'rsp', 0x20)
        a.mov_rax_rip_qword('iat_QueryPerformanceCounter')
        a.call_rax()
        a.test_r64_r64('rax', 'rax')
        a.jcc('ne', 'gc_lock_profile_clock_ok')
        a.xor_r32_r32('eax', 'eax')
        a.jmp('gc_lock_profile_clock_done')
        a.mark('gc_lock_profile_clock_ok')
        a.mov_r64_membase_disp('rax', 'rsp', 0x20)
        a.mark('gc_lock_profile_clock_done')
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_gc_lock_profile_record_function(self) -> None:
        """Record one category (RCX), duration (RDX), and end tick (R8)."""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_gc_lock_profile_record')
        a.test_r64_r64('rdx', 'rdx')
        a.jcc('e', 'gc_lock_profile_record_done')
        a.cmp_r64_imm('rcx', 8)
        a.jcc('ae', 'gc_lock_profile_record_done')
        a.mov_r64_r64('r11', 'rcx')
        a.imul_r64_r64_imm('rcx', 'rcx', 48)
        a.lea_r64_rip('r9', 'gc_lock_profile_data')
        a.add_r64_r64('r9', 'rcx')
        a.mov_r64_membase_disp('rax', 'r9', 0)
        a.inc_r64('rax')
        a.mov_membase_disp_r64('r9', 0, 'rax')
        a.mov_r64_membase_disp('rax', 'r9', 8)
        a.add_r64_r64('rax', 'rdx')
        a.mov_membase_disp_r64('r9', 8, 'rax')
        a.mov_r64_membase_disp('rax', 'r9', 16)
        a.cmp_r64_r64('rdx', 'rax')
        a.jcc('be', 'gc_lock_profile_max_done')
        a.mov_membase_disp_r64('r9', 16, 'rdx')
        a.mov_membase_disp_r64('r9', 24, 'r8')
        a.mark('gc_lock_profile_max_done')
        # A 2 ms outlier uses duration*500 >= QPC frequency. No division,
        # allocation, heap lock, or Windows call occurs in this helper.
        a.imul_r64_r64_imm('r10', 'rdx', 500)
        a.mov_rax_rip_qword('gc_lock_profile_frequency')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'gc_lock_profile_record_done')
        a.cmp_r64_r64('r10', 'rax')
        a.jcc('b', 'gc_lock_profile_record_done')
        a.mov_r64_membase_disp('rax', 'r9', 32)
        a.inc_r64('rax')
        a.mov_membase_disp_r64('r9', 32, 'rax')
        a.mov_membase_disp_r64('r9', 40, 'r8')
        # Each category has one writer. The oldest slot is overwritten after
        # sixteen slow events; readers use slow_count to locate the newest.
        a.mov_r64_r64('r10', 'rax')
        a.dec_r64('r10')
        a.and_r64_imm('r10', 15)
        a.shl_r64_imm8('r10', 4)
        a.imul_r64_r64_imm('r11', 'r11', 256)
        a.lea_r64_rip('rax', 'gc_lock_profile_outliers')
        a.add_r64_r64('rax', 'r11')
        a.add_r64_r64('rax', 'r10')
        a.mov_membase_disp_r64('rax', 0, 'rdx')
        a.mov_membase_disp_r64('rax', 8, 'r8')
        a.mark('gc_lock_profile_record_done')
        a.ret()

    def emit_gc_lock_stat_function(self) -> None:
        """Read an independent lock-profile scalar after the measured run."""
        a = self.asm
        a.mark('fn_gc_lock_stat')
        if not self.heap_config.get('gc_lock_profile'):
            a.mov_rax_imm64(enc_void())
            a.ret()
            return
        self.ensure_gc_data()
        a.mov_r64_r64('rax', 'rcx')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', 1)
        a.jcc('ne', 'gc_lock_stat_invalid')
        a.sar_r64_imm8('rcx', 3)
        a.test_r64_r64('rcx', 'rcx')
        a.jcc('ne', 'gc_lock_stat_data')
        a.mov_rax_rip_qword('gc_lock_profile_frequency')
        a.jmp('gc_lock_stat_return')
        a.mark('gc_lock_stat_data')
        a.cmp_r64_imm('rcx', 190)
        a.jcc('a', 'gc_lock_stat_extended')
        a.cmp_r64_imm('rcx', 30)
        a.jcc('a', 'gc_lock_stat_outlier')
        a.dec_r64('rcx')
        a.jmp('gc_lock_stat_data_load')
        a.mark('gc_lock_stat_extended')
        a.cmp_r64_imm('rcx', 208)
        a.jcc('a', 'gc_lock_stat_extended_outlier')
        a.sub_r64_imm('rcx', 161)
        a.jmp('gc_lock_stat_data_load')
        a.mark('gc_lock_stat_extended_outlier')
        a.cmp_r64_imm('rcx', 304)
        a.jcc('a', 'gc_lock_stat_invalid')
        a.sub_r64_imm('rcx', 49)
        a.jmp('gc_lock_stat_outlier_load')
        a.mark('gc_lock_stat_data_load')
        a.lea_r64_rip('r11', 'gc_lock_profile_data')
        a.mov_r64_mem_bis('rax', 'r11', 'rcx', 8, 0)
        a.jmp('gc_lock_stat_return')
        a.mark('gc_lock_stat_outlier')
        a.sub_r64_imm('rcx', 31)
        a.mark('gc_lock_stat_outlier_load')
        a.lea_r64_rip('r11', 'gc_lock_profile_outliers')
        a.mov_r64_mem_bis('rax', 'r11', 'rcx', 8, 0)
        a.mark('gc_lock_stat_return')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)
        a.ret()
        a.mark('gc_lock_stat_invalid')
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_gc_lock_profile_begin(self, label: str) -> None:
        if self.heap_config.get('gc_lock_profile'):
            self.used_helpers.add('fn_gc_lock_profile_clock')
            self.asm.call('fn_gc_lock_profile_clock')
            self.asm.mov_rip_qword_rax(label)

    def emit_gc_lock_profile_finish(self, label: str, category: int) -> None:
        if not self.heap_config.get('gc_lock_profile'):
            return
        self.used_helpers.update(('fn_gc_lock_profile_clock', 'fn_gc_lock_profile_record'))
        a = self.asm
        lid = self.new_label_id()
        done = f'gc_lock_profile_finish_{lid}'
        a.call('fn_gc_lock_profile_clock')
        a.mov_r64_r64('r8', 'rax')
        a.mov_rax_rip_qword(label)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', done)
        a.cmp_r64_r64('r8', 'rax')
        a.jcc('b', done)
        a.mov_r64_r64('rdx', 'r8')
        a.sub_r64_r64('rdx', 'rax')
        a.mov_r32_imm32('ecx', category)
        a.call('fn_gc_lock_profile_record')
        a.mark(done)

    def emit_heap_bytes_used_function(self) -> None:
        """Emit fn_heap_bytes_used() -> tagged int.
        Returns (heap_ptr - heap_base) as a tagged int.
        """
        self.ensure_gc_data()
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
        a = self.asm
        a.mark('fn_heap_bytes_used')
        if threaded_heap:
            a.sub_rsp_imm8(0x28)
            a.call('fn_heap_enter')
        a.mov_rax_rip_qword('heap_ptr')
        a.mov_r10_rax()
        a.mov_rax_rip_qword('heap_base')
        a.sub_r64_r64('r10', 'rax')
        a.mov_r64_r64('rax', 'r10')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)  # TAG_INT
        if threaded_heap:
            a.call('fn_heap_leave')
            a.add_rsp_imm8(0x28)
        a.ret()

    def emit_heap_bytes_committed_function(self) -> None:
        """Emit fn_heap_bytes_committed() -> tagged int.

        Returns (heap_end - heap_base) as a tagged int.
        """
        self.ensure_gc_data()
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
        a = self.asm
        a.mark('fn_heap_bytes_committed')
        if threaded_heap:
            a.sub_rsp_imm8(0x28)
            a.call('fn_heap_enter')
        a.mov_rax_rip_qword('heap_end')
        a.mov_r10_rax()
        a.mov_rax_rip_qword('heap_base')
        a.sub_r64_r64('r10', 'rax')
        a.mov_r64_r64('rax', 'r10')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)  # TAG_INT
        if threaded_heap:
            a.call('fn_heap_leave')
            a.add_rsp_imm8(0x28)
        a.ret()

    def emit_heap_bytes_reserved_function(self) -> None:
        """Emit fn_heap_bytes_reserved() -> tagged int.

        Returns (heap_reserve_end - heap_base) as a tagged int.
        """
        self.ensure_gc_data()
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
        a = self.asm
        a.mark('fn_heap_bytes_reserved')
        if threaded_heap:
            a.sub_rsp_imm8(0x28)
            a.call('fn_heap_enter')
        a.mov_rax_rip_qword('heap_reserve_end')
        a.mov_r10_rax()
        a.mov_rax_rip_qword('heap_base')
        a.sub_r64_r64('r10', 'rax')
        a.mov_r64_r64('rax', 'r10')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)  # TAG_INT
        if threaded_heap:
            a.call('fn_heap_leave')
            a.add_rsp_imm8(0x28)
        a.ret()

    def emit_heap_free_blocks_function(self) -> None:
        """Emit fn_heap_free_blocks() -> tagged int.

        Counts the number of blocks in the GC free list (gc_free_head).

        Safety:
        - Validates that each node pointer is within [heap_base, heap_end)
          and 8-byte aligned before dereferencing.
        - If an invalid pointer is detected (corruption), returns 0 instead of crashing.
        - Hard caps iterations to avoid infinite loops on cycles.
        """
        if self.heap_config.get('gc_concurrent'):
            self.emit_concurrent_gc_heap_free_stat(False)
            return
        self.ensure_gc_data()
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
        a = self.asm
        a.mark('fn_heap_free_blocks')
        a.push_r13()
        if threaded_heap:
            a.sub_rsp_imm8(0x20)
            a.call('fn_heap_enter')

        # r8 = count (u64)
        a.xor_r32_r32('r8d', 'r8d')

        # r10 = cur
        a.mov_rax_rip_qword('gc_free_head')
        a.mov_r64_r64('r10', 'rax')

        # r11 = heap_base (free-list nodes are header pointers)
        a.mov_rax_rip_qword('heap_base')
        a.mov_r64_r64('r11', 'rax')

        # r9 = heap_end
        a.mov_rax_rip_qword('heap_end')
        a.mov_r64_r64('r9', 'rax')

        # r13 = iter cap
        a.mov_r64_imm64('r13', 200000)  # plenty; avoids infinite loops

        lid = self.new_label_id()
        L_LOOP = f"hfb_loop_{lid}"
        L_DONE = f"hfb_done_{lid}"
        L_BAD = f"hfb_bad_{lid}"

        a.mark(L_LOOP)
        a.cmp_r64_imm('r10', 0)
        a.jcc('e', L_DONE)

        # iter cap
        a.dec_r64('r13')
        a.jcc('z', L_BAD)

        # sanity: heap_base_payload <= cur < heap_end
        a.cmp_r64_r64('r10', 'r11')
        a.jcc('b', L_BAD)
        a.cmp_r64_r64('r10', 'r9')
        a.jcc('ae', L_BAD)

        # alignment
        a.test_r64_imm32('r10', 7)
        a.jcc('ne', L_BAD)

        # count++
        a.inc_r32('r8d')

        # next = [cur + GC_OFF_NEXT_FREE]
        a.mov_r64_membase_disp('r10', 'r10', GC_OFF_NEXT_FREE)
        a.jmp(L_LOOP)

        a.mark(L_BAD)
        a.xor_r32_r32('r8d', 'r8d')

        a.mark(L_DONE)
        a.mov_r64_r64('rax', 'r8')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)  # TAG_INT
        if threaded_heap:
            a.call('fn_heap_leave')
            a.add_rsp_imm8(0x20)
        a.pop_r13()
        a.ret()

    def emit_heap_free_bytes_function(self) -> None:
        """Emit fn_heap_free_bytes() -> tagged int.

        Sums the header-resident block size for each free block in gc_free_head.
        Note: block_size includes the GC header (i.e. total block bytes).

        Safety:
        - Validates that each node pointer is within [heap_base, heap_end)
          and 8-byte aligned before dereferencing.
        - If an invalid pointer is detected (corruption), returns 0 instead of crashing.
        - Hard caps iterations to avoid infinite loops on cycles.
        """
        if self.heap_config.get('gc_concurrent'):
            self.emit_concurrent_gc_heap_free_stat(True)
            return
        self.ensure_gc_data()
        threaded_heap = bool(getattr(self, 'native_threads_possible', True))
        if threaded_heap:
            self.used_helpers.update({'fn_heap_enter', 'fn_heap_leave'})
        a = self.asm
        a.mark('fn_heap_free_bytes')
        a.push_r13()
        if threaded_heap:
            a.sub_rsp_imm8(0x20)
            a.call('fn_heap_enter')

        # r8 = sum_bytes (u64)
        a.xor_r32_r32('r8d', 'r8d')

        # r10 = cur
        a.mov_rax_rip_qword('gc_free_head')
        a.mov_r64_r64('r10', 'rax')

        # r11 = heap_base (free-list nodes are header pointers)
        a.mov_rax_rip_qword('heap_base')
        a.mov_r64_r64('r11', 'rax')

        # r9 = heap_end
        a.mov_rax_rip_qword('heap_end')
        a.mov_r64_r64('r9', 'rax')

        # r13 = iter cap
        a.mov_r64_imm64('r13', 200000)

        lid = self.new_label_id()
        L_LOOP = f"hfb2_loop_{lid}"
        L_DONE = f"hfb2_done_{lid}"
        L_BAD = f"hfb2_bad_{lid}"

        a.mark(L_LOOP)
        a.cmp_r64_imm('r10', 0)
        a.jcc('e', L_DONE)

        a.dec_r64('r13')
        a.jcc('z', L_BAD)

        # sanity
        a.cmp_r64_r64('r10', 'r11')
        a.jcc('b', L_BAD)
        a.cmp_r64_r64('r10', 'r9')
        a.jcc('ae', L_BAD)
        a.test_r64_imm32('r10', 7)
        a.jcc('ne', L_BAD)

        # load header block size and sum
        a.mov_r64_membase_disp('rax', 'r10', 0)
        a.and_r64_imm('rax', GC_BLOCK_SIZE_MASK)
        a.add_r64_r64('r8', 'rax')

        # next
        a.mov_r64_membase_disp('r10', 'r10', GC_OFF_NEXT_FREE)
        a.jmp(L_LOOP)

        a.mark(L_BAD)
        a.xor_r32_r32('r8d', 'r8d')

        a.mark(L_DONE)
        a.mov_r64_r64('rax', 'r8')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(1)  # TAG_INT
        if threaded_heap:
            a.call('fn_heap_leave')
            a.add_rsp_imm8(0x20)
        a.pop_r13()
        a.ret()

    def emit_heap_grow_function(self) -> None:
        """Emit committed-heap growth within the process-wide reservation."""

        self.ensure_gc_data()
        a = self.asm
        a.mark("fn_heap_grow")

        cfg = getattr(self, 'heap_config', None) or {}
        grow_min = int(cfg.get('grow_min_bytes') or HEAP_GROW_MIN)
        if grow_min <= 0:
            grow_min = HEAP_GROW_MIN
        grow_min = align_up(grow_min, self._heap_page_size())

        # Win64 ABI: save non-volatiles and keep 16-byte alignment at CALLs.
        a.push_rbx()
        a.push_r12()
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_ok = f"hg_ok_{lid}"
        l_bitmap_ok = f"hg_bitmap_ok_{lid}"
        l_bitmap_call = f"hg_bitmap_call_{lid}"
        l_call = f"hg_call_{lid}"
        l_fail = f"hg_fail_{lid}"
        l_done = f"hg_done_{lid}"
        l_use_min = f"hg_use_min_{lid}"

        # r11 = old_end
        a.mov_rax_rip_qword("heap_end")
        a.mov_r64_r64("r11", "rax")

        a.cmp_r64_r64("rcx", "r11")
        a.jcc("be", l_ok)

        # Round the required growth to whole pages.
        a.mov_r64_r64("rdx", "rcx")
        a.sub_r64_r64("rdx", "r11")
        a.add_r64_imm("rdx", self._heap_page_size() - 1)
        a.and_r64_imm("rdx", -self._heap_page_size())

        # cmp r64, imm32 sign-extends its immediate. Large user quanta need
        # a full-width register comparison, not a truncated signed operand.
        if grow_min <= 0x7FFFFFFF:
            a.cmp_r64_imm("rdx", grow_min)
        else:
            a.mov_r64_imm64("r10", grow_min)
            a.cmp_r64_r64("rdx", "r10")
        a.jcc("ae", l_use_min)
        a.mov_r64_imm64("rdx", grow_min)
        a.mark(l_use_min)

        # RBX preserves the preferred new end across native API calls.
        a.mov_r64_r64("rbx", "r11")
        a.add_r64_r64("rbx", "rdx")

        # The growth quantum is a preference, not an extra reservation demand.
        # RCX still holds the actual requested end. Clamp the preferred end
        # only when the request itself fits; never commit beyond the reserve.
        a.mov_rax_rip_qword("heap_reserve_end")
        a.cmp_r64_r64("rcx", "rax")
        a.jcc("a", l_fail)
        a.cmp_r64_r64("rbx", "rax")
        a.jcc("be", l_call)
        a.mov_r64_r64("rbx", "rax")

        # Grow the bitmap first so GC metadata always covers committed heap pages.
        a.mark(l_call)
        a.mov_rax_rip_qword("heap_base")
        a.mov_r64_r64("r10", "rbx")
        a.sub_r64_r64("r10", "rax")  # committed heap bytes after growth
        a.add_r64_imm("r10", 63)
        a.shr_r64_imm8("r10", 6)  # required bitmap bytes
        a.add_r64_imm("r10", self._heap_page_size() - 1)
        a.and_r64_imm("r10", -self._heap_page_size())

        a.mov_rax_rip_qword("gc_mark_bits_base")
        a.mov_r64_r64("r12", "rax")
        a.add_r64_r64("r12", "r10")  # r12 = required bitmap committed end

        a.mov_rax_rip_qword("gc_mark_bits_end")
        a.cmp_r64_r64("rax", "r12")
        a.jcc("ae", l_bitmap_ok)

        a.mov_rax_rip_qword("gc_mark_bits_reserve_end")
        a.cmp_r64_r64("r12", "rax")
        a.jcc("be", l_bitmap_call)
        a.jmp(l_fail)

        a.mark(l_bitmap_call)
        a.mov_rax_rip_qword("gc_mark_bits_end")
        a.mov_r64_r64("rcx", "rax")
        a.mov_r64_r64("rdx", "r12")
        a.sub_r64_r64("rdx", "rax")
        a.mov_r8d_imm32(0x1000)  # MEM_COMMIT
        a.mov_r9d_imm32(0x04)    # PAGE_READWRITE
        a.mov_rax_rip_qword("iat_VirtualAlloc")
        a.call_rax()

        a.test_r64_r64("rax", "rax")
        a.jcc("e", l_fail)

        a.mov_r64_r64("rax", "r12")
        a.mov_rip_qword_rax("gc_mark_bits_end")

        a.mark(l_bitmap_ok)
        a.mov_rax_rip_qword("heap_end")
        a.mov_r64_r64("r11", "rax")
        a.mov_r64_r64("rcx", "r11")
        a.mov_r64_r64("rdx", "rbx")
        a.sub_r64_r64("rdx", "r11")
        a.mov_r8d_imm32(0x1000)  # MEM_COMMIT
        a.mov_r9d_imm32(0x04)    # PAGE_READWRITE
        a.mov_rax_rip_qword("iat_VirtualAlloc")
        a.call_rax()

        a.test_r64_r64("rax", "rax")
        a.jcc("e", l_fail)

        # Publish the heap-end cursor held in RBX.
        a.mov_r64_r64("rax", "rbx")
        a.mov_rip_qword_rax("heap_end")

        a.mark(l_ok)
        a.xor_eax_eax()
        a.inc_r32("eax")
        a.jmp(l_done)

        a.mark(l_fail)
        a.xor_eax_eax()

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.pop_reg("r12")
        a.pop_rbx()
        a.ret()
