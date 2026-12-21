"""Runtime/builtins codegen mixin.

This module emits small helper routines and language builtins that are shared across
programs (e.g. typeof(), toNumber(), value/string equality helpers, argv init, and
an unhandled-error abort helper).
"""

from __future__ import annotations

from ..constants import (CALLSTAT_STRUCT_ID, ERROR_STRUCT_ID, GC_BLOCK_SIZE_MASK, GC_HEADER_SIZE, GC_OFF_BLOCK_SIZE,
                         OBJ_ARRAY, OBJ_ARRAY_IMM, OBJ_BUILTIN, OBJ_BYTES, OBJ_CLOSURE, OBJ_FLOAT, OBJ_FUNCTION, OBJ_STRING, OBJ_STRUCT,
                         OBJ_STRUCTTYPE, OBJ_THREAD, OBJ_NATIVE_PTR, TAG_BOOL, TAG_ENUM, TAG_FLOAT, TAG_INT, TAG_PTR, TAG_VOID, )
from ..tools import enc_bool, enc_int, enc_void
from ..pe import KERNEL32


class CodegenRuntime:
    """Codegen mixin for small runtime helpers and builtins.

    This mixin is composed into :class:`mlc.codegen.codegen.Codegen`. It assumes
    helpers/fields provided by other mixins (notably CodegenCore), such as:

    - ``self.asm``: instruction emitter
    - ``self.new_label_id()``: unique label generator
    - ``self.rdata`` / ``self.data``: constant & global builders
    - helper emitters like ``emit_writefile`` / ``emit_writefile_ptr_len``
    """

    def emit_make_error_const_function(self) -> None:
        """Share cold error construction; RCX is a tagged code, RDX immortal text.

        Save both arguments outside Win64 shadow space across fn_alloc. No
        managed pointer argument needs publishing. Debug location is captured
        at the same allocation boundary as the former inline sequence.
        """
        a = self.asm
        a.mark("fn_make_error_const")
        a.sub_rsp_imm32(56)
        a.mov_membase_disp_r64("rsp", 32, "rcx")
        a.mov_membase_disp_r64("rsp", 40, "rdx")
        a.mov_rcx_imm32(48)
        a.call("fn_alloc")
        a.mov_r64_r64("r11", "rax")
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRUCT, qword=False)
        a.mov_membase_disp_imm32("r11", 4, ERROR_STRUCT_ID, qword=False)
        a.mov_r64_membase_disp("rax", "rsp", 32)
        a.mov_membase_disp_r64("r11", 8, "rax")
        a.mov_r64_membase_disp("rax", "rsp", 40)
        a.mov_membase_disp_r64("r11", 16, "rax")
        a.mov_rax_rip_qword("dbg_loc_script")
        a.mov_membase_disp_r64("r11", 24, "rax")
        a.mov_rax_rip_qword("dbg_loc_func")
        a.mov_membase_disp_r64("r11", 32, "rax")
        a.mov_rax_rip_qword("dbg_loc_line")
        a.mov_membase_disp_r64("r11", 40, "rax")
        a.mov_r64_r64("rax", "r11")
        a.add_rsp_imm32(56)
        a.ret()

    def emit_cpu_init_function(self) -> None:
        """Probe x86 capabilities once and publish detected/active masks.

        Feature bits are deliberately runtime-owned so every hot path performs
        only a cheap mask test.  AVX/AVX2 are enabled only when both CPUID and
        XGETBV confirm operating-system YMM-state support.
        """
        a = self.asm
        a.mark('fn_cpu_init')

        lid = self.new_label_id()
        l_have_leaf1 = f"cpuinit_leaf1_{lid}"
        l_no_sse2 = f"cpuinit_no_sse2_{lid}"
        l_no_sse42 = f"cpuinit_no_sse42_{lid}"
        l_no_aes = f"cpuinit_no_aes_{lid}"
        l_no_pclmul = f"cpuinit_no_pclmul_{lid}"
        l_no_avx = f"cpuinit_no_avx_{lid}"
        l_leaf7 = f"cpuinit_leaf7_{lid}"
        l_no_avx2 = f"cpuinit_no_avx2_{lid}"
        l_no_sha = f"cpuinit_no_sha_{lid}"
        l_no_erms = f"cpuinit_no_erms_{lid}"
        l_no_fsrm = f"cpuinit_no_fsrm_{lid}"
        l_store = f"cpuinit_store_{lid}"
        l_done = f"cpuinit_done_{lid}"

        a.push_reg('rbx')
        a.xor_r32_r32('r9d', 'r9d')
        a.xor_r32_r32('eax', 'eax')
        a.xor_r32_r32('ecx', 'ecx')
        a.cpuid()
        a.mov_r32_r32('r11d', 'eax')
        a.cmp_r32_imm('r11d', 1)
        a.jcc('ae', l_have_leaf1)
        a.jmp(l_store)

        a.mark(l_have_leaf1)
        a.mov_r32_imm32('eax', 1)
        a.xor_r32_r32('ecx', 'ecx')
        a.cpuid()

        # SSE2 (leaf 1 EDX bit 26).
        a.mov_r32_r32('r8d', 'edx')
        a.and_r32_imm('r8d', 1 << 26)
        a.jcc('e', l_no_sse2)
        a.or_r32_imm('r9d', 1)
        a.mark(l_no_sse2)

        # SSE4.2 / CRC32 (leaf 1 ECX bit 20).
        a.mov_r32_r32('r8d', 'ecx')
        a.and_r32_imm('r8d', 1 << 20)
        a.jcc('e', l_no_sse42)
        a.or_r32_imm('r9d', 2)
        a.mark(l_no_sse42)

        # PCLMUL gates IEEE CRC folding; AES-NI is available to other dispatchers.
        a.mov_r32_r32('r8d', 'ecx')
        a.and_r32_imm('r8d', 1 << 25)
        a.jcc('e', l_no_aes)
        a.or_r32_imm('r9d', 16)
        a.mark(l_no_aes)
        a.mov_r32_r32('r8d', 'ecx')
        a.and_r32_imm('r8d', 1 << 1)
        a.jcc('e', l_no_pclmul)
        a.or_r32_imm('r9d', 32)
        a.mark(l_no_pclmul)

        # AVX requires CPU AVX + OSXSAVE and XCR0.XMM/YMM state.
        a.mov_r32_r32('r10d', 'ecx')
        a.and_r32_imm('r10d', (1 << 27) | (1 << 28))
        a.cmp_r32_imm('r10d', (1 << 27) | (1 << 28))
        a.jcc('ne', l_no_avx)

        a.xor_r32_r32('ecx', 'ecx')
        a.xgetbv()
        a.and_r32_imm('eax', 0x6)
        a.cmp_r32_imm('eax', 0x6)
        a.jcc('ne', l_no_avx)
        a.or_r32_imm('r9d', 4)
        a.mark(l_no_avx)

        a.mark(l_leaf7)
        a.cmp_r32_imm('r11d', 7)
        a.jcc('b', l_store)
        a.mov_r32_imm32('eax', 7)
        a.xor_r32_r32('ecx', 'ecx')
        a.cpuid()

        # AVX2 is usable only when the AVX state test above passed.
        a.mov_r32_r32('r8d', 'r9d')
        a.and_r32_imm('r8d', 4)
        a.jcc('e', l_no_avx2)
        a.mov_r32_r32('r8d', 'ebx')
        a.and_r32_imm('r8d', 1 << 5)
        a.jcc('e', l_no_avx2)
        a.or_r32_imm('r9d', 8)
        a.mark(l_no_avx2)

        a.mov_r32_r32('r8d', 'ebx')
        a.and_r32_imm('r8d', 1 << 29)
        a.jcc('e', l_no_sha)
        a.or_r32_imm('r9d', 64)
        a.mark(l_no_sha)
        # ERMS: CPUID.7.0:EBX[9]; FSRM: EDX[4] (MOVS only, not STOS).
        a.mov_r32_r32('r8d', 'ebx')
        a.and_r32_imm('r8d', 1 << 9)
        a.jcc('e', l_no_erms)
        a.or_r32_imm('r9d', 128)
        a.mark(l_no_erms)
        a.mov_r32_r32('r8d', 'edx')
        a.and_r32_imm('r8d', 1 << 4)
        a.jcc('e', l_no_fsrm)
        a.or_r32_imm('r9d', 256)
        a.mark(l_no_fsrm)

        a.mark(l_store)
        a.mov_r32_r32('eax', 'r9d')
        a.mov_rip_dword_eax('cpu_features_detected')
        a.mov_rip_dword_eax('cpu_features_active')
        a.shr_r32_imm8('eax', 3)
        a.and_r32_imm('eax', 1)
        a.mov_rip_dword_eax('cpu_has_avx2')

        a.mark(l_done)
        a.pop_reg('rbx')
        a.ret()

    def emit_runtime_cpu_features_function(self) -> None:
        """Return the detected feature bitmask as a tagged MiniLang int."""
        a = self.asm
        a.mark('fn_runtime_cpu_features')
        a.mov_eax_rip_dword('cpu_features_detected')
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.ret()

    def emit_runtime_cpu_active_features_function(self) -> None:
        """Return the currently active dispatch mask as a tagged int."""
        a = self.asm
        a.mark('fn_runtime_cpu_active_features')
        a.mov_eax_rip_dword('cpu_features_active')
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.ret()

    def emit_runtime_cpu_set_mask_function(self) -> None:
        """Mask detected features for deterministic fallback tests.

        A negative mask restores all detected features.  Unsupported bits can
        never be enabled because the requested mask is ANDed with detection.
        The previous active mask is returned.
        """
        a = self.asm
        a.mark('fn_runtime_cpu_set_mask')
        lid = self.new_label_id()
        l_fail = f'cpumask_fail_{lid}'
        l_requested = f'cpumask_requested_{lid}'
        l_store = f'cpumask_store_{lid}'

        a.mov_r64_r64('r8', 'rcx')
        a.and_r64_imm('r8', 7)
        a.cmp_r64_imm('r8', TAG_INT)
        a.jcc('ne', l_fail)
        a.mov_eax_rip_dword('cpu_features_active')
        a.mov_r32_r32('r11d', 'eax')
        a.sar_r64_imm8('rcx', 3)
        a.cmp_r64_imm('rcx', 0)
        a.jcc('ge', l_requested)
        a.mov_eax_rip_dword('cpu_features_detected')
        a.jmp(l_store)
        a.mark(l_requested)
        a.mov_eax_rip_dword('cpu_features_detected')
        a.and_r32_r32('eax', 'ecx')
        a.mark(l_store)
        a.mov_rip_dword_eax('cpu_features_active')
        a.mov_r32_r32('r10d', 'eax')
        a.shr_r32_imm8('r10d', 3)
        a.and_r32_imm('r10d', 1)
        a.mov_r32_r32('eax', 'r10d')
        a.mov_rip_dword_eax('cpu_has_avx2')
        a.mov_r32_r32('eax', 'r11d')
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.ret()
        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_mem_eq_bytes_function(self) -> None:
        """Emit fn_mem_eq_bytes(p1, p2, len) -> bool."""
        a = self.asm
        a.mark('fn_mem_eq_bytes')

        lid = self.new_label_id()
        l_true = f"memeq_true_{lid}"
        l_false = f"memeq_false_{lid}"
        l_false_avx = f"memeq_false_avx_{lid}"
        l_avx_check = f"memeq_avx_check_{lid}"
        l_avx_loop = f"memeq_avx_loop_{lid}"
        l_avx_done = f"memeq_avx_done_{lid}"
        l_sse_check = f"memeq_sse_check_{lid}"
        l_sse_loop = f"memeq_sse_loop_{lid}"
        l_tail = f"memeq_tail_{lid}"
        l_tail_loop = f"memeq_tail_loop_{lid}"
        l_done = f"memeq_done_{lid}"

        a.cmp_r64_r64('rcx', 'rdx')
        a.jcc('e', l_true)
        a.test_r32_r32('r8d', 'r8d')
        a.jcc('e', l_true)

        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('r10', 'rdx')
        a.mov_r32_r32('r11d', 'r8d')

        a.mov_eax_rip_dword('cpu_has_avx2')
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_sse_check)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('b', l_sse_check)

        a.mark(l_avx_check)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('b', l_avx_done)
        a.mark(l_avx_loop)
        a.vmovdqu_ymm_membase_disp('ymm0', 'r9', 0)
        a.vmovdqu_ymm_membase_disp('ymm1', 'r10', 0)
        a.vpcmpeqb_ymm_ymm_ymm('ymm0', 'ymm0', 'ymm1')
        a.vpmovmskb_r32_ymm('eax', 'ymm0')
        a.cmp_r32_imm('eax', 0xFFFFFFFF)
        a.jcc('ne', l_false_avx)
        a.add_r64_imm('r9', 32)
        a.add_r64_imm('r10', 32)
        a.sub_r32_imm('r11d', 32)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('ae', l_avx_loop)

        a.mark(l_avx_done)
        a.vzeroupper()

        a.mark(l_sse_check)
        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 1)
        a.jcc('e', l_tail)
        a.mark(l_sse_loop)
        a.cmp_r32_imm('r11d', 16)
        a.jcc('b', l_tail)
        a.movdqu_xmm_membase_disp('xmm0', 'r9', 0)
        a.movdqu_xmm_membase_disp('xmm1', 'r10', 0)
        a.pcmpeqb_xmm_xmm('xmm0', 'xmm1')
        a.pmovmskb_r32_xmm('eax', 'xmm0')
        a.cmp_r32_imm('eax', 0xFFFF)
        a.jcc('ne', l_false)
        a.add_r64_imm('r9', 16)
        a.add_r64_imm('r10', 16)
        a.sub_r32_imm('r11d', 16)
        a.jmp(l_sse_loop)

        a.mark(l_tail)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_true)
        a.mark(l_tail_loop)
        a.movzx_r32_membase_disp('eax', 'r9', 0)
        a.movzx_r32_membase_disp('edx', 'r10', 0)
        a.cmp_r32_r32('eax', 'edx')
        a.jcc('ne', l_false)
        a.inc_r64('r9')
        a.inc_r64('r10')
        a.dec_r32('r11d')
        a.jcc('ne', l_tail_loop)
        a.jmp(l_true)

        a.mark(l_false_avx)
        a.vzeroupper()
        a.jmp(l_false)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))

        a.mark(l_done)
        a.ret()

    def emit_bytes_constant_time_eq_function(self) -> None:
        """Emit bytesConstantTimeEquals(a, b) without value-dependent exits."""
        a = self.asm
        a.mark('fn_bytes_constant_time_eq')
        lid = self.new_label_id()
        l_false = f'cteq_false_{lid}'
        l_loop = f'cteq_loop_{lid}'
        l_finish = f'cteq_finish_{lid}'
        l_true = f'cteq_true_{lid}'
        l_done = f'cteq_done_{lid}'

        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('r10', 'rdx')
        for reg in ('r9', 'r10'):
            a.mov_r64_r64('rax', reg)
            a.and_r64_imm('rax', 7)
            a.cmp_r64_imm('rax', TAG_PTR)
            a.jcc('ne', l_false)
            a.mov_r32_membase_disp('eax', reg, 0)
            a.cmp_r32_imm('eax', OBJ_BYTES)
            a.jcc('ne', l_false)
        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.mov_r32_membase_disp('eax', 'r10', 4)
        a.cmp_r32_r32('r11d', 'eax')
        a.jcc('ne', l_false)
        a.xor_r32_r32('ecx', 'ecx')
        a.xor_r32_r32('edx', 'edx')
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_true)
        a.mark(l_loop)
        a.lea_r64_mem_bis('rax', 'r9', 'rcx', 1, 8)
        a.movzx_r32_membase_disp('r8d', 'rax', 0)
        a.lea_r64_mem_bis('rax', 'r10', 'rcx', 1, 8)
        a.movzx_r32_membase_disp('eax', 'rax', 0)
        a.xor_r32_r32('eax', 'r8d')
        a.or_r32_r32('edx', 'eax')
        a.inc_r32('ecx')
        a.cmp_r32_r32('ecx', 'r11d')
        a.jcc('b', l_loop)
        a.mark(l_finish)
        a.test_r32_r32('edx', 'edx')
        a.jcc('e', l_true)
        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)
        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))
        a.mark(l_done)
        a.ret()

    def _ensure_byte_search_table(self) -> None:
        """Materialize 256 AVX-width byte splats for dynamic byte searches."""
        if 'byte_broadcast_table' in getattr(self.rdata, 'labels', {}):
            return
        self.rdata.add_bytes('byte_broadcast_table', b''.join(bytes((i,)) * 32 for i in range(256)))

    def _emit_byte_scan_loop_header(self, label: str) -> None:
        a = self.asm
        # Skip longer padding with a five-byte forward jump. Shorter padding
        # falls through, so removing a jump-to-next cannot undo alignment.
        if -a.pos % 64 > 5:
            a.jmp(label)
        a.align_loop(alignment=64)
        a.mark(label)

    def emit_find_byte_forward_function(self) -> None:
        """Emit raw find-byte helper: (ptr, length, byte) -> int32 index/-1."""
        self._ensure_byte_search_table()
        a = self.asm
        a.mark('fn_find_byte_forward')
        lid = self.new_label_id()
        l_avx_loop = f'findb_avx_loop_{lid}'
        l_avx_done = f'findb_avx_done_{lid}'
        l_avx_found = f'findb_avx_found_{lid}'
        l_sse = f'findb_sse_{lid}'
        l_sse_loop = f'findb_sse_loop_{lid}'
        l_sse_found = f'findb_sse_found_{lid}'
        l_scalar = f'findb_scalar_{lid}'
        l_scalar_loop = f'findb_scalar_loop_{lid}'
        l_scalar_found = f'findb_scalar_found_{lid}'
        l_miss = f'findb_miss_{lid}'

        a.mov_r64_r64('r9', 'rcx')
        a.mov_r32_r32('r11d', 'edx')
        a.and_r32_imm('r8d', 0xFF)
        a.shl_r64_imm8('r8', 5)
        a.lea_rax_rip('byte_broadcast_table')
        a.add_r64_r64('r8', 'rax')
        a.xor_r32_r32('ecx', 'ecx')

        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 8)
        a.jcc('e', l_sse)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('b', l_sse)
        a.vmovdqu_ymm_membase_disp('ymm1', 'r8', 0)
        self._emit_byte_scan_loop_header(l_avx_loop)
        a.vmovdqu_ymm_membase_disp('ymm0', 'r9', 0)
        a.vpcmpeqb_ymm_ymm_ymm('ymm0', 'ymm0', 'ymm1')
        a.vpmovmskb_r32_ymm('eax', 'ymm0')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_avx_found)
        a.add_r64_imm('r9', 32)
        a.add_r32_imm('ecx', 32)
        a.sub_r32_imm('r11d', 32)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('ae', l_avx_loop)
        a.mark(l_avx_done)
        a.vzeroupper()
        a.jmp(l_sse)
        a.mark(l_avx_found)
        a.bsf_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'ecx')
        a.vzeroupper()
        a.ret()

        a.mark(l_sse)
        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 1)
        a.jcc('e', l_scalar)
        a.cmp_r32_imm('r11d', 16)
        a.jcc('b', l_scalar)
        a.movdqu_xmm_membase_disp('xmm1', 'r8', 0)
        self._emit_byte_scan_loop_header(l_sse_loop)
        a.movdqu_xmm_membase_disp('xmm0', 'r9', 0)
        a.pcmpeqb_xmm_xmm('xmm0', 'xmm1')
        a.pmovmskb_r32_xmm('eax', 'xmm0')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_sse_found)
        a.add_r64_imm('r9', 16)
        a.add_r32_imm('ecx', 16)
        a.sub_r32_imm('r11d', 16)
        a.cmp_r32_imm('r11d', 16)
        a.jcc('ae', l_sse_loop)
        a.jmp(l_scalar)
        a.mark(l_sse_found)
        a.bsf_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'ecx')
        a.ret()

        a.mark(l_scalar)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_miss)
        a.movzx_r32_membase_disp('r8d', 'r8', 0)
        a.mark(l_scalar_loop)
        a.cmp_r8_membase_disp('r8b', 'r9', 0)
        a.jcc('e', l_scalar_found)
        a.inc_r64('r9')
        a.inc_r32('ecx')
        a.dec_r32('r11d')
        a.jcc('ne', l_scalar_loop)
        a.mark(l_miss)
        a.mov_r32_imm32('eax', 0xFFFFFFFF)
        a.ret()
        a.mark(l_scalar_found)
        a.mov_r32_r32('eax', 'ecx')
        a.ret()

    def emit_find_byte_reverse_function(self) -> None:
        """Emit raw reverse find-byte helper: (ptr, length, byte) -> index/-1."""
        self._ensure_byte_search_table()
        a = self.asm
        a.mark('fn_find_byte_reverse')
        lid = self.new_label_id()
        l_avx_loop = f'rfindb_avx_loop_{lid}'
        l_avx_found = f'rfindb_avx_found_{lid}'
        l_sse = f'rfindb_sse_{lid}'
        l_sse_loop = f'rfindb_sse_loop_{lid}'
        l_sse_found = f'rfindb_sse_found_{lid}'
        l_scalar = f'rfindb_scalar_{lid}'
        l_scalar_loop = f'rfindb_scalar_loop_{lid}'
        l_scalar_found = f'rfindb_scalar_found_{lid}'
        l_miss = f'rfindb_miss_{lid}'

        a.mov_r64_r64('r9', 'rcx')
        a.add_r64_r64('r9', 'rdx')
        a.mov_r32_r32('r11d', 'edx')
        a.and_r32_imm('r8d', 0xFF)
        a.shl_r64_imm8('r8', 5)
        a.lea_rax_rip('byte_broadcast_table')
        a.add_r64_r64('r8', 'rax')

        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 8)
        a.jcc('e', l_sse)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('b', l_sse)
        a.vmovdqu_ymm_membase_disp('ymm1', 'r8', 0)
        self._emit_byte_scan_loop_header(l_avx_loop)
        a.sub_r64_imm('r9', 32)
        a.sub_r32_imm('r11d', 32)
        a.vmovdqu_ymm_membase_disp('ymm0', 'r9', 0)
        a.vpcmpeqb_ymm_ymm_ymm('ymm0', 'ymm0', 'ymm1')
        a.vpmovmskb_r32_ymm('eax', 'ymm0')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_avx_found)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('ae', l_avx_loop)
        a.vzeroupper()
        a.jmp(l_sse)
        a.mark(l_avx_found)
        a.bsr_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'r11d')
        a.vzeroupper()
        a.ret()

        a.mark(l_sse)
        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 1)
        a.jcc('e', l_scalar)
        a.cmp_r32_imm('r11d', 16)
        a.jcc('b', l_scalar)
        a.movdqu_xmm_membase_disp('xmm1', 'r8', 0)
        self._emit_byte_scan_loop_header(l_sse_loop)
        a.sub_r64_imm('r9', 16)
        a.sub_r32_imm('r11d', 16)
        a.movdqu_xmm_membase_disp('xmm0', 'r9', 0)
        a.pcmpeqb_xmm_xmm('xmm0', 'xmm1')
        a.pmovmskb_r32_xmm('eax', 'xmm0')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_sse_found)
        a.cmp_r32_imm('r11d', 16)
        a.jcc('ae', l_sse_loop)
        a.jmp(l_scalar)
        a.mark(l_sse_found)
        a.bsr_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'r11d')
        a.ret()

        a.mark(l_scalar)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_miss)
        a.movzx_r32_membase_disp('r8d', 'r8', 0)
        a.mark(l_scalar_loop)
        a.dec_r64('r9')
        a.dec_r32('r11d')
        a.cmp_r8_membase_disp('r8b', 'r9', 0)
        a.jcc('e', l_scalar_found)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('ne', l_scalar_loop)
        a.mark(l_miss)
        a.mov_r32_imm32('eax', 0xFFFFFFFF)
        a.ret()
        a.mark(l_scalar_found)
        a.mov_r32_r32('eax', 'r11d')
        a.ret()

    def _emit_search_byte(self, reg: str, byte_reg: str, base: str, reverse: bool) -> None:
        """Replace a logical byte index with its value in the selected direction."""
        a = self.asm
        if reverse:
            a.neg_r64(reg)
        a.add_r64_r64(reg, base)
        a.movzx_r32_membase_disp(byte_reg, reg, 0)

    def _emit_maximal_suffix(self, reverse: bool, opposite_order: bool) -> None:
        a = self.asm
        lid = self.new_label_id()
        l_loop = f'max_suffix_loop_{lid}'
        l_same = f'max_suffix_same_{lid}'
        l_skip = f'max_suffix_skip_{lid}'
        l_advance = f'max_suffix_advance_{lid}'
        l_done = f'max_suffix_done_{lid}'

        # rdx: needle origin, r8d: cut (suffix position + 1), r9d: candidate,
        # r10d: matched offset, r11d: tentative period.
        a.mov_r64_membase_disp('rdx', 'rsp', 0x30)
        a.xor_r32_r32('r8d', 'r8d')
        a.xor_r32_r32('r9d', 'r9d')
        a.mov_r32_imm32('r10d', 1)
        a.mov_r32_imm32('r11d', 1)
        a.mark(l_loop)
        a.mov_r32_r32('eax', 'r9d')
        a.add_r32_r32('eax', 'r10d')
        a.mov_r32_membase_disp('ecx', 'rsp', 0x38)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ae', l_done)
        self._emit_search_byte('rax', 'eax', 'rdx', reverse)
        a.mov_r32_r32('ecx', 'r8d')
        a.add_r32_r32('ecx', 'r10d')
        a.dec_r32('ecx')
        self._emit_search_byte('rcx', 'ecx', 'rdx', reverse)
        a.cmp_r32_r32('ecx', 'eax')
        a.jcc('e', l_same)
        a.jcc('b' if opposite_order else 'a', l_skip)
        a.inc_r32('r9d')
        a.mov_r32_r32('r8d', 'r9d')
        a.mov_r32_imm32('r10d', 1)
        a.mov_r32_imm32('r11d', 1)
        a.jmp(l_loop)
        a.mark(l_same)
        a.cmp_r32_r32('r10d', 'r11d')
        a.jcc('e', l_advance)
        a.inc_r32('r10d')
        a.jmp(l_loop)
        a.mark(l_skip)
        a.mov_r32_r32('r11d', 'r9d')
        a.add_r32_r32('r11d', 'r10d')
        a.inc_r32('r11d')
        a.sub_r32_r32('r11d', 'r8d')
        a.mark(l_advance)
        a.add_r32_r32('r9d', 'r10d')
        a.mov_r32_imm32('r10d', 1)
        a.jmp(l_loop)
        a.mark(l_done)

    def _emit_two_way_search(self, reverse: bool, l_miss: str, l_return: str) -> None:
        """Emit the allocation-free Two-Way search after the SIMD budget runs out."""
        a = self.asm
        lid = self.new_label_id()
        l_factor = f'two_way_factor_{lid}'
        l_periodic = f'two_way_periodic_{lid}'
        l_aperiodic_shift = f'two_way_aperiodic_shift_{lid}'
        l_scan = f'two_way_scan_{lid}'
        l_candidate = f'two_way_candidate_{lid}'
        l_right = f'two_way_right_{lid}'
        l_left_start = f'two_way_left_start_{lid}'
        l_left = f'two_way_left_{lid}'
        l_shift = f'two_way_shift_{lid}'
        l_period_shift = f'two_way_period_shift_{lid}'
        l_next = f'two_way_next_{lid}'
        l_found = f'two_way_found_{lid}'

        # eax is the first unverified physical candidate. Internally use
        # logical indices so both searches implement the same factorization.
        if reverse:
            a.mov_r32_membase_disp('ecx', 'rsp', 0x28)
            a.mov_r32_membase_disp('r9d', 'rsp', 0x38)
            a.sub_r32_r32('ecx', 'r9d')
            a.mov_membase_disp_r32('rsp', 0x40, 'ecx')
            a.sub_r32_r32('ecx', 'eax')
            a.mov_r32_r32('eax', 'ecx')
            a.mov_r32_membase_disp('ecx', 'rsp', 0x28)
            a.mov_r64_membase_disp('rdx', 'rsp', 0x20)
            a.lea_r64_mem_bis('rdx', 'rdx', 'rcx', 1, -1)
            a.mov_membase_disp_r64('rsp', 0x20, 'rdx')
            a.mov_r64_membase_disp('rdx', 'rsp', 0x30)
            a.lea_r64_mem_bis('rdx', 'rdx', 'r9', 1, -1)
            a.mov_membase_disp_r64('rsp', 0x30, 'rdx')
        a.mov_membase_disp_r32('rsp', 0x44, 'eax')

        # The later of the two maximal suffixes gives the critical cut.
        self._emit_maximal_suffix(reverse, False)
        a.mov_membase_disp_r32('rsp', 0x2C, 'r8d')
        a.mov_membase_disp_r32('rsp', 0x3C, 'r11d')
        self._emit_maximal_suffix(reverse, True)
        a.mov_r32_membase_disp('eax', 'rsp', 0x2C)
        a.cmp_r32_r32('r8d', 'eax')
        a.jcc('be', l_factor)
        a.mov_membase_disp_r32('rsp', 0x2C, 'r8d')
        a.mov_membase_disp_r32('rsp', 0x3C, 'r11d')
        a.mark(l_factor)

        # A periodic needle can remember m - period verified bytes after a
        # period shift. In the nonperiodic case use the safe larger shift.
        a.mov_r32_membase_disp('r8d', 'rsp', 0x2C)
        a.test_r32_r32('r8d', 'r8d')
        a.jcc('e', l_periodic)
        a.mov_r64_membase_disp('rcx', 'rsp', 0x30)
        a.mov_r32_membase_disp('eax', 'rsp', 0x3C)
        if reverse:
            a.sub_r64_r64('rcx', 'r8')
            a.inc_r64('rcx')
            a.mov_r64_r64('rdx', 'rcx')
            a.sub_r64_r64('rdx', 'rax')
        else:
            a.lea_r64_mem_bis('rdx', 'rcx', 'rax', 1, 0)
        a.call('fn_mem_eq_bytes')
        a.cmp_r64_imm('rax', enc_bool(True))
        a.jcc('e', l_periodic)
        a.mov_r32_membase_disp('eax', 'rsp', 0x38)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x2C)
        a.sub_r32_r32('eax', 'ecx')
        a.inc_r32('eax')
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ae', l_aperiodic_shift)
        a.mov_r32_r32('eax', 'ecx')
        a.mark(l_aperiodic_shift)
        a.mov_membase_disp_r32('rsp', 0x3C, 'eax')
        a.xor_r32_r32('eax', 'eax')
        a.jmp(l_scan)
        a.mark(l_periodic)
        a.mov_r32_membase_disp('eax', 'rsp', 0x38)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x3C)
        a.sub_r32_r32('eax', 'ecx')
        a.mark(l_scan)
        a.mov_membase_disp_r32('rsp', 0x4C, 'eax')
        a.xor_r32_r32('eax', 'eax')

        # At a candidate the right factor is compared first. A mismatch
        # shifts past the failed prefix; a left-factor mismatch shifts by
        # the period, retaining overlap only for a periodic needle.
        a.mark(l_candidate)
        a.mov_r32_r32('r11d', 'eax')
        a.mov_r32_membase_disp('r10d', 'rsp', 0x44)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x40)
        a.cmp_r32_r32('r10d', 'ecx')
        a.jcc('a', l_miss)
        a.mov_r64_membase_disp('rdx', 'rsp', 0x20)
        if reverse:
            a.sub_r64_r64('rdx', 'r10')
        else:
            a.add_r64_r64('rdx', 'r10')
        a.mov_r64_membase_disp('r8', 'rsp', 0x30)
        a.mov_r32_membase_disp('r9d', 'rsp', 0x38)
        a.mov_r32_membase_disp('r10d', 'rsp', 0x2C)
        a.cmp_r32_r32('r10d', 'r11d')
        a.jcc('ae', l_right)
        a.mov_r32_r32('r10d', 'r11d')
        a.mark(l_right)
        a.cmp_r32_r32('r10d', 'r9d')
        a.jcc('ae', l_left_start)
        a.mov_r32_r32('eax', 'r10d')
        a.mov_r32_r32('ecx', 'r10d')
        self._emit_search_byte('rax', 'eax', 'rdx', reverse)
        self._emit_search_byte('rcx', 'ecx', 'r8', reverse)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ne', l_shift)
        a.inc_r32('r10d')
        a.jmp(l_right)
        a.mark(l_left_start)
        a.mov_r32_membase_disp('r10d', 'rsp', 0x2C)
        a.mark(l_left)
        a.cmp_r32_r32('r10d', 'r11d')
        a.jcc('be', l_found)
        a.dec_r32('r10d')
        a.mov_r32_r32('eax', 'r10d')
        a.mov_r32_r32('ecx', 'r10d')
        self._emit_search_byte('rax', 'eax', 'rdx', reverse)
        self._emit_search_byte('rcx', 'ecx', 'r8', reverse)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ne', l_period_shift)
        a.jmp(l_left)
        a.mark(l_shift)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x2C)
        a.sub_r32_r32('r10d', 'ecx')
        a.inc_r32('r10d')
        a.xor_r32_r32('eax', 'eax')
        a.jmp(l_next)
        a.mark(l_period_shift)
        a.mov_r32_membase_disp('r10d', 'rsp', 0x3C)
        a.mov_r32_membase_disp('eax', 'rsp', 0x4C)
        a.mark(l_next)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x44)
        a.add_r32_r32('ecx', 'r10d')
        a.mov_membase_disp_r32('rsp', 0x44, 'ecx')
        a.jmp(l_candidate)
        a.mark(l_found)
        a.mov_r32_membase_disp('eax', 'rsp', 0x44)
        if reverse:
            a.mov_r32_membase_disp('ecx', 'rsp', 0x40)
            a.sub_r32_r32('ecx', 'eax')
            a.mov_r32_r32('eax', 'ecx')
        a.jmp(l_return)

    def _emit_search_budget(self) -> None:
        a = self.asm
        lid = self.new_label_id()
        l_store = f'search_budget_store_{lid}'
        # Allow 2*n + 8*m bytes of full comparisons. Short needles have a
        # fixed upper bound on comparison work and always stay on SIMD.
        a.lea_r64_mem_bis('r10', 'rdx', 'r9', 4, 0)
        a.add_r64_r64('r10', 'r10')
        a.cmp_r32_imm('r9d', 32)
        a.jcc('a', l_store)
        a.mov_rax_imm64(-1)
        a.mov_r64_r64('r10', 'rax')
        a.mark(l_store)
        a.mov_membase_disp_r64('rsp', 0x50, 'r10')

    def emit_mem_indexof_function(self) -> None:
        """Emit raw pattern search using SIMD candidate discovery."""
        a = self.asm
        a.mark('fn_mem_indexof')
        a.sub_rsp_imm8(0x58)
        lid = self.new_label_id()
        l_loop = f'memidx_loop_{lid}'
        l_miss = f'memidx_miss_{lid}'
        l_found = f'memidx_found_{lid}'
        l_done = f'memidx_done_{lid}'
        l_linear = f'memidx_linear_{lid}'

        a.mov_membase_disp_r64('rsp', 0x20, 'rcx')
        a.mov_membase_disp_r32('rsp', 0x28, 'edx')
        a.mov_membase_disp_r64('rsp', 0x30, 'r8')
        a.mov_membase_disp_r32('rsp', 0x38, 'r9d')
        a.test_r32_r32('r9d', 'r9d')
        a.jcc('e', l_found)
        a.cmp_r32_r32('r9d', 'edx')
        a.jcc('a', l_miss)
        a.mov_r32_r32('eax', 'edx')
        a.sub_r32_r32('eax', 'r9d')
        a.mov_membase_disp_r32('rsp', 0x40, 'eax')
        a.mov_membase_disp_imm32('rsp', 0x44, 0, qword=False)
        self._emit_search_budget()
        a.mark(l_loop)
        a.mov_r64_membase_disp('rcx', 'rsp', 0x20)
        a.mov_r32_membase_disp('eax', 'rsp', 0x44)
        a.add_r64_r64('rcx', 'rax')
        a.mov_r32_membase_disp('edx', 'rsp', 0x40)
        a.sub_r32_r32('edx', 'eax')
        a.inc_r32('edx')
        a.mov_r64_membase_disp('r8', 'rsp', 0x30)
        a.movzx_r32_membase_disp('r8d', 'r8', 0)
        a.call('fn_find_byte_forward')
        a.cmp_r32_imm('eax', 0xFFFFFFFF)
        a.jcc('e', l_miss)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x44)
        a.add_r32_r32('eax', 'ecx')
        a.mov_membase_disp_r32('rsp', 0x48, 'eax')
        a.mov_r64_membase_disp('rcx', 'rsp', 0x20)
        a.add_r64_r64('rcx', 'rax')
        a.mov_r64_membase_disp('rdx', 'rsp', 0x30)
        a.mov_r32_membase_disp('r8d', 'rsp', 0x38)
        a.mov_r64_membase_disp('r10', 'rsp', 0x50)
        a.sub_r64_r64('r10', 'r8')
        a.jcc('b', l_linear)
        a.mov_membase_disp_r64('rsp', 0x50, 'r10')
        a.call('fn_mem_eq_bytes')
        a.cmp_r64_imm('rax', enc_bool(True))
        a.jcc('e', l_done)
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.inc_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x44, 'eax')
        a.mov_r32_membase_disp('ecx', 'rsp', 0x40)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('be', l_loop)
        a.jmp(l_miss)
        a.mark(l_found)
        a.xor_r32_r32('eax', 'eax')
        a.jmp(l_done)
        a.mark(l_miss)
        a.mov_r32_imm32('eax', 0xFFFFFFFF)
        a.mark(l_done)
        # mem-equality returns a tagged bool; reload the candidate on success.
        a.cmp_r64_imm('rax', enc_bool(True))
        l_return = f'memidx_return_{lid}'
        a.jcc('ne', l_return)
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.mark(l_return)
        a.add_rsp_imm8(0x58)
        a.ret()
        a.mark(l_linear)
        self._emit_two_way_search(False, l_miss, l_return)

    def emit_mem_lastindexof_function(self) -> None:
        """Emit raw reverse pattern search, preserving overlapping matches."""
        a = self.asm
        a.mark('fn_mem_lastindexof')
        a.sub_rsp_imm8(0x58)
        lid = self.new_label_id()
        l_loop = f'memridx_loop_{lid}'
        l_miss = f'memridx_miss_{lid}'
        l_empty = f'memridx_empty_{lid}'
        l_success = f'memridx_success_{lid}'
        l_done = f'memridx_done_{lid}'
        l_linear = f'memridx_linear_{lid}'

        a.mov_membase_disp_r64('rsp', 0x20, 'rcx')
        a.mov_membase_disp_r32('rsp', 0x28, 'edx')
        a.mov_membase_disp_r64('rsp', 0x30, 'r8')
        a.mov_membase_disp_r32('rsp', 0x38, 'r9d')
        a.test_r32_r32('r9d', 'r9d')
        a.jcc('e', l_empty)
        a.cmp_r32_r32('r9d', 'edx')
        a.jcc('a', l_miss)
        a.mov_r32_r32('eax', 'edx')
        a.sub_r32_r32('eax', 'r9d')
        a.inc_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x40, 'eax')
        self._emit_search_budget()
        a.mark(l_loop)
        a.mov_r64_membase_disp('rcx', 'rsp', 0x20)
        a.mov_r32_membase_disp('edx', 'rsp', 0x40)
        a.mov_r64_membase_disp('r8', 'rsp', 0x30)
        a.movzx_r32_membase_disp('r8d', 'r8', 0)
        a.call('fn_find_byte_reverse')
        a.cmp_r32_imm('eax', 0xFFFFFFFF)
        a.jcc('e', l_miss)
        a.mov_membase_disp_r32('rsp', 0x48, 'eax')
        a.mov_r64_membase_disp('rcx', 'rsp', 0x20)
        a.add_r64_r64('rcx', 'rax')
        a.mov_r64_membase_disp('rdx', 'rsp', 0x30)
        a.mov_r32_membase_disp('r8d', 'rsp', 0x38)
        a.mov_r64_membase_disp('r10', 'rsp', 0x50)
        a.sub_r64_r64('r10', 'r8')
        a.jcc('b', l_linear)
        a.mov_membase_disp_r64('rsp', 0x50, 'r10')
        a.call('fn_mem_eq_bytes')
        a.cmp_r64_imm('rax', enc_bool(True))
        a.jcc('e', l_success)
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.mov_membase_disp_r32('rsp', 0x40, 'eax')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_loop)
        a.jmp(l_miss)
        a.mark(l_empty)
        a.mov_r32_membase_disp('eax', 'rsp', 0x28)
        a.jmp(l_done)
        a.mark(l_success)
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.jmp(l_done)
        a.mark(l_miss)
        a.mov_r32_imm32('eax', 0xFFFFFFFF)
        a.mark(l_done)
        a.add_rsp_imm8(0x58)
        a.ret()
        a.mark(l_linear)
        self._emit_two_way_search(True, l_miss, l_done)

    @staticmethod
    def _crc_table(poly: int) -> bytes:
        """Build a reflected 256-entry CRC table for the generated runtime."""
        out = bytearray()
        for value in range(256):
            crc = value
            for _ in range(8):
                crc = (crc >> 1) ^ (poly if (crc & 1) else 0)
            out += int(crc & 0xFFFFFFFF).to_bytes(4, 'little')
        return bytes(out)

    def _ensure_crc_tables(self) -> None:
        if 'crc32c_table' not in getattr(self.rdata, 'labels', {}):
            self.rdata.add_bytes('crc32c_table', self._crc_table(0x82F63B78))
        if 'crc32_table' not in getattr(self.rdata, 'labels', {}):
            self.rdata.add_bytes('crc32_table', self._crc_table(0xEDB88320))

    def emit_crc32c_update_raw_function(self) -> None:
        """Emit raw CRC-32C update with SSE4.2 and table fallbacks."""
        self._ensure_crc_tables()
        a = self.asm
        a.mark('fn_crc32c_update_raw')
        lid = self.new_label_id()
        l_sw = f'crc32c_sw_{lid}'
        l_hw_q = f'crc32c_hw_q_{lid}'
        l_hw_b = f'crc32c_hw_b_{lid}'
        l_sw_loop = f'crc32c_sw_loop_{lid}'
        l_finish = f'crc32c_finish_{lid}'
        a.mov_r32_r32('eax', 'ecx')
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.mov_r64_r64('r9', 'rdx')
        a.mov_r32_r32('r10d', 'r8d')
        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 2)
        a.jcc('e', l_sw)
        a.mov_r32_r32('eax', 'ecx')
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.mark(l_hw_q)
        a.cmp_r32_imm('r10d', 8)
        a.jcc('b', l_hw_b)
        a.crc32_r64_membase_disp('rax', 'r9', 0)
        a.add_r64_imm('r9', 8)
        a.sub_r32_imm('r10d', 8)
        a.jmp(l_hw_q)
        a.mark(l_hw_b)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_finish)
        a.crc32_r32_membase_disp8('eax', 'r9', 0)
        a.inc_r64('r9')
        a.dec_r32('r10d')
        a.jmp(l_hw_b)
        a.mark(l_sw)
        a.mov_r32_r32('eax', 'ecx')
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.lea_r11_rip('crc32c_table')
        a.mark(l_sw_loop)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_finish)
        a.movzx_r32_membase_disp('edx', 'r9', 0)
        a.xor_r32_r32('edx', 'eax')
        a.and_r32_imm('edx', 0xFF)
        a.shr_r32_imm8('eax', 8)
        a.mov_r32_mem_bis('edx', 'r11', 'rdx', 4, 0)
        a.xor_r32_r32('eax', 'edx')
        a.inc_r64('r9')
        a.dec_r32('r10d')
        a.jmp(l_sw_loop)
        a.mark(l_finish)
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.ret()

    def emit_crc32_update_raw_function(self) -> None:
        """IEEE CRC32: PCLMUL folding for >=64 bytes, exact table-driven tail.

        Folding/reduction adapted from Intel ISA-L; see THIRD_PARTY_NOTICES.md.
        No SSSE3/SSE4.1/AVX dependency, overreads, allocation or stack scratch.
        """
        self._ensure_crc_tables()
        self.rdata.add_bytes('crc32_fold_constants', bytes.fromhex(
            '9e00aacc00000000d0971975010000009e00aacc000000002461cd6301000000401601f701000000400671db0100000000000000ffffffffffffffffffffffffffffffffffffffff0000000000000000'))
        a = self.asm
        a.mark('fn_crc32_update_raw')
        lid = self.new_label_id()
        l_loop = f'crc32_sw_loop_{lid}'
        l_finish = f'crc32_finish_{lid}'
        l_table = f'crc32_table_{lid}'
        l_fold = f'crc32_fold_{lid}'
        a.mov_r64_r64('r9', 'rdx')
        a.mov_r32_r32('r10d', 'r8d')
        a.cmp_r32_imm('r8d', 64)
        a.jcc('b', l_table)
        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 32)
        a.jcc('e', l_table)
        a.mov_r32_r32('eax', 'ecx')
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.movq_xmm_r64('xmm0', 'rax')
        a.movdqu_xmm_membase_disp('xmm1', 'r9', 0)
        a.pxor_xmm_xmm('xmm0', 'xmm1')
        a.lea_r11_rip('crc32_fold_constants')
        a.movdqu_xmm_membase_disp('xmm3', 'r11', 0)
        a.add_r64_imm('r9', 16)
        a.sub_r32_imm('r10d', 16)
        a.mark(l_fold)
        a.movapd_xmm_xmm('xmm1', 'xmm0')
        a.pclmulqdq_xmm_xmm_imm8('xmm0', 'xmm3', 1)
        a.pclmulqdq_xmm_xmm_imm8('xmm1', 'xmm3', 16)
        a.pxor_xmm_xmm('xmm0', 'xmm1')
        a.movdqu_xmm_membase_disp('xmm1', 'r9', 0)
        a.pxor_xmm_xmm('xmm0', 'xmm1')
        a.add_r64_imm('r9', 16)
        a.sub_r32_imm('r10d', 16)
        a.cmp_r32_imm('r10d', 16)
        a.jcc('ae', l_fold)
        a.movdqu_xmm_membase_disp('xmm3', 'r11', 16)
        a.movapd_xmm_xmm('xmm1', 'xmm0')
        a.pclmulqdq_xmm_xmm_imm8('xmm0', 'xmm3', 0)
        a.psrldq_xmm_imm8('xmm1', 8)
        a.pxor_xmm_xmm('xmm0', 'xmm1')
        a.movapd_xmm_xmm('xmm1', 'xmm0')
        a.pslldq_xmm_imm8('xmm0', 4)
        a.pclmulqdq_xmm_xmm_imm8('xmm0', 'xmm3', 16)
        a.pxor_xmm_xmm('xmm0', 'xmm1')
        a.movdqu_xmm_membase_disp('xmm3', 'r11', 48)
        a.pand_xmm_xmm('xmm0', 'xmm3')
        a.movapd_xmm_xmm('xmm1', 'xmm0')
        a.movapd_xmm_xmm('xmm2', 'xmm0')
        a.movdqu_xmm_membase_disp('xmm3', 'r11', 32)
        a.pclmulqdq_xmm_xmm_imm8('xmm0', 'xmm3', 0)
        a.pxor_xmm_xmm('xmm0', 'xmm2')
        a.movdqu_xmm_membase_disp('xmm2', 'r11', 64)
        a.pand_xmm_xmm('xmm0', 'xmm2')
        a.movapd_xmm_xmm('xmm2', 'xmm0')
        a.pclmulqdq_xmm_xmm_imm8('xmm0', 'xmm3', 16)
        a.pxor_xmm_xmm('xmm0', 'xmm2')
        a.pxor_xmm_xmm('xmm0', 'xmm1')
        a.psrldq_xmm_imm8('xmm0', 8)
        a.movd_r32_xmm('eax', 'xmm0')
        a.lea_r11_rip('crc32_table')
        a.jmp(l_loop)
        a.mark(l_table)
        a.mov_r32_r32('eax', 'ecx')
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.mov_r64_r64('r9', 'rdx')
        a.mov_r32_r32('r10d', 'r8d')
        a.lea_r11_rip('crc32_table')
        a.mark(l_loop)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_finish)
        a.movzx_r32_membase_disp('edx', 'r9', 0)
        a.xor_r32_r32('edx', 'eax')
        a.and_r32_imm('edx', 0xFF)
        a.shr_r32_imm8('eax', 8)
        a.mov_r32_mem_bis('edx', 'r11', 'rdx', 4, 0)
        a.xor_r32_r32('eax', 'edx')
        a.inc_r64('r9')
        a.dec_r32('r10d')
        a.jmp(l_loop)
        a.mark(l_finish)
        a.xor_r32_imm('eax', 0xFFFFFFFF)
        a.ret()

    def _emit_native_crc_wrapper(self, label: str, raw_label: str) -> None:
        """Validate tagged CRC arguments once, then enter the raw hot path."""
        a = self.asm
        a.mark(label)
        a.sub_rsp_imm8(0x38)
        lid = self.new_label_id()
        l_fail = f'{label}_fail_{lid}'
        l_done = f'{label}_done_{lid}'

        a.mov_r64_r64('rax', 'rcx')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_INT)
        a.jcc('ne', l_fail)
        a.sar_r64_imm8('rcx', 3)
        a.cmp_r64_imm('rcx', 0)
        a.jcc('l', l_fail)
        a.mov_r64_imm64('r10', 0xFFFFFFFF)
        a.cmp_r64_r64('rcx', 'r10')
        a.jcc('a', l_fail)
        a.mov_membase_disp_r32('rsp', 0x20, 'ecx')

        a.mov_r64_r64('rax', 'rdx')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'rdx', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)
        a.mov_membase_disp_r64('rsp', 0x28, 'rdx')
        a.mov_r32_membase_disp('r11d', 'rdx', 4)

        for reg in ('r8', 'r9'):
            a.mov_r64_r64('rax', reg)
            a.and_r64_imm('rax', 7)
            a.cmp_r64_imm('rax', TAG_INT)
            a.jcc('ne', l_fail)
            a.sar_r64_imm8(reg, 3)
            a.cmp_r64_imm(reg, 0)
            a.jcc('l', l_fail)
        a.mov_r64_r64('rax', 'r8')
        a.add_r64_r64('rax', 'r9')
        a.cmp_r64_r64('rax', 'r11')
        a.jcc('a', l_fail)
        a.mov_membase_disp_r32('rsp', 0x30, 'r9d')
        a.mov_r64_membase_disp('rdx', 'rsp', 0x28)
        a.lea_r64_mem_bis('rdx', 'rdx', 'r8', 1, 8)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x20)
        a.mov_r32_membase_disp('r8d', 'rsp', 0x30)
        a.call(raw_label)
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.jmp(l_done)
        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.mark(l_done)
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_native_crc32c_function(self) -> None:
        self._emit_native_crc_wrapper('fn_native_crc32c', 'fn_crc32c_update_raw')

    def emit_native_crc32_function(self) -> None:
        self._emit_native_crc_wrapper('fn_native_crc32', 'fn_crc32_update_raw')

    def emit_bytes_hash_function(self) -> None:
        """Emit fn_bytes_hash(bytes) -> int|void."""
        a = self.asm
        a.mark('fn_bytes_hash')
        lid = self.new_label_id()
        l_fail = f"bhash_fail_{lid}"
        l_loop = f"bhash_loop_{lid}"
        l_done = f"bhash_done_{lid}"

        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('rax', 'r9')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r9', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)

        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.mov_r64_imm64('rax', 2166136261)
        a.xor_r32_r32('ecx', 'ecx')
        a.mark(l_loop)
        a.cmp_r32_r32('ecx', 'r11d')
        a.jcc('ge', l_done)
        a.lea_r64_mem_bis('r10', 'r9', 'rcx', 1, 8)
        a.movzx_r32_membase_disp('r10d', 'r10', 0)
        a.xor_r64_r64('rax', 'r10')
        a.imul_r64_r64_imm('rax', 'rax', 16777619)
        a.and_r64_imm('rax', 0xFFFFFFFF)
        a.inc_r32('ecx')
        a.jmp(l_loop)

        a.mark(l_done)
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_string_hash_function(self) -> None:
        """Emit fn_string_hash(string) -> int|void."""
        a = self.asm
        a.mark('fn_string_hash')
        lid = self.new_label_id()
        l_fail = f"shash_fail_{lid}"
        l_loop = f"shash_loop_{lid}"
        l_done = f"shash_done_{lid}"

        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('rax', 'r9')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r9', 0)
        a.cmp_r32_imm('eax', OBJ_STRING)
        a.jcc('ne', l_fail)

        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.mov_r64_imm64('rax', 2166136261)
        a.xor_r32_r32('ecx', 'ecx')
        a.mark(l_loop)
        a.cmp_r32_r32('ecx', 'r11d')
        a.jcc('ge', l_done)
        a.lea_r64_mem_bis('r10', 'r9', 'rcx', 1, 8)
        a.movzx_r32_membase_disp('r10d', 'r10', 0)
        a.xor_r64_r64('rax', 'r10')
        a.imul_r64_r64_imm('rax', 'rax', 16777619)
        a.and_r64_imm('rax', 0xFFFFFFFF)
        a.inc_r32('ecx')
        a.jmp(l_loop)

        a.mark(l_done)
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_bytes_startswith_function(self) -> None:
        """Emit fn_bytes_startswith(bytes, prefix) -> bool."""
        a = self.asm
        a.mark('fn_bytes_startswith')
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_false = f"bstarts_false_{lid}"
        l_true = f"bstarts_true_{lid}"
        l_done = f"bstarts_done_{lid}"

        a.mov_r64_r64('r8', 'rcx')
        a.mov_r64_r64('r9', 'rdx')
        a.mov_r64_r64('rax', 'r8')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_false)
        a.mov_r64_r64('rax', 'r9')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_false)
        a.mov_r32_membase_disp('eax', 'r8', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_false)
        a.mov_r32_membase_disp('eax', 'r9', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_false)

        a.cmp_r64_r64('r8', 'r9')
        a.jcc('e', l_true)
        a.mov_r32_membase_disp('r10d', 'r8', 4)
        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_true)
        a.cmp_r32_r32('r11d', 'r10d')
        a.jcc('g', l_false)
        a.lea_r64_membase_disp('rcx', 'r8', 8)
        a.lea_r64_membase_disp('rdx', 'r9', 8)
        a.mov_r32_r32('r8d', 'r11d')
        a.call('fn_mem_eq_bytes')
        a.jmp(l_done)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_bytes_endswith_function(self) -> None:
        """Emit fn_bytes_endswith(bytes, suffix) -> bool."""
        a = self.asm
        a.mark('fn_bytes_endswith')
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_false = f"bends_false_{lid}"
        l_true = f"bends_true_{lid}"
        l_done = f"bends_done_{lid}"

        a.mov_r64_r64('r8', 'rcx')
        a.mov_r64_r64('r9', 'rdx')
        a.mov_r64_r64('rax', 'r8')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_false)
        a.mov_r64_r64('rax', 'r9')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_false)
        a.mov_r32_membase_disp('eax', 'r8', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_false)
        a.mov_r32_membase_disp('eax', 'r9', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_false)

        a.cmp_r64_r64('r8', 'r9')
        a.jcc('e', l_true)
        a.mov_r32_membase_disp('r10d', 'r8', 4)
        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_true)
        a.cmp_r32_r32('r11d', 'r10d')
        a.jcc('g', l_false)
        a.mov_r32_r32('eax', 'r10d')
        a.sub_r32_r32('eax', 'r11d')
        a.lea_r64_membase_disp('rcx', 'r8', 8)
        a.add_r64_r64('rcx', 'rax')
        a.lea_r64_membase_disp('rdx', 'r9', 8)
        a.mov_r32_r32('r8d', 'r11d')
        a.call('fn_mem_eq_bytes')
        a.jmp(l_done)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_bytes_indexof_function(self) -> None:
        """Emit fn_bytes_indexof(bytes, needle, start) -> int|void."""
        a = self.asm
        a.mark('fn_bytes_indexof')
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"bidx_fail_{lid}"
        l_not_found = f"bidx_not_found_{lid}"
        l_start_nonneg = f"bidx_start_nonneg_{lid}"
        l_start_in_range = f"bidx_start_in_range_{lid}"
        l_prepare = f"bidx_prepare_{lid}"
        l_outer = f"bidx_outer_{lid}"
        l_inner = f"bidx_inner_{lid}"
        l_found = f"bidx_found_{lid}"
        l_done = f"bidx_done_{lid}"

        a.mov_r64_r64('r11', 'rcx')
        a.mov_r64_r64('rax', 'r11')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('r9d', 'r11', 4)

        a.mov_r64_r64('r10', 'rdx')
        a.mov_r64_r64('rax', 'r10')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r10', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)

        a.mov_r64_r64('rax', 'r8')
        a.mov_r64_r64('rdx', 'rax')
        a.and_r64_imm('rdx', 7)
        a.cmp_r64_imm('rdx', TAG_INT)
        a.jcc('ne', l_fail)
        a.sar_r64_imm8('r8', 3)
        a.cmp_r64_imm('r8', 0)
        a.jcc('ge', l_start_nonneg)
        a.xor_r32_r32('r8d', 'r8d')
        a.mark(l_start_nonneg)
        a.cmp_r64_r64('r8', 'r9')
        a.jcc('le', l_start_in_range)
        a.mov_r64_r64('r8', 'r9')
        a.mark(l_start_in_range)

        a.mov_r32_membase_disp('edx', 'r10', 4)
        a.mov_membase_disp_r32('rsp', 0x20, 'edx')
        a.test_r32_r32('edx', 'edx')
        a.jcc('ne', l_prepare)
        a.mov_r64_r64('rax', 'r8')
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.jmp(l_done)

        a.mark(l_prepare)
        a.cmp_r32_r32('edx', 'r9d')
        a.jcc('g', l_not_found)
        a.mov_membase_disp_r32('rsp', 0x24, 'r8d')
        a.lea_r64_mem_bis('rcx', 'r11', 'r8', 1, 8)
        a.mov_r32_r32('eax', 'r9d')
        a.sub_r32_r32('eax', 'r8d')
        a.mov_r32_r32('edx', 'eax')
        a.lea_r64_membase_disp('r8', 'r10', 8)
        a.mov_r32_membase_disp('r9d', 'rsp', 0x20)
        a.call('fn_mem_indexof')
        a.cmp_r32_imm('eax', 0xFFFFFFFF)
        a.jcc('e', l_not_found)
        a.mov_r32_membase_disp('r9d', 'rsp', 0x24)
        a.add_r32_r32('eax', 'r9d')

        a.mark(l_found)
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.jmp(l_done)

        a.mark(l_not_found)
        a.mov_rax_imm64(enc_int(-1))
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_bytes_lastindexof_function(self) -> None:
        """Emit fn_bytes_lastindexof(bytes, needle) -> int|void."""
        a = self.asm
        a.mark('fn_bytes_lastindexof')
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"bridx_fail_{lid}"
        l_not_found = f"bridx_not_found_{lid}"
        l_prepare = f"bridx_prepare_{lid}"
        l_outer = f"bridx_outer_{lid}"
        l_inner = f"bridx_inner_{lid}"
        l_found = f"bridx_found_{lid}"
        l_done = f"bridx_done_{lid}"

        a.mov_r64_r64('r11', 'rcx')
        a.mov_r64_r64('rax', 'r11')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('r9d', 'r11', 4)

        a.mov_r64_r64('r10', 'rdx')
        a.mov_r64_r64('rax', 'r10')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r10', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('edx', 'r10', 4)
        a.mov_membase_disp_r32('rsp', 0x20, 'edx')
        a.test_r32_r32('edx', 'edx')
        a.jcc('ne', l_prepare)
        a.mov_r64_r64('rax', 'r9')
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.jmp(l_done)

        a.mark(l_prepare)
        a.cmp_r32_r32('edx', 'r9d')
        a.jcc('g', l_not_found)
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.mov_r32_r32('edx', 'r9d')
        a.lea_r64_membase_disp('r8', 'r10', 8)
        a.mov_r32_membase_disp('r9d', 'rsp', 0x20)
        a.call('fn_mem_lastindexof')
        a.cmp_r32_imm('eax', 0xFFFFFFFF)
        a.jcc('e', l_not_found)

        a.mark(l_found)
        a.shl_r64_imm8('rax', 3)
        a.or_r64_imm8('rax', TAG_INT)
        a.jmp(l_done)

        a.mark(l_not_found)
        a.mov_rax_imm64(enc_int(-1))
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_bytes_compare_function(self) -> None:
        """Emit fn_bytes_compare(bytes, bytes) -> int|void."""
        a = self.asm
        a.mark('fn_bytes_compare')
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"bcmp_fail_{lid}"
        l_loop = f"bcmp_loop_{lid}"
        l_done = f"bcmp_done_{lid}"

        a.mov_r64_r64('r8', 'rcx')
        a.mov_r64_r64('r9', 'rdx')
        a.mov_r64_r64('rax', 'r8')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r64_r64('rax', 'r9')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r8', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)
        a.mov_r32_membase_disp('eax', 'r9', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)

        a.mov_r32_membase_disp('r10d', 'r8', 4)
        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.mov_membase_disp_r32('rsp', 0x20, 'r10d')
        a.mov_membase_disp_r32('rsp', 0x24, 'r11d')
        a.xor_r64_r64('rcx', 'rcx')
        a.cmp_r32_r32('r11d', 'r10d')
        a.jcc('ge', l_loop)
        a.mov_r32_r32('r10d', 'r11d')

        a.mark(l_loop)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_done)
        a.lea_r64_mem_bis('rax', 'r8', 'rcx', 1, 8)
        a.movzx_r32_membase_disp('eax', 'rax', 0)
        a.lea_r64_mem_bis('rdx', 'r9', 'rcx', 1, 8)
        a.movzx_r32_membase_disp('edx', 'rdx', 0)
        a.cmp_r32_r32('eax', 'edx')
        a.jcc('b', l_done + '_neg')
        a.jcc('a', l_done + '_pos')
        a.inc_r64('rcx')
        a.dec_r32('r10d')
        a.jmp(l_loop)

        a.mark(l_done)
        a.mov_r32_membase_disp('eax', 'rsp', 0x20)
        a.mov_r32_membase_disp('edx', 'rsp', 0x24)
        a.cmp_r32_r32('eax', 'edx')
        a.jcc('b', l_done + '_neg')
        a.jcc('a', l_done + '_pos')
        a.mov_rax_imm64(enc_int(0))
        a.jmp(l_done + '_ret')

        a.mark(l_done + '_neg')
        a.mov_rax_imm64(enc_int(-1))
        a.jmp(l_done + '_ret')

        a.mark(l_done + '_pos')
        a.mov_rax_imm64(enc_int(1))
        a.jmp(l_done + '_ret')

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done + '_ret')
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_scan_nul_bytes_function(self) -> None:
        """Emit fn_scan_nul_bytes(ptr, maxlen) -> EDX index of first NUL or maxlen."""
        a = self.asm
        a.mark('fn_scan_nul_bytes')

        lid = self.new_label_id()
        l_avx_setup = f"scan0b_avx_setup_{lid}"
        l_avx_loop = f"scan0b_avx_loop_{lid}"
        l_avx_found = f"scan0b_avx_found_{lid}"
        l_avx_done = f"scan0b_avx_done_{lid}"
        l_sse_setup = f"scan0b_sse_setup_{lid}"
        l_sse_loop = f"scan0b_sse_loop_{lid}"
        l_sse_found = f"scan0b_sse_found_{lid}"
        l_tail = f"scan0b_tail_{lid}"
        l_tail_loop = f"scan0b_tail_loop_{lid}"
        l_done = f"scan0b_done_{lid}"

        a.mov_r64_r64('r8', 'rcx')
        a.mov_r32_r32('r10d', 'edx')
        a.xor_r32_r32('r9d', 'r9d')

        a.mov_eax_rip_dword('cpu_has_avx2')
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_sse_setup)
        a.cmp_r32_imm('r10d', 32)
        a.jcc('b', l_sse_setup)

        a.mark(l_avx_setup)
        a.vpxor_ymm_ymm_ymm('ymm0', 'ymm0', 'ymm0')
        a.mark(l_avx_loop)
        a.mov_r32_r32('eax', 'r10d')
        a.sub_r32_imm('eax', 32)
        a.cmp_r32_r32('eax', 'r9d')
        a.jcc('l', l_avx_done)
        a.lea_r64_mem_bis('r11', 'r8', 'r9', 1, 0)
        a.vmovdqu_ymm_membase_disp('ymm1', 'r11', 0)
        a.vpcmpeqb_ymm_ymm_ymm('ymm1', 'ymm1', 'ymm0')
        a.vpmovmskb_r32_ymm('eax', 'ymm1')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_avx_found)
        a.add_r32_imm('r9d', 32)
        a.jmp(l_avx_loop)

        a.mark(l_avx_found)
        a.bsf_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'r9d')
        a.mov_r32_r32('edx', 'eax')
        a.vzeroupper()
        a.ret()

        a.mark(l_avx_done)
        a.vzeroupper()

        a.mark(l_sse_setup)
        a.pxor_xmm_xmm('xmm0', 'xmm0')
        a.mark(l_sse_loop)
        a.mov_r32_r32('eax', 'r10d')
        a.sub_r32_imm('eax', 16)
        a.cmp_r32_r32('eax', 'r9d')
        a.jcc('l', l_tail)
        a.lea_r64_mem_bis('r11', 'r8', 'r9', 1, 0)
        a.movdqu_xmm_membase_disp('xmm1', 'r11', 0)
        a.pcmpeqb_xmm_xmm('xmm1', 'xmm0')
        a.pmovmskb_r32_xmm('eax', 'xmm1')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_sse_found)
        a.add_r32_imm('r9d', 16)
        a.jmp(l_sse_loop)

        a.mark(l_sse_found)
        a.bsf_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'r9d')
        a.mov_r32_r32('edx', 'eax')
        a.ret()

        a.mark(l_tail)
        a.mark(l_tail_loop)
        a.cmp_r32_r32('r9d', 'r10d')
        a.jcc('ge', l_done)
        a.lea_r64_mem_bis('r11', 'r8', 'r9', 1, 0)
        a.movzx_r32_membase_disp('eax', 'r11', 0)
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_done)
        a.inc_r32('r9d')
        a.jmp(l_tail_loop)

        a.mark(l_done)
        a.mov_r32_r32('edx', 'r9d')
        a.ret()

    def emit_scan_byte2_bytes_function(self) -> None:
        """Emit fn_scan_byte2_bytes(ptr, maxlen, b1, b2) -> EDX index of first match or maxlen."""
        a = self.asm
        a.mark('fn_scan_byte2_bytes')

        lid = self.new_label_id()
        l_sse_loop = f"scan2b_sse_loop_{lid}"
        l_sse_found = f"scan2b_sse_found_{lid}"
        l_tail = f"scan2b_tail_{lid}"
        l_tail_loop = f"scan2b_tail_loop_{lid}"
        l_done = f"scan2b_done_{lid}"

        a.mov_r64_r64('r10', 'rcx')
        a.mov_r32_r32('r11d', 'edx')

        # Broadcast b1 into xmm0
        a.movzx_r32_r8('eax', 'r8b')
        a.mov_r64_r64('rdx', 'rax')
        a.shl_r64_imm8('rdx', 8)
        a.or_r64_r64('rax', 'rdx')
        a.mov_r64_r64('rdx', 'rax')
        a.shl_r64_imm8('rdx', 16)
        a.or_r64_r64('rax', 'rdx')
        a.mov_r64_r64('rdx', 'rax')
        a.shl_r64_imm8('rdx', 32)
        a.or_r64_r64('rax', 'rdx')
        a.movq_xmm_r64('xmm0', 'rax')
        a.punpcklqdq_xmm_xmm('xmm0', 'xmm0')

        # Broadcast b2 into xmm2
        a.movzx_r32_r8('eax', 'r9b')
        a.mov_r64_r64('rdx', 'rax')
        a.shl_r64_imm8('rdx', 8)
        a.or_r64_r64('rax', 'rdx')
        a.mov_r64_r64('rdx', 'rax')
        a.shl_r64_imm8('rdx', 16)
        a.or_r64_r64('rax', 'rdx')
        a.mov_r64_r64('rdx', 'rax')
        a.shl_r64_imm8('rdx', 32)
        a.or_r64_r64('rax', 'rdx')
        a.movq_xmm_r64('xmm2', 'rax')
        a.punpcklqdq_xmm_xmm('xmm2', 'xmm2')

        a.xor_r32_r32('ecx', 'ecx')

        a.mark(l_sse_loop)
        a.mov_r32_r32('eax', 'r11d')
        a.sub_r32_imm('eax', 16)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('l', l_tail)
        a.lea_r64_mem_bis('rax', 'r10', 'rcx', 1, 0)
        a.movdqu_xmm_membase_disp('xmm1', 'rax', 0)
        a.movdqu_xmm_membase_disp('xmm3', 'rax', 0)
        a.pcmpeqb_xmm_xmm('xmm1', 'xmm0')
        a.pcmpeqb_xmm_xmm('xmm3', 'xmm2')
        a.pmovmskb_r32_xmm('eax', 'xmm1')
        a.pmovmskb_r32_xmm('edx', 'xmm3')
        a.or_r64_r64('rax', 'rdx')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_sse_found)
        a.add_r32_imm('ecx', 16)
        a.jmp(l_sse_loop)

        a.mark(l_sse_found)
        a.bsf_r32_r32('eax', 'eax')
        a.add_r32_r32('eax', 'ecx')
        a.mov_r32_r32('edx', 'eax')
        a.ret()

        a.mark(l_tail)
        a.mark(l_tail_loop)
        a.cmp_r32_r32('ecx', 'r11d')
        a.jcc('ge', l_done)
        a.lea_r64_mem_bis('rax', 'r10', 'rcx', 1, 0)
        a.movzx_r32_membase_disp('eax', 'rax', 0)
        a.movzx_r32_r8('edx', 'r8b')
        a.cmp_r32_r32('eax', 'edx')
        a.jcc('e', l_done)
        a.movzx_r32_r8('edx', 'r9b')
        a.cmp_r32_r32('eax', 'edx')
        a.jcc('e', l_done)
        a.inc_r32('ecx')
        a.jmp(l_tail_loop)

        a.mark(l_done)
        a.mov_r32_r32('edx', 'ecx')
        a.ret()

    def emit_scan_nul_wchars_function(self) -> None:
        """Emit fn_scan_nul_wchars(ptr, max_wchars) -> EDX index of first UTF-16 NUL or max."""
        a = self.asm
        a.mark('fn_scan_nul_wchars')

        lid = self.new_label_id()
        l_avx_setup = f"scan0w_avx_setup_{lid}"
        l_avx_loop = f"scan0w_avx_loop_{lid}"
        l_avx_found = f"scan0w_avx_found_{lid}"
        l_avx_done = f"scan0w_avx_done_{lid}"
        l_sse_setup = f"scan0w_sse_setup_{lid}"
        l_sse_loop = f"scan0w_sse_loop_{lid}"
        l_sse_found = f"scan0w_sse_found_{lid}"
        l_tail = f"scan0w_tail_{lid}"
        l_tail_loop = f"scan0w_tail_loop_{lid}"
        l_done = f"scan0w_done_{lid}"
        l_tail_cont = f"scan0w_tail_cont_{lid}"

        a.mov_r64_r64('r8', 'rcx')
        a.mov_r32_r32('r10d', 'edx')
        a.xor_r32_r32('r9d', 'r9d')

        a.mov_eax_rip_dword('cpu_has_avx2')
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_sse_setup)
        a.cmp_r32_imm('r10d', 16)
        a.jcc('b', l_sse_setup)

        a.mark(l_avx_setup)
        a.vpxor_ymm_ymm_ymm('ymm0', 'ymm0', 'ymm0')
        a.mark(l_avx_loop)
        a.mov_r32_r32('eax', 'r10d')
        a.sub_r32_imm('eax', 16)
        a.cmp_r32_r32('eax', 'r9d')
        a.jcc('l', l_avx_done)
        a.lea_r64_mem_bis('r11', 'r8', 'r9', 2, 0)
        a.vmovdqu_ymm_membase_disp('ymm1', 'r11', 0)
        a.vpcmpeqw_ymm_ymm_ymm('ymm1', 'ymm1', 'ymm0')
        a.vpmovmskb_r32_ymm('eax', 'ymm1')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_avx_found)
        a.add_r32_imm('r9d', 16)
        a.jmp(l_avx_loop)

        a.mark(l_avx_found)
        a.bsf_r32_r32('eax', 'eax')
        a.shr_r32_imm8('eax', 1)
        a.add_r32_r32('eax', 'r9d')
        a.mov_r32_r32('edx', 'eax')
        a.vzeroupper()
        a.ret()

        a.mark(l_avx_done)
        a.vzeroupper()

        a.mark(l_sse_setup)
        a.pxor_xmm_xmm('xmm0', 'xmm0')
        a.mark(l_sse_loop)
        a.mov_r32_r32('eax', 'r10d')
        a.sub_r32_imm('eax', 8)
        a.cmp_r32_r32('eax', 'r9d')
        a.jcc('l', l_tail)
        a.lea_r64_mem_bis('r11', 'r8', 'r9', 2, 0)
        a.movdqu_xmm_membase_disp('xmm1', 'r11', 0)
        a.pcmpeqw_xmm_xmm('xmm1', 'xmm0')
        a.pmovmskb_r32_xmm('eax', 'xmm1')
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_sse_found)
        a.add_r32_imm('r9d', 8)
        a.jmp(l_sse_loop)

        a.mark(l_sse_found)
        a.bsf_r32_r32('eax', 'eax')
        a.shr_r32_imm8('eax', 1)
        a.add_r32_r32('eax', 'r9d')
        a.mov_r32_r32('edx', 'eax')
        a.ret()

        a.mark(l_tail)
        a.mark(l_tail_loop)
        a.cmp_r32_r32('r9d', 'r10d')
        a.jcc('ge', l_done)
        a.lea_r64_mem_bis('r11', 'r8', 'r9', 2, 0)
        a.movzx_r32_membase_disp('eax', 'r11', 0)
        a.test_r32_r32('eax', 'eax')
        a.jcc('ne', l_tail_cont)
        a.movzx_r32_membase_disp('eax', 'r11', 1)
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_done)
        a.mark(l_tail_cont)
        a.inc_r32('r9d')
        a.jmp(l_tail_loop)

        a.mark(l_done)
        a.mov_r32_r32('edx', 'r9d')
        a.ret()

    def emit_copy_bytes_function(self) -> None:
        """Non-overlapping copy: bounded small loads, vectors, then ERMS >=64 KiB.

        FSRM is not an unconditional win, particularly for unaligned Zen copies.
        Keep medium transfers vectorized even when short REP is advertised.
        """
        a = self.asm
        a.mark('fn_copy_bytes')

        lid = self.new_label_id()
        l_ret = f"cpy_ret_{lid}"
        l_scalar_small = f"cpy_scalar_small_{lid}"
        l_scalar_loop = f"cpy_scalar_loop_{lid}"
        l_qword_small = f"cpy_qword_small_{lid}"
        l_xmm_small = f"cpy_xmm_small_{lid}"
        l_large = f"cpy_large_{lid}"
        l_avx_loop = f"cpy_avx_loop_{lid}"
        l_avx_done = f"cpy_avx_done_{lid}"
        l_avx_tail = f"cpy_avx_tail_{lid}"
        l_rep = f"cpy_rep_{lid}"
        l_dispatch = f"cpy_dispatch_{lid}"
        l_vector = f"cpy_vector_{lid}"

        a.test_r32_r32('r8d', 'r8d')
        a.jcc('e', l_ret)
        a.cmp_r32_imm('r8d', 8)
        a.jcc('b', l_scalar_small)
        a.cmp_r32_imm('r8d', 16)
        a.jcc('b', l_qword_small)
        a.cmp_r32_imm('r8d', 32)
        a.jcc('be', l_xmm_small)
        a.jmp(l_large)

        a.mark(l_scalar_small)
        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('r10', 'rdx')
        a.mov_r32_r32('r11d', 'r8d')
        a.mark(l_scalar_loop)
        a.mov_r8_membase_disp('al', 'r10', 0)
        a.mov_membase_disp_r8('r9', 0, 'al')
        a.inc_r64('r9')
        a.inc_r64('r10')
        a.dec_r32('r11d')
        a.jcc('ne', l_scalar_loop)
        a.ret()

        a.mark(l_qword_small)
        a.mov_r64_membase_disp('rax', 'rdx', 0)
        a.mov_membase_disp_r64('rcx', 0, 'rax')
        a.mov_r32_r32('r11d', 'r8d')
        a.sub_r32_imm('r11d', 8)
        a.lea_r64_mem_bis('r10', 'rdx', 'r11', 1, 0)
        a.mov_r64_membase_disp('rax', 'r10', 0)
        a.lea_r64_mem_bis('r9', 'rcx', 'r11', 1, 0)
        a.mov_membase_disp_r64('r9', 0, 'rax')
        a.ret()

        a.mark(l_xmm_small)
        a.movdqu_xmm_membase_disp('xmm0', 'rdx', 0)
        a.movdqu_membase_disp_xmm('rcx', 0, 'xmm0')
        a.cmp_r32_imm('r8d', 16)
        a.jcc('e', l_ret)
        a.mov_r32_r32('r11d', 'r8d')
        a.sub_r32_imm('r11d', 16)
        a.lea_r64_mem_bis('r10', 'rdx', 'r11', 1, 0)
        a.movdqu_xmm_membase_disp('xmm0', 'r10', 0)
        a.lea_r64_mem_bis('r9', 'rcx', 'r11', 1, 0)
        a.movdqu_membase_disp_xmm('r9', 0, 'xmm0')
        a.ret()

        a.mark(l_large)
        a.cmp_r32_imm('r8d', 64)
        a.jcc('a', l_dispatch)
        a.movdqu_xmm_membase_disp('xmm0', 'rdx', 0)
        a.movdqu_xmm_membase_disp('xmm1', 'rdx', 16)
        a.movdqu_membase_disp_xmm('rcx', 0, 'xmm0')
        a.movdqu_membase_disp_xmm('rcx', 16, 'xmm1')
        a.mov_r32_r32('r11d', 'r8d')
        a.sub_r32_imm('r11d', 32)
        a.lea_r64_mem_bis('r10', 'rdx', 'r11', 1, 0)
        a.lea_r64_mem_bis('r9', 'rcx', 'r11', 1, 0)
        a.movdqu_xmm_membase_disp('xmm0', 'r10', 0)
        a.movdqu_xmm_membase_disp('xmm1', 'r10', 16)
        a.movdqu_membase_disp_xmm('r9', 0, 'xmm0')
        a.movdqu_membase_disp_xmm('r9', 16, 'xmm1')
        a.ret()
        a.mark(l_dispatch)
        # Keep doubling string copies below 64 KiB vectorized: an earlier REP
        # crossover regresses allocation-heavy stringRepeat workloads on Zen.
        a.cmp_r32_imm('r8d', 65536)
        a.jcc('b', l_vector)
        a.mov_eax_rip_dword('cpu_features_active')
        a.and_r32_imm('eax', 128)
        a.jcc('ne', l_rep)
        a.mark(l_vector)
        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('r10', 'rdx')
        a.mov_r32_r32('r11d', 'r8d')
        a.mov_eax_rip_dword('cpu_has_avx2')
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_rep)

        a.mark(l_avx_loop)
        # Interleave loads/stores: grouping both loads penalizes the measured
        # hot-source / newly allocated destination string-concatenation case.
        a.vmovdqu_ymm_membase_disp('ymm0', 'r10', 0)
        a.vmovdqu_membase_disp_ymm('r9', 0, 'ymm0')
        a.vmovdqu_ymm_membase_disp('ymm1', 'r10', 32)
        a.vmovdqu_membase_disp_ymm('r9', 32, 'ymm1')
        a.add_r64_imm('r9', 64)
        a.add_r64_imm('r10', 64)
        a.sub_r32_imm('r11d', 64)
        a.cmp_r32_imm('r11d', 64)
        a.jcc('ae', l_avx_loop)
        a.cmp_r32_imm('r11d', 32)
        a.jcc('b', l_avx_tail)
        a.vmovdqu_ymm_membase_disp('ymm0', 'r10', 0)
        a.vmovdqu_membase_disp_ymm('r9', 0, 'ymm0')
        a.add_r64_imm('r9', 32)
        a.add_r64_imm('r10', 32)
        a.sub_r32_imm('r11d', 32)
        a.mark(l_avx_tail)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_avx_done)
        a.lea_r64_mem_bis('r10', 'r10', 'r11', 1, -32)
        a.lea_r64_mem_bis('r9', 'r9', 'r11', 1, -32)
        a.vmovdqu_ymm_membase_disp('ymm0', 'r10', 0)
        a.vmovdqu_membase_disp_ymm('r9', 0, 'ymm0')
        a.mark(l_avx_done)
        a.vzeroupper()
        a.ret()

        a.mark(l_rep)
        a.push_reg('rsi')
        a.push_reg('rdi')
        a.mov_r64_r64('rdi', 'rcx')
        a.mov_r64_r64('rsi', 'rdx')
        a.mov_r32_r32('ecx', 'r8d')
        a.rep_movsb()
        a.pop_reg('rdi')
        a.pop_reg('rsi')

        a.mark(l_ret)
        a.ret()

    def emit_move_bytes_function(self) -> None:
        """Move RCX/RDX/R8D bytes safely across overlapping source/destination.

        Keep the optimized copy helper for disjoint intervals. Overlapping
        ranges use directional qword copies followed by a bounded byte tail.
        Array payloads are qword-aligned and sized, so their tagged cells are
        never torn into separate byte stores while concurrent GC scans them.
        """
        a = self.asm
        a.mark('fn_move_bytes')
        # Tail jumps do not participate in the assembler's call tracking.
        self.used_helpers.add('fn_copy_bytes')
        lid = self.new_label_id()
        l_ret = f"move_ret_{lid}"
        l_lower = f"move_lower_{lid}"
        l_copy = f"move_copy_{lid}"
        l_backward = f"move_backward_{lid}"
        l_backward_bytes = f"move_backward_bytes_{lid}"
        l_backward_byte_loop = f"move_backward_byte_loop_{lid}"
        l_forward = f"move_forward_{lid}"
        l_forward_bytes = f"move_forward_bytes_{lid}"
        l_forward_byte_loop = f"move_forward_byte_loop_{lid}"

        a.test_r32_r32('r8d', 'r8d')
        a.jcc('e', l_ret)
        a.cmp_r64_r64('rcx', 'rdx')
        a.jcc('e', l_ret)
        a.mov_r32_r32('r8d', 'r8d')
        a.mov_r64_r64('r9', 'rcx')
        a.mov_r64_r64('r10', 'rdx')
        a.mov_r32_r32('r11d', 'r8d')
        a.cmp_r64_r64('rcx', 'rdx')
        a.jcc('b', l_lower)

        # dst > src: use the pointer distance to avoid end-address overflow.
        a.mov_r64_r64('rax', 'rcx')
        a.sub_r64_r64('rax', 'rdx')
        a.cmp_r64_r64('rax', 'r8')
        a.jcc('ae', l_copy)
        a.add_r64_r64('r9', 'r8')
        a.add_r64_r64('r10', 'r8')
        a.mark(l_backward)
        a.cmp_r32_imm('r11d', 8)
        a.jcc('b', l_backward_bytes)
        a.sub_r64_imm('r9', 8)
        a.sub_r64_imm('r10', 8)
        a.mov_r64_membase_disp('rax', 'r10', 0)
        a.mov_membase_disp_r64('r9', 0, 'rax')
        a.sub_r32_imm('r11d', 8)
        a.jmp(l_backward)

        a.mark(l_backward_bytes)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_ret)
        a.mark(l_backward_byte_loop)
        a.dec_r64('r9')
        a.dec_r64('r10')
        a.mov_r8_membase_disp('al', 'r10', 0)
        a.mov_membase_disp_r8('r9', 0, 'al')
        a.dec_r32('r11d')
        a.jcc('ne', l_backward_byte_loop)
        a.jmp(l_ret)

        # dst < src: forward copies preserve unread source bytes.
        a.mark(l_lower)
        a.mov_r64_r64('rax', 'rdx')
        a.sub_r64_r64('rax', 'rcx')
        a.cmp_r64_r64('rax', 'r8')
        a.jcc('ae', l_copy)
        # REP MOVSQ has a setup cost on short ranges, but avoids one branch
        # per qword on larger forward-overlapping copies. Keep qword stores
        # atomic for tagged array cells while the concurrent collector scans.
        a.cmp_r32_imm('r11d', 1024)
        a.jcc('b', l_forward)
        a.push_reg('rsi')
        a.push_reg('rdi')
        a.mov_r64_r64('rsi', 'r10')
        a.mov_r64_r64('rdi', 'r9')
        a.mov_r32_r32('ecx', 'r11d')
        a.shr_r32_imm8('ecx', 3)
        a.rep_movsq()
        a.mov_r64_r64('r9', 'rdi')
        a.mov_r64_r64('r10', 'rsi')
        a.pop_reg('rdi')
        a.pop_reg('rsi')
        a.and_r32_imm('r11d', 7)
        a.jmp(l_forward_bytes)
        a.mark(l_forward)
        a.cmp_r32_imm('r11d', 8)
        a.jcc('b', l_forward_bytes)
        a.mov_r64_membase_disp('rax', 'r10', 0)
        a.mov_membase_disp_r64('r9', 0, 'rax')
        a.add_r64_imm('r9', 8)
        a.add_r64_imm('r10', 8)
        a.sub_r32_imm('r11d', 8)
        a.jmp(l_forward)

        a.mark(l_forward_bytes)
        a.test_r32_r32('r11d', 'r11d')
        a.jcc('e', l_ret)
        a.mark(l_forward_byte_loop)
        a.mov_r8_membase_disp('al', 'r10', 0)
        a.mov_membase_disp_r8('r9', 0, 'al')
        a.inc_r64('r9')
        a.inc_r64('r10')
        a.dec_r32('r11d')
        a.jcc('ne', l_forward_byte_loop)
        a.mark(l_ret)
        a.ret()

        a.mark(l_copy)
        a.jmp('fn_copy_bytes')

    def emit_fill_bytes_function(self) -> None:
        """Bounded SIMD fills through 256 bytes; the established REP path above."""
        a = self.asm
        a.mark('fn_fill_bytes')

        lid = self.new_label_id()
        l_ret = f"fillb_ret_{lid}"
        l_scalar = f"fillb_scalar_{lid}"
        l_scalar_loop = f"fillb_scalar_loop_{lid}"
        l_after_pattern = f"fillb_after_pattern_{lid}"
        l_qword = f"fillb_qword_{lid}"
        l_xmm = f"fillb_xmm_{lid}"
        l_xmm_loop = f"fillb_xmm_loop_{lid}"
        l_tail = f"fillb_tail_{lid}"
        l_rep = f"fillb_rep_{lid}"

        a.test_r32_r32('edx', 'edx')
        a.jcc('e', l_ret)
        a.cmp_r32_imm('edx', 8)
        a.jcc('b', l_scalar)
        # Do not load dispatch globals or construct a vector pattern for a
        # large fill: that regresses cache-sized STOS workloads on Zen.
        a.cmp_r32_imm('edx', 256)
        a.jcc('a', l_rep)

        a.movzx_r32_r8('eax', 'r8b')
        a.mov_r64_r64('r10', 'rax')
        a.shl_r64_imm8('r10', 8)
        a.or_r64_r64('rax', 'r10')
        a.mov_r64_r64('r10', 'rax')
        a.shl_r64_imm8('r10', 16)
        a.or_r64_r64('rax', 'r10')
        a.mov_r64_r64('r10', 'rax')
        a.shl_r64_imm8('r10', 32)
        a.or_r64_r64('rax', 'r10')
        a.jmp(l_after_pattern)

        a.mark(l_scalar)
        a.mov_r64_r64('r9', 'rcx')
        a.mov_r32_r32('r10d', 'edx')
        a.mark(l_scalar_loop)
        a.mov_membase_disp_r8('r9', 0, 'r8b')
        a.inc_r64('r9')
        a.dec_r32('r10d')
        a.jcc('ne', l_scalar_loop)
        a.ret()

        a.mark(l_after_pattern)
        a.cmp_r32_imm('edx', 16)
        a.jcc('b', l_qword)

        a.movq_xmm_r64('xmm0', 'rax')
        a.punpcklqdq_xmm_xmm('xmm0', 'xmm0')
        a.cmp_r32_imm('edx', 32)
        a.jcc('be', l_xmm)

        a.mov_r64_r64('r9', 'rcx')
        a.mov_r32_r32('r10d', 'edx')
        a.mark(l_xmm_loop)
        a.cmp_r32_imm('r10d', 16)
        a.jcc('b', l_tail)
        a.movdqu_membase_disp_xmm('r9', 0, 'xmm0')
        a.add_r64_imm('r9', 16)
        a.sub_r32_imm('r10d', 16)
        a.jmp(l_xmm_loop)

        a.mark(l_qword)
        a.mov_membase_disp_r64('rcx', 0, 'rax')
        a.mov_r32_r32('r10d', 'edx')
        a.sub_r32_imm('r10d', 8)
        a.lea_r64_mem_bis('r9', 'rcx', 'r10', 1, 0)
        a.mov_membase_disp_r64('r9', 0, 'rax')
        a.ret()

        a.mark(l_xmm)
        a.movdqu_membase_disp_xmm('rcx', 0, 'xmm0')
        a.cmp_r32_imm('edx', 16)
        a.jcc('e', l_ret)
        a.mov_r32_r32('r10d', 'edx')
        a.sub_r32_imm('r10d', 16)
        a.lea_r64_mem_bis('r9', 'rcx', 'r10', 1, 0)
        a.movdqu_membase_disp_xmm('r9', 0, 'xmm0')
        a.ret()

        a.mark(l_tail)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_ret)
        # The SIMD loop has stored at least two vectors: an overlapping final
        # vector is inside the destination and avoids a byte-at-a-time tail.
        a.lea_r64_mem_bis('r9', 'r9', 'r10', 1, -16)
        a.movdqu_membase_disp_xmm('r9', 0, 'xmm0')
        a.ret()

        a.mark(l_rep)
        a.push_reg('rdi')
        a.mov_r64_r64('rdi', 'rcx')
        a.mov_r8_r8('al', 'r8b')
        a.mov_r32_r32('ecx', 'edx')
        a.rep_stosb()
        a.pop_reg('rdi')

        a.mark(l_ret)
        a.ret()

    def emit_fill_qwords_function(self) -> None:
        """Emit fn_fill_qwords(dst, count, value64)."""
        a = self.asm
        a.mark('fn_fill_qwords')

        lid = self.new_label_id()
        l_ret = f"fillq_ret_{lid}"
        l_small = f"fillq_small_{lid}"
        l_rep = f"fillq_rep_{lid}"

        a.test_r32_r32('edx', 'edx')
        a.jcc('e', l_ret)
        a.mov_r64_r64('rax', 'r8')
        a.cmp_r32_imm('edx', 1)
        a.jcc('e', l_small)
        a.cmp_r32_imm('edx', 4)
        a.jcc('a', l_rep)

        a.movq_xmm_r64('xmm0', 'rax')
        a.punpcklqdq_xmm_xmm('xmm0', 'xmm0')
        a.movdqu_membase_disp_xmm('rcx', 0, 'xmm0')
        a.cmp_r32_imm('edx', 2)
        a.jcc('e', l_ret)
        a.mov_r32_r32('r10d', 'edx')
        a.shl_r32_imm8('r10d', 3)
        a.sub_r32_imm('r10d', 16)
        a.lea_r64_mem_bis('r9', 'rcx', 'r10', 1, 0)
        a.movdqu_membase_disp_xmm('r9', 0, 'xmm0')
        a.ret()

        a.mark(l_small)
        a.mov_membase_disp_r64('rcx', 0, 'rax')
        a.ret()

        a.mark(l_rep)
        a.push_reg('rdi')
        a.mov_r64_r64('rdi', 'rcx')
        a.mov_r32_r32('ecx', 'edx')
        a.rep_stosq()
        a.pop_reg('rdi')

        a.mark(l_ret)
        a.ret()

    def emit_int_to_dec_function(self) -> None:
        """Emit an internal function:

        int_to_dec:
          input: RCX = tagged int
          output: RAX = ptr (into intbuf), EDX = length

        Uses only volatile regs, preserves RDI.
        """
        a = self.asm
        a.mark('fn_int_to_dec')

        # push rdi (nonvolatile)
        a.push_reg("rdi")

        # rax = rcx
        a.mov_r64_r64("rax", "rcx")
        # decode: sar rax,3
        a.sar_rax_imm8(3)

        # r9 = &intbuf_end
        a.lea_r9_rip('intbuf_end')
        # rdi = r9
        a.mov_r64_r64("rdi", "r9")

        # if rax == 0 -> write '0'
        a.test_r64_r64("rax", "rax")  # test rax,rax
        a.jcc('nz', 'itd_nonzero')

        # dec rdi
        a.dec_r64("rdi")
        # mov byte [rdi], '0'
        a.mov_membase_disp_imm8("rdi", 0, 0x30)
        # mov rax, rdi
        a.mov_r64_r64("rax", "rdi")
        # mov edx, 1
        a.mov_r32_imm32("edx", 1)
        # pop rdi ; ret
        a.pop_reg("rdi")
        a.ret()

        a.mark('itd_nonzero')

        # r10d = 0 (sign flag)
        a.xor_r32_r32("r10d", "r10d")  # xor r10d,r10d

        # if rax < 0: neg rax; sign=1
        a.test_r64_r64("rax", "rax")
        a.jcc('ge', 'itd_pos')
        a.neg_r64("rax")  # neg rax
        a.mov_r32_imm32("r10d", 1)  # mov r10d,1
        a.mark('itd_pos')

        # Exact unsigned /10: high64(n * ceil(2^67/10)) >> 3.
        # Hoist the reciprocal; retain n to recover the decimal remainder.
        a.mov_r64_imm64('r11', 0xCCCCCCCCCCCCCCCD)
        a.mark('itd_loop')
        a.mov_r64_r64('r8', 'rax')
        a.mul_r64('r11')
        a.shr_r64_imm8('rdx', 3)
        a.mov_r64_r64('rax', 'rdx')
        a.imul_r64_r64_imm('rdx', 'rdx', 10)
        a.sub_r64_r64('r8', 'rdx')
        a.mov_r64_r64('rdx', 'r8')
        # dl += '0'
        a.add_r8_imm8("dl", 48)
        # dec rdi
        a.dec_r64("rdi")
        # mov [rdi], dl
        a.mov_membase_disp_r8("rdi", 0, "dl")
        # test rax,rax
        a.test_r64_r64("rax", "rax")
        a.jcc('nz', 'itd_loop')

        # if sign flag == 0 -> done
        a.cmp_r32_imm("r10d", 0)  # cmp r10d,0
        a.jcc('e', 'itd_done')
        # dec rdi; mov byte [rdi], '-'
        a.dec_r64("rdi")
        a.mov_membase_disp_imm8("rdi", 0, 0x2D)

        a.mark('itd_done')

        # rax = rdi (ptr)
        a.mov_r64_r64("rax", "rdi")

        # r11 = r9; r11 -= rdi; edx = r11d
        a.mov_r64_r64("r11", "r9")  # mov r11,r9
        a.sub_r64_r64("r11", "rdi")  # sub r11,rdi
        a.mov_r32_r32("edx", "r11d")  # mov edx,r11d

        # pop rdi; ret
        a.pop_reg("rdi")
        a.ret()

    def emit_toNumber_function(self) -> None:
        r"""Builtin: toNumber(x) -> int or float

        Supported inputs:
        - int: returned unchanged
        - float: normalized (10.0 -> 10) else unchanged
        - string: trims ASCII whitespace, parses:
            - -?\d+   -> int
            - -?\d+\.\d+ -> float (normalized if exact int)

        On unsupported inputs, returns VOID (native compiler currently has no exceptions).

        ABI:
          RCX = value
          RAX = result
        """
        a = self.asm
        a.mark('fn_toNumber')

        # Align stack + provide shadow space for internal calls (fn_box_float)
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_immf = f"ton_immf_{lid}"
        l_ptr = f"ton_ptr_{lid}"
        l_float = f"ton_float_{lid}"
        l_str = f"ton_str_{lid}"
        l_fail = f"ton_fail_{lid}"
        l_done = f"ton_done_{lid}"

        # rax = rcx
        a.mov_r64_r64("rax", "rcx")

        # rdx = tag = rax & 7
        a.mov_r64_r64("rdx", "rax")
        a.and_r64_imm("rdx", 7)

        # if tag == TAG_INT -> return input
        a.cmp_r64_imm("rdx", 1)
        a.jcc('e', l_done)
        a.cmp_r64_imm("rdx", TAG_FLOAT)
        a.jcc('e', l_immf)

        # if tag == TAG_PTR -> inspect object type
        a.cmp_r64_imm("rdx", 0)
        a.jcc('e', l_ptr)

        # else fail
        a.jmp(l_fail)

        a.mark(l_immf)
        self.emit_to_double_xmm(0, l_fail)
        self.emit_normalize_xmm0_to_value()
        a.jmp(l_done)

        # --- ptr case ---
        a.mark(l_ptr)
        # edx = [rax] (obj type)
        a.mov_r32_membase_disp("edx", "rax", 0)
        # if OBJ_FLOAT
        a.cmp_r32_imm("edx", OBJ_FLOAT)
        a.jcc('e', l_float)
        # if OBJ_STRING
        a.cmp_r32_imm("edx", OBJ_STRING)
        a.jcc('e', l_str)
        a.jmp(l_fail)

        # --- boxed float: normalize ---
        a.mark(l_float)
        self.emit_to_double_xmm(0, l_fail)
        self.emit_normalize_xmm0_to_value()
        a.jmp(l_done)

        # --- string parse ---
        a.mark(l_str)
        # edx = len
        a.mov_r32_membase_disp("edx", "rax", 4)
        # r8 = start = &bytes
        a.lea_r64_membase_disp("r8", "rax", 8)
        # r9 = end = start + len
        a.mov_r64_r64("r9", "r8")  # mov r9,r8
        a.add_r64_r64("r9", "rdx")  # add r9,rdx

        # trim left: while r8<r9 and *r8 <= 32
        l_tl = f"ton_tl_{lid}"
        l_tl_done = f"ton_tl_done_{lid}"
        a.mark(l_tl)
        a.cmp_r64_r64("r8", "r9")  # cmp r8,r9
        a.jcc('ge', l_tl_done)
        a.mov_r8_membase_disp("al", "r8", 0)  # mov al,[r8]
        a.cmp_r8_imm8("al", 32)  # cmp al,32
        a.jcc('g', l_tl_done)
        a.inc_r64("r8")  # inc r8
        a.jmp(l_tl)
        a.mark(l_tl_done)

        # trim right: while r9>r8 and *(r9-1) <= 32: r9--
        l_tr = f"ton_tr_{lid}"
        l_tr_done = f"ton_tr_done_{lid}"
        a.mark(l_tr)
        a.cmp_r64_r64("r9", "r8")  # cmp r9,r8
        a.jcc('le', l_tr_done)
        a.mov_r8_membase_disp("al", "r9", -1)  # mov al,[r9-1]
        a.cmp_r8_imm8("al", 32)
        a.jcc('g', l_tr_done)
        a.dec_r64("r9")  # dec r9
        a.jmp(l_tr)
        a.mark(l_tr_done)

        # if empty -> fail
        a.cmp_r64_r64("r8", "r9")  # cmp r8,r9
        a.jcc('e', l_fail)

        # sign flag r10d = 0
        a.xor_r32_r32("r10d", "r10d")  # xor r10d,r10d
        # if *r8 == '-'
        a.mov_r8_membase_disp("al", "r8", 0)  # mov al,[r8]
        a.cmp_r8_imm8("al", 45)  # cmp al,'-'
        l_nosign = f"ton_nosign_{lid}"
        a.jcc('ne', l_nosign)
        a.mov_r32_imm32("r10d", 1)  # mov r10d,1
        a.inc_r64("r8")  # inc r8
        a.mark(l_nosign)

        # parse integer digits: rax=0, edx=digitcount
        a.xor_r32_r32("eax", "eax")  # xor eax,eax
        a.xor_r32_r32("edx", "edx")  # xor edx,edx

        l_dig = f"ton_dig_{lid}"
        l_dig_done = f"ton_dig_done_{lid}"
        a.mark(l_dig)
        a.cmp_r64_r64("r8", "r9")  # cmp r8,r9
        a.jcc('ge', l_dig_done)
        a.movzx_r32_membase_disp("ecx", "r8", 0)  # movzx ecx, byte [r8]
        a.cmp_r8_imm8("cl", 48)  # cmp cl,'0'
        a.jcc('l', l_dig_done)
        a.cmp_r8_imm8("cl", 57)  # cmp cl,'9'
        a.jcc('g', l_dig_done)
        # rax = rax*10 + digit
        a.imul_r64_r64_imm("rax", "rax", 10)  # imul rax,rax,10
        a.sub_r32_imm("ecx", 48)  # sub ecx,'0'
        a.add_r64_r64("rax", "rcx")  # add rax,rcx
        a.inc_r64("r8")  # inc r8
        a.inc_r32("edx")  # inc edx
        a.jmp(l_dig)
        a.mark(l_dig_done)

        # require at least 1 digit
        a.test_r32_r32("edx", "edx")  # test edx,edx
        a.jcc('z', l_fail)

        # if r8==r9 => integer
        l_make_int = f"ton_make_int_{lid}"
        a.cmp_r64_r64("r8", "r9")
        a.jcc('e', l_make_int)

        # else must be '.' for float
        a.cmp_membase_disp_imm8("r8", 0, 46)  # cmp byte [r8],'.'
        a.jcc('ne', l_fail)
        a.inc_r64("r8")  # inc r8

        # parse frac digits: r11=frac_accum, edx=frac_count
        a.xor_r32_r32("r11d", "r11d")  # xor r11d,r11d
        a.xor_r32_r32("edx", "edx")  # xor edx,edx

        l_fd = f"ton_fd_{lid}"
        l_fd_done = f"ton_fd_done_{lid}"
        a.mark(l_fd)
        a.cmp_r64_r64("r8", "r9")
        a.jcc('ge', l_fd_done)
        a.movzx_r32_membase_disp("ecx", "r8", 0)  # movzx ecx, byte [r8]
        a.cmp_r8_imm8("cl", 48)  # cmp cl,'0'
        a.jcc('l', l_fd_done)
        a.cmp_r8_imm8("cl", 57)  # cmp cl,'9'
        a.jcc('g', l_fd_done)
        a.imul_r64_r64_imm("r11", "r11", 10)  # imul r11,r11,10
        a.sub_r32_imm("ecx", 48)  # sub ecx,'0'
        a.add_r64_r64("r11", "rcx")  # add r11,rcx
        a.inc_r64("r8")  # inc r8
        a.inc_r32("edx")  # inc edx
        a.jmp(l_fd)
        a.mark(l_fd_done)

        # need at least 1 frac digit and no trailing
        a.test_r32_r32("edx", "edx")
        a.jcc('z', l_fail)
        a.cmp_r64_r64("r8", "r9")
        a.jcc('ne', l_fail)

        # --- build double in xmm0 ---
        # xmm0 = float(int_accum)
        a.cvtsi2sd_xmm_r64("xmm0", "rax")
        # xmm1 = float(frac_accum)
        a.cvtsi2sd_xmm_r64("xmm1", "r11")
        # xmm2 = 1.0
        a.mov_rax_imm64(0x3FF0000000000000)
        a.movq_xmm_r64("xmm2", "rax")  # movq xmm2,rax
        # xmm3 = 10.0
        a.mov_rax_imm64(0x4024000000000000)
        a.movq_xmm_r64("xmm3", "rax")  # movq xmm3,rax

        # ecx = frac_count
        a.mov_r32_r32("ecx", "edx")
        l_pow = f"ton_pow_{lid}"
        l_pow_done = f"ton_pow_done_{lid}"
        a.mark(l_pow)
        a.test_r32_r32("ecx", "ecx")
        a.jcc('z', l_pow_done)
        a.mulsd_xmm_xmm("xmm2", "xmm3")  # mulsd xmm2,xmm3
        a.dec_r32("ecx")  # dec ecx
        a.jmp(l_pow)
        a.mark(l_pow_done)

        # xmm1 /= xmm2; xmm0 += xmm1
        a.divsd_xmm_xmm("xmm1", "xmm2")  # divsd xmm1,xmm2
        a.addsd_xmm_xmm("xmm0", "xmm1")  # addsd xmm0,xmm1

        # if signflag: xmm0 *= -1.0
        a.cmp_r32_imm("r10d", 0)  # cmp r10d,0
        l_pos = f"ton_pos_{lid}"
        a.jcc('e', l_pos)
        a.mov_rax_imm64(0xBFF0000000000000)  # -1.0
        a.movq_xmm_r64("xmm3", "rax")  # movq xmm3,rax
        a.mulsd_xmm_xmm("xmm0", "xmm3")  # mulsd xmm0,xmm3
        a.mark(l_pos)

        # normalize parsed float via the shared numeric normalization path
        self.emit_normalize_xmm0_to_value()
        a.jmp(l_done)

        # --- make integer return from parsed digits ---
        a.mark(l_make_int)
        # if signflag: neg rax
        a.cmp_r32_imm("r10d", 0)
        l_mi_pos = f"ton_mi_pos_{lid}"
        a.jcc('e', l_mi_pos)
        a.neg_r64("rax")  # neg rax
        a.mark(l_mi_pos)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_INT)
        a.jmp(l_done)

        # --- fail: return void ---
        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        # --- epilogue ---
        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_toFloat_function(self) -> None:
        r"""Builtin: toFloat(x) -> float

        Like ``toNumber(x)``, but exact integer-valued results stay floats.
        Unsupported inputs return ``void``.
        """
        a = self.asm
        a.mark('fn_toFloat')
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"toflt_fail_{lid}"
        l_done = f"toflt_done_{lid}"

        a.call('fn_toNumber')
        a.mov_r64_r64("rdx", "rax")
        a.and_r64_imm("rdx", 7)
        a.cmp_r64_imm("rdx", TAG_VOID)
        a.jcc('e', l_done)
        self.emit_to_double_xmm(0, l_fail)
        self.emit_force_xmm0_to_float_value()
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_typeof_function(self) -> None:
        """Builtin: typeof(x) -> boxed string (from .rdata)

        ABI:
          RCX = value
          RAX = pointer to boxed string object (TAG_PTR)
        """
        a = self.asm
        a.mark('fn_typeof')

        lid = self.new_label_id()
        l_int = f"tof_int_{lid}"
        l_bool = f"tof_bool_{lid}"
        l_void = f"tof_void_{lid}"
        l_enum = f"tof_enum_{lid}"
        l_immf = f"tof_immf_{lid}"
        l_ptr = f"tof_ptr_{lid}"
        l_str = f"tof_str_{lid}"
        l_arr = f"tof_arr_{lid}"
        l_flt = f"tof_flt_{lid}"
        l_bytes = f"tof_bytes_{lid}"
        l_fun = f"tof_fun_{lid}"
        l_thread = f"tof_thread_{lid}"
        l_nativeptr = f"tof_nativeptr_{lid}"
        l_sti = f"tof_sti_{lid}"
        l_stt = f"tof_stt_{lid}"
        l_unk = f"tof_unk_{lid}"

        # rax = rcx
        a.mov_r64_r64("rax", "rcx")  # mov rax,rcx

        # rdx = tag(rax) = rax & 7
        a.mov_r64_r64("rdx", "rax")  # mov rdx,rax
        a.and_r64_imm("rdx", 7)  # and rdx,7

        # tag dispatch
        a.cmp_r64_imm("rdx", TAG_INT)
        a.jcc('e', l_int)
        a.cmp_r64_imm("rdx", TAG_BOOL)
        a.jcc('e', l_bool)
        a.cmp_r64_imm("rdx", TAG_VOID)
        a.jcc('e', l_void)
        a.cmp_r64_imm("rdx", TAG_ENUM)
        a.jcc('e', l_enum)
        a.cmp_r64_imm("rdx", TAG_FLOAT)
        a.jcc('e', l_immf)
        a.cmp_r64_imm("rdx", TAG_PTR)
        a.jcc('e', l_ptr)
        a.jmp(l_unk)

        a.mark(l_int)
        a.lea_rax_rip('obj_type_int')
        a.ret()

        a.mark(l_bool)
        a.lea_rax_rip('obj_type_bool')
        a.ret()

        a.mark(l_void)
        a.lea_rax_rip('obj_type_void')
        a.ret()

        a.mark(l_enum)
        a.lea_rax_rip('obj_type_enum')
        a.ret()

        a.mark(l_immf)
        a.lea_rax_rip('obj_type_float')
        a.ret()

        a.mark(l_ptr)
        # edx = [rax] (object type)
        a.movzx_r32_membase_disp("edx", "rax", 0)

        a.cmp_r32_imm("edx", OBJ_STRING)
        a.jcc('e', l_str)
        a.cmp_r32_imm("edx", OBJ_ARRAY)
        a.jcc('e', l_arr)
        a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
        a.jcc('e', l_arr)
        a.cmp_r32_imm("edx", OBJ_BYTES)
        a.jcc('e', l_bytes)
        a.cmp_r32_imm("edx", OBJ_FLOAT)
        a.jcc('e', l_flt)
        a.cmp_r32_imm("edx", OBJ_FUNCTION)
        a.jcc('e', l_fun)
        a.cmp_r32_imm("edx", OBJ_CLOSURE)
        a.jcc('e', l_fun)
        a.cmp_r32_imm("edx", OBJ_BUILTIN)
        a.jcc('e', l_fun)
        a.cmp_r32_imm("edx", OBJ_THREAD)
        a.jcc('e', l_thread)
        a.cmp_r32_imm("edx", OBJ_NATIVE_PTR)
        a.jcc('e', l_nativeptr)
        a.cmp_r32_imm("edx", OBJ_STRUCT)
        a.jcc('e', l_sti)

        a.cmp_r32_imm("edx", OBJ_STRUCTTYPE)
        a.jcc('e', l_stt)
        a.jmp(l_unk)

        a.mark(l_str)
        a.lea_rax_rip('obj_type_string')
        a.ret()

        a.mark(l_arr)
        a.lea_rax_rip('obj_type_array')
        a.ret()

        a.mark(l_bytes)
        a.lea_rax_rip('obj_type_bytes')
        a.ret()

        a.mark(l_flt)
        a.lea_rax_rip('obj_type_float')
        a.ret()

        a.mark(l_fun)
        a.lea_rax_rip('obj_type_function')
        a.ret()

        a.mark(l_thread)
        a.lea_rax_rip('obj_type_thread')
        a.ret()

        a.mark(l_nativeptr)
        a.lea_rax_rip('obj_type_pointer')
        a.ret()

        a.mark(l_sti)
        # Special-case: built-in error struct instance => typeof(x) == "error"
        l_err = f"tof_err_{lid}"
        a.mov_r32_membase_disp("edx", "rax", 4)  # struct_id (u32)
        a.cmp_r32_imm("edx", ERROR_STRUCT_ID)
        a.jcc('e', l_err)
        a.lea_rax_rip('obj_type_struct')
        a.ret()
        a.mark(l_err)
        a.lea_rax_rip('obj_type_error')
        a.ret()

        a.mark(l_stt)
        a.lea_rax_rip('obj_type_struct')
        a.ret()

        a.mark(l_unk)
        a.lea_rax_rip('obj_type_unknown')
        a.ret()

    def emit_typeName_function(self) -> None:
        """Builtin: typeName(x) -> boxed string (from .rdata)

        Behavior:
          - struct instance / struct type: returns the concrete struct name
          - enum value: returns the enum name
          - all other values: identical to typeof(x)

        ABI:
          RCX = value
          RAX = pointer to boxed string object (TAG_PTR)
        """
        a = self.asm
        a.mark('fn_typeName')

        lid = self.new_label_id()
        l_int = f"tna_int_{lid}"
        l_bool = f"tna_bool_{lid}"
        l_void = f"tna_void_{lid}"
        l_enum = f"tna_enum_{lid}"
        l_immf = f"tna_immf_{lid}"
        l_ptr = f"tna_ptr_{lid}"
        l_str = f"tna_str_{lid}"
        l_arr = f"tna_arr_{lid}"
        l_flt = f"tna_flt_{lid}"
        l_bytes = f"tna_bytes_{lid}"
        l_fun = f"tna_fun_{lid}"
        l_thread = f"tna_thread_{lid}"
        l_nativeptr = f"tna_nativeptr_{lid}"
        l_sti = f"tna_sti_{lid}"
        l_stt = f"tna_stt_{lid}"
        l_unk = f"tna_unk_{lid}"

        # rax = rcx
        a.mov_r64_r64("rax", "rcx")

        # rdx = tag(rax)
        a.mov_r64_r64("rdx", "rax")
        a.and_r64_imm("rdx", 7)

        a.cmp_r64_imm("rdx", TAG_INT)
        a.jcc('e', l_int)
        a.cmp_r64_imm("rdx", TAG_BOOL)
        a.jcc('e', l_bool)
        a.cmp_r64_imm("rdx", TAG_VOID)
        a.jcc('e', l_void)
        a.cmp_r64_imm("rdx", TAG_ENUM)
        a.jcc('e', l_enum)
        a.cmp_r64_imm("rdx", TAG_FLOAT)
        a.jcc('e', l_immf)
        a.cmp_r64_imm("rdx", TAG_PTR)
        a.jcc('e', l_ptr)
        a.jmp(l_unk)

        a.mark(l_int)
        a.lea_rax_rip('obj_type_int')
        a.ret()

        a.mark(l_bool)
        a.lea_rax_rip('obj_type_bool')
        a.ret()

        a.mark(l_void)
        a.lea_rax_rip('obj_type_void')
        a.ret()

        a.mark(l_enum)
        # Extract enum_id from payload: ((v >> 3) & 0xFFFF)
        a.mov_r64_r64("rdx", "rax")
        a.shr_r64_imm8("rdx", 3)
        a.and_r64_imm("rdx", 0xFFFF)

        # Compare against known enum IDs, return enum name.
        enum_map = getattr(self, 'typename_enum_by_id', {})
        if isinstance(enum_map, dict) and enum_map:
            # deterministic order for stable binaries
            for eid in sorted(enum_map.keys()):
                lbl = enum_map.get(eid)
                if not isinstance(lbl, str) or not lbl:
                    continue
                l_next = f"tna_e_next_{eid}_{lid}"
                a.cmp_r32_imm("edx", int(eid) & 0xFFFFFFFF)
                a.jcc('ne', l_next)
                a.lea_rax_rip(lbl)
                a.ret()
                a.mark(l_next)

        # fallback: "enum"
        a.lea_rax_rip('obj_type_enum')
        a.ret()

        a.mark(l_immf)
        a.lea_rax_rip('obj_type_float')
        a.ret()

        a.mark(l_ptr)
        # edx = [rax] (object type)
        a.movzx_r32_membase_disp("edx", "rax", 0)

        a.cmp_r32_imm("edx", OBJ_STRING)
        a.jcc('e', l_str)
        a.cmp_r32_imm("edx", OBJ_ARRAY)
        a.jcc('e', l_arr)
        a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
        a.jcc('e', l_arr)
        a.cmp_r32_imm("edx", OBJ_BYTES)
        a.jcc('e', l_bytes)
        a.cmp_r32_imm("edx", OBJ_FLOAT)
        a.jcc('e', l_flt)
        a.cmp_r32_imm("edx", OBJ_FUNCTION)
        a.jcc('e', l_fun)
        a.cmp_r32_imm("edx", OBJ_CLOSURE)
        a.jcc('e', l_fun)
        a.cmp_r32_imm("edx", OBJ_BUILTIN)
        a.jcc('e', l_fun)
        a.cmp_r32_imm("edx", OBJ_THREAD)
        a.jcc('e', l_thread)
        a.cmp_r32_imm("edx", OBJ_NATIVE_PTR)
        a.jcc('e', l_nativeptr)
        a.cmp_r32_imm("edx", OBJ_STRUCT)
        a.jcc('e', l_sti)
        a.cmp_r32_imm("edx", OBJ_STRUCTTYPE)
        a.jcc('e', l_stt)
        a.jmp(l_unk)

        a.mark(l_str)
        a.lea_rax_rip('obj_type_string')
        a.ret()

        a.mark(l_arr)
        a.lea_rax_rip('obj_type_array')
        a.ret()

        a.mark(l_bytes)
        a.lea_rax_rip('obj_type_bytes')
        a.ret()

        a.mark(l_flt)
        a.lea_rax_rip('obj_type_float')
        a.ret()

        a.mark(l_fun)
        a.lea_rax_rip('obj_type_function')
        a.ret()

        a.mark(l_thread)
        a.lea_rax_rip('obj_type_thread')
        a.ret()

        a.mark(l_nativeptr)
        a.lea_rax_rip('obj_type_pointer')
        a.ret()

        a.mark(l_sti)
        # struct_id at [rax+4]
        a.mov_r32_membase_disp("edx", "rax", 4)
        struct_map = getattr(self, 'typename_struct_by_id', {})
        if isinstance(struct_map, dict) and struct_map:
            for sid in sorted(struct_map.keys()):
                lbl = struct_map.get(sid)
                if not isinstance(lbl, str) or not lbl:
                    continue
                l_next = f"tna_s_next_{sid}_{lid}"
                a.cmp_r32_imm("edx", int(sid) & 0xFFFFFFFF)
                a.jcc('ne', l_next)
                a.lea_rax_rip(lbl)
                a.ret()
                a.mark(l_next)
        # fallback: "struct" (or "error" for built-in error structs is handled by map above)
        a.lea_rax_rip('obj_type_struct')
        a.ret()

        a.mark(l_stt)
        # struct_id at [rax+8]
        a.mov_r32_membase_disp("edx", "rax", 8)
        struct_map = getattr(self, 'typename_struct_by_id', {})
        if isinstance(struct_map, dict) and struct_map:
            for sid in sorted(struct_map.keys()):
                lbl = struct_map.get(sid)
                if not isinstance(lbl, str) or not lbl:
                    continue
                l_next = f"tna_t_next_{sid}_{lid}"
                a.cmp_r32_imm("edx", int(sid) & 0xFFFFFFFF)
                a.jcc('ne', l_next)
                a.lea_rax_rip(lbl)
                a.ret()
                a.mark(l_next)
        a.lea_rax_rip('obj_type_struct')
        a.ret()

        a.mark(l_unk)
        a.lea_rax_rip('obj_type_unknown')
        a.ret()

    def emit_unhandled_error_exit_function(self) -> None:
        """Internal helper: abort on an unhandled MiniLang `error` value.

        ABI:
          RCX = value (expected: TAG_PTR to OBJ_STRUCT with struct_id == ERROR_STRUCT_ID)
          Does not return (calls ExitProcess).

        Prints:
          Error occured: no=<code> message=<message>
        """
        a = self.asm
        a.mark('fn_unhandled_error_exit')

        # Stack: shadow space + locals (keep 16B alignment for Win64 calls).
        # Locals used: [rsp+0x30..0x50] (code/message/script/func/line)
        a.sub_rsp_imm8(0x68)

        # Save error fields into locals.
        a.mov_r64_r64('r11', 'rcx')
        a.mov_r64_membase_disp('rax', 'r11', 8)  # code
        a.mov_membase_disp_r64('rsp', 0x30, 'rax')
        a.mov_r64_membase_disp('rax', 'r11', 16)  # message
        a.mov_membase_disp_r64('rsp', 0x38, 'rax')

        # The error struct historically had only 2 fields (code, message).
        # Newer compilers may emit 5 fields (code, message, script, func, line).
        # We *must* guard reads past the declared field count to avoid crashes.
        lid_nf = self.new_label_id()
        l_nf_old = f"unh_nf_old_{lid_nf}"
        l_nf_done = f"unh_nf_done_{lid_nf}"

        a.mov_r64_membase_disp('rdx', 'r11', GC_OFF_BLOCK_SIZE)
        a.and_r64_imm('rdx', GC_BLOCK_SIZE_MASK)
        a.sub_r64_imm('rdx', GC_HEADER_SIZE + 8)
        a.shr_r64_imm8('rdx', 3)
        a.cmp_r32_imm('edx', 5)
        a.jcc('l', l_nf_old)

        # nfields >= 5 -> load origin fields
        a.mov_r64_membase_disp('rax', 'r11', 24)  # script
        a.mov_membase_disp_r64('rsp', 0x40, 'rax')
        a.mov_r64_membase_disp('rax', 'r11', 32)  # func
        a.mov_membase_disp_r64('rsp', 0x48, 'rax')
        a.mov_r64_membase_disp('rax', 'r11', 40)  # line
        a.mov_membase_disp_r64('rsp', 0x50, 'rax')
        a.jmp(l_nf_done)

        # nfields < 5 -> set origin locals to void
        a.mark(l_nf_old)
        a.mov_rax_imm64(enc_void())
        a.mov_membase_disp_r64('rsp', 0x40, 'rax')
        a.mov_membase_disp_r64('rsp', 0x48, 'rax')
        a.mov_membase_disp_r64('rsp', 0x50, 'rax')

        a.mark(l_nf_done)

        # "Error occured: no="
        self.emit_writefile('err_occ_prefix', 18)

        # Print code as decimal
        a.mov_r64_membase_disp('rcx', 'rsp', 0x30)
        a.call('fn_int_to_dec')  # RAX=ptr, EDX=len
        a.mov_r32_r32('r8d', 'edx')
        a.mov_r64_r64('rdx', 'rax')
        self.emit_writefile_ptr_len()

        # " message="
        self.emit_writefile('err_occ_mid', 9)

        # Print message via value_to_string
        a.mov_r64_membase_disp('rcx', 'rsp', 0x38)
        a.call('fn_value_to_string')
        # r8d=len, rdx=ptr
        a.mov_r32_membase_disp('r8d', 'rax', 4)
        a.lea_r64_membase_disp('rdx', 'rax', 8)
        self.emit_writefile_ptr_len()

        # Newline
        self.emit_writefile('nl', 1)

        # Optional origin line: "  at <script>:<line> in <func>"
        lid = self.new_label_id()
        l_skip = f"unh_loc_skip_{lid}"
        l_exit = f"unh_loc_exit_{lid}"

        # script must be a non-empty string
        a.mov_r64_membase_disp('r11', 'rsp', 0x40)
        a.mov_r64_r64('r10', 'r11')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_skip)
        a.mov_r32_membase_disp('edx', 'r11', 0)
        a.cmp_r32_imm('edx', OBJ_STRING)
        a.jcc('ne', l_skip)

        # script length must be > 0
        a.mov_r32_membase_disp('edx', 'r11', 4)
        a.cmp_r32_imm('edx', 0)
        a.jcc('e', l_skip)

        # line must be a positive tagged int
        a.mov_r64_membase_disp('r10', 'rsp', 0x50)
        a.mov_r64_r64('r9', 'r10')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_INT)
        a.jcc('ne', l_skip)
        a.cmp_r64_imm('r10', enc_int(0))
        a.jcc('le', l_skip)

        # "  at "
        self.emit_writefile('err_occ_at', 5)

        # NOTE: emit_writefile() performs Win64 calls and clobbers volatile regs.
        # Reload script ptr from locals before using it.
        a.mov_r64_membase_disp('r11', 'rsp', 0x40)

        # print script
        a.mov_r32_membase_disp('r8d', 'r11', 4)
        a.lea_r64_membase_disp('rdx', 'r11', 8)
        self.emit_writefile_ptr_len()

        # ':'
        self.emit_writefile('err_occ_colon', 1)

        # print line as decimal (tagged int)
        # Reload line value from locals (previous calls may clobber r10).
        a.mov_r64_membase_disp('r10', 'rsp', 0x50)
        a.mov_r64_r64('rcx', 'r10')
        a.call('fn_int_to_dec')
        a.mov_r32_r32('r8d', 'edx')
        a.mov_r64_r64('rdx', 'rax')
        self.emit_writefile_ptr_len()

        # func must be a string
        a.mov_r64_membase_disp('r11', 'rsp', 0x48)
        a.mov_r64_r64('r10', 'r11')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_exit)
        a.mov_r32_membase_disp('edx', 'r11', 0)
        a.cmp_r32_imm('edx', OBJ_STRING)
        a.jcc('ne', l_exit)

        # " in "
        self.emit_writefile('err_occ_in', 4)
        # Reload func ptr from locals (emit_writefile clobbers volatile regs).
        a.mov_r64_membase_disp('r11', 'rsp', 0x48)
        a.mov_r32_membase_disp('r8d', 'r11', 4)
        a.lea_r64_membase_disp('rdx', 'r11', 8)
        self.emit_writefile_ptr_len()

        self.emit_writefile('nl', 1)
        a.jmp(l_exit)

        a.mark(l_skip)
        a.jmp(l_exit)

        a.mark(l_exit)

        # Exit code for unhandled MiniLang error is always 1 (even if error.code is different).
        a.mov_rcx_imm32(1)
        a.call_rip_qword('iat_ExitProcess')

        # Should never return
        a.add_rsp_imm8(0x68)
        a.ret()

    def emit_strlen_function(self) -> None:
        """Helper: strlen for NUL-terminated ascii/utf8. RCX=ptr, returns EDX=len."""
        a = self.asm
        a.mark('fn_strlen')
        # Print's two float paths retain their original buffer in R11.
        a.push_reg('r11')
        # Native C strings promise bytes only through their NUL. A vector load
        # may cross into a guard page even if the string is properly terminated.
        loop = f'strlen_loop_{self.new_label_id()}'
        done = f'{loop}_done'
        a.xor_r32_r32('edx', 'edx')
        a.mark(loop)
        a.lea_r64_mem_bis('r11', 'rcx', 'rdx', 1, 0)
        a.movzx_r32_membase_disp('eax', 'r11', 0)
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', done)
        a.inc_r32('edx')
        a.jmp(loop)
        a.mark(done)
        a.pop_reg('r11')
        a.ret()

    def emit_string_eq_function(self) -> None:
        """Internal helper: fn_str_eq(s1, s2) -> bool (content equality)

        Input : RCX = ptr to OBJ_STRING
                RDX = ptr to OBJ_STRING
        Output: RAX = encoded bool (TAG_BOOL)

        Semantics:
        - Returns true iff the strings have the same length and identical bytes.
        - This is required for MiniLang semantics (`==` compares string contents).
        """
        a = self.asm
        a.mark('fn_str_eq')

        # 32B shadow space (alignment) - no calls, but keep ABI-consistent.
        a.sub_rsp_imm8(0x28)

        # Same object => equal.
        a.cmp_r64_r64("rcx", "rdx")
        lid = self.new_label_id()
        l_true = f"streq_true_{lid}"
        l_false = f"streq_false_{lid}"
        l_done = f"streq_done_{lid}"
        a.jcc('e', l_true)

        # r8d = len1, r9d = len2
        a.mov_r32_membase_disp("r8d", "rcx", 4)  # mov r8d,[rcx+4]
        a.mov_r32_membase_disp("r9d", "rdx", 4)  # mov r9d,[rdx+4]
        # if len1 != len2 -> false
        a.cmp_r32_r32("r8d", "r9d")  # cmp r8d,r9d
        a.jcc('ne', l_false)

        # if len == 0 -> true
        a.test_r32_r32("r8d", "r8d")  # test r8d,r8d
        a.jcc('e', l_true)

        a.lea_r64_membase_disp("rcx", "rcx", 8)
        a.lea_r64_membase_disp("rdx", "rdx", 8)
        a.call('fn_mem_eq_bytes')
        a.jmp(l_done)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_value_eq_function(self) -> None:
        """Internal helper: fn_val_eq(v1, v2) -> bool (value equality)

        Input : RCX = tagged Value v1
                RDX = tagged Value v2
        Output: RAX = encoded bool (TAG_BOOL)

        Semantics:
        - ints/bools compare by numeric value (bool behaves as 0/1)
        - floats compare numerically against ints/bools (mixed numeric ok)
        - strings compare by content
        - arrays compare by length and element-wise equality (deep, supports nesting)
        - other heap objects fall back to identity (already handled by fast-path)

        Array continuations stream one element at a time. A collision-checked
        pair memo prevents both cyclic loops and repeated shared-subgraph work.
        The first 32 array pairs use inline storage; larger traversals grow a
        rooted managed array containing continuations and a half-full hash
        table. Every stored index is tagged and every visited node is traced.
        Storage is O(distinct array pairs), not O(array width) for flat values.
        """
        a = self.asm
        a.mark('fn_val_eq')

        # Save non-volatile regs (Windows x64 ABI)
        a.push_rbx()
        a.push_reg("rsi")  # push rsi
        a.push_reg("rdi")  # push rdi
        a.push_r12()
        a.push_r13()
        a.push_r14()
        a.push_r15()

        self.used_helpers.add('fn_alloc')
        # Seven pushes align RSP to 16 bytes. Keep shadow space separate from
        # the spill-only GC record and five rooted values at +0x30..+0x50.
        # Continuations contain array1, array2, next index and length (32 bytes).
        INLINE_BYTES = 32 * 32
        FRAME_BYTES = 0xA0 + 2 * INLINE_BYTES
        a.sub_rsp_imm32(FRAME_BYTES)
        a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
        a.mov_membase_disp_imm32("rsp", 0x28, 0, qword=True)
        a.mov_membase_disp_r64("rsp", 0x40, "rcx")
        a.mov_membase_disp_r64("rsp", 0x48, "rdx")
        a.mov_membase_disp_imm32("rsp", 0x50, enc_void(), qword=True)
        a.mov_membase_disp_imm32("rsp", 0x58, 0, qword=True)
        a.lea_r64_membase_disp("r14", "rsp", 0xA0)
        a.mov_r64_r64("r13", "r14")
        a.lea_r64_membase_disp("r15", "r14", INLINE_BYTES)
        a.mov_r64_r64("r10", "rcx")
        a.mov_r64_r64("r11", "rdx")

        lid = self.new_label_id()
        l_loop = f"vale_it_loop_{lid}"
        l_pair = f"vale_it_pair_{lid}"
        l_false = f"vale_it_false_{lid}"
        l_true = f"vale_it_true_{lid}"
        l_done = f"vale_it_done_{lid}"
        l_ptr = f"vale_it_ptr_{lid}"
        l_num = f"vale_it_num_{lid}"
        l_enum = f"vale_it_enum_{lid}"

        a.jmp(l_pair)
        a.mark(l_loop)
        # Resume the innermost array. Its index advances before visiting a
        # child, retaining the ancestor pair until all siblings were checked.
        a.cmp_r64_r64("r13", "r14")
        a.jcc('e', l_true)
        a.mov_r64_membase_disp("rcx", "r13", -16)
        a.mov_r64_membase_disp("rax", "r13", -8)
        a.cmp_r64_r64("rcx", "rax")
        a.jcc('b', f"vale_it_element_{lid}")
        a.sub_r64_imm("r13", 32)
        a.jmp(l_loop)
        a.mark(f"vale_it_element_{lid}")
        a.mov_r64_membase_disp("rsi", "r13", -32)
        a.mov_r64_membase_disp("rdi", "r13", -24)
        # Encoded index i*8+TAG_INT addresses element i with displacement 7;
        # it remains a valid non-pointer if collection scans a spilled frame.
        a.mov_r64_mem_bis("r10", "rsi", "rcx", 1, 8 - TAG_INT)
        a.mov_r64_mem_bis("r11", "rdi", "rcx", 1, 8 - TAG_INT)
        a.add_r64_imm("rcx", 8)
        a.mov_membase_disp_r64("r13", -16, "rcx")

        a.mark(l_pair)
        # Fast path: identical tagged values -> continue
        a.cmp_r64_r64("r10", "r11")  # cmp r10,r11
        a.jcc('e', l_loop)

        # tag1 -> r8, tag2 -> r9
        a.mov_r64_r64("rax", "r10")  # mov rax,r10
        a.and_rax_imm8(7)
        a.mov_r64_r64("r8", "rax")  # mov r8,rax
        a.mov_r64_r64("rax", "r11")  # mov rax,r11
        a.and_rax_imm8(7)
        a.mov_r64_r64("r9", "rax")  # mov r9,rax

        # Enums are not numeric: enum == enum only by identity (handled by fast-path)
        # If either operand is TAG_ENUM here, values differ -> not equal.
        a.cmp_r64_imm("r8", TAG_ENUM)
        a.jcc('e', l_enum)
        a.cmp_r64_imm("r9", TAG_ENUM)
        a.jcc('e', l_enum)

        # If both pointers -> pointer path else numeric path
        a.cmp_r64_imm("r8", 0)  # cmp r8,0
        a.jcc('ne', l_num)
        a.cmp_r64_imm("r9", 0)  # cmp r9,0
        a.jcc('e', l_ptr)
        a.jmp(l_num)

        # ---- pointer path ----
        a.mark(l_ptr)
        # type1 in eax, type2 in edx
        a.movzx_r32_membase_disp("eax", "r10", 0)  # mov eax,[r10]
        a.movzx_r32_membase_disp("edx", "r11", 0)  # mov edx,[r11]

        # if type == OBJ_STRING
        a.cmp_r32_imm("eax", OBJ_STRING)  # cmp eax,imm8
        l_is_arr = f"vale_it_is_arr_{lid}"
        l_is_flt = f"vale_it_is_flt_{lid}"
        l_is_other = f"vale_it_is_other_{lid}"
        l_arr_pair = f"vale_it_arr_pair_{lid}"
        l_arr_scan = f"vale_it_arr_scan_{lid}"
        l_type_mismatch = f"vale_it_type_mismatch_{lid}"
        a.jcc('ne', l_is_arr)
        a.cmp_r32_r32("eax", "edx")  # cmp eax,edx
        a.jcc('ne', l_false)
        # call fn_str_eq(r10,r11) -> bool in rax
        a.mov_r64_r64("rcx", "r10")  # mov rcx,r10
        a.mov_r64_r64("rdx", "r11")  # mov rdx,r11
        a.call('fn_str_eq')
        a.cmp_rax_imm32(enc_bool(True))
        a.jcc('ne', l_false)
        a.jmp(l_loop)

        # if type == OBJ_ARRAY / OBJ_ARRAY_IMM
        a.mark(l_is_arr)
        a.cmp_r32_imm("eax", OBJ_ARRAY)
        a.jcc('e', l_arr_pair)
        a.cmp_r32_imm("eax", OBJ_ARRAY_IMM)
        a.jcc('e', l_arr_pair)
        a.jmp(l_is_flt)

        a.mark(l_arr_pair)
        a.cmp_r32_imm("edx", OBJ_ARRAY)
        a.jcc('e', l_arr_scan)
        a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
        a.jcc('ne', l_type_mismatch)
        a.mark(l_arr_scan)
        # Compare lengths
        a.mov_r32_membase_disp("ebx", "r10", 4)  # mov ebx,[r10+4]
        a.mov_r32_membase_disp("ecx", "r11", 4)  # mov ecx,[r11+4]
        a.cmp_r32_r32("ebx", "ecx")  # cmp ebx,ecx
        a.jcc('ne', l_false)
        # if len==0 -> continue
        a.test_r32_r32("ebx", "ebx")  # test ebx,ebx
        a.jcc('e', l_loop)

        # A flat array needs neither a hash initialization nor allocation.
        # Initialize the pair memo lazily on the first distinct nested pair.
        a.mov_r64_membase_disp("rax", "rsp", 0x58)
        a.test_r64_r64("rax", "rax")
        a.jcc('ne', f"vale_it_memo_{lid}")
        a.mov_membase_disp_imm32("rsp", 0x58, 1, qword=True)
        a.jmp(f"vale_it_push_{lid}")
        a.mark(f"vale_it_memo_{lid}")
        a.mov_r64_membase_disp("rax", "rsp", 0x20)
        a.test_r64_r64("rax", "rax")
        a.jcc('ne', f"vale_it_lookup_{lid}")
        a.mov_membase_disp_r64("rsp", 0x30, "r10")
        a.mov_membase_disp_r64("rsp", 0x38, "r11")
        a.mov_r64_r64("rdi", "r15")
        a.mov_r64_r64("rcx", "r15")
        a.sub_r64_r64("rcx", "r14")
        a.lea_r64_membase_disp("r8", "rcx", -16)
        a.mov_membase_disp_r64("rsp", 0x78, "r8")
        a.shr_r64_imm8("rcx", 3)
        a.mov_rax_imm64(enc_void())
        a.rep_stosq()
        a.mov_r64_membase_disp("r10", "r14", 0)
        a.mov_r64_membase_disp("r11", "r14", 8)
        a.call(f"vale_it_hash_{lid}")
        a.mov_mem_bis_r64("r15", "r9", 1, 0, "r10")
        a.mov_mem_bis_r64("r15", "r9", 1, 8, "r11")
        a.mov_membase_disp_imm32("rsp", 0x20, 1, qword=True)
        a.mov_r64_membase_disp("r10", "rsp", 0x30)
        a.mov_r64_membase_disp("r11", "rsp", 0x38)

        # Every collision checks both pointers. Completed pairs remain memoized
        # too: any later mismatch aborts the entire comparison, and retaining
        # these pairs prevents exponential work on diamond-shaped shared DAGs.
        a.mark(f"vale_it_lookup_{lid}")
        a.mov_r64_membase_disp("r8", "rsp", 0x78)
        a.call(f"vale_it_hash_{lid}")
        a.mark(f"vale_it_probe_{lid}")
        a.mov_r64_mem_bis("rax", "r15", "r9", 1, 0)
        a.cmp_r64_imm("rax", enc_void())
        a.jcc('e', f"vale_it_capacity_{lid}")
        a.cmp_r64_r64("rax", "r10")
        a.jcc('ne', f"vale_it_collision_{lid}")
        a.mov_r64_mem_bis("rax", "r15", "r9", 1, 8)
        a.cmp_r64_r64("rax", "r11")
        a.jcc('e', l_loop)
        a.mark(f"vale_it_collision_{lid}")
        a.add_r64_imm("r9", 16)
        a.and_r64_r64("r9", "r8")
        a.jmp(f"vale_it_probe_{lid}")

        # Capacity is measured in distinct pairs, keeping the memo at <= 50%
        # load. Active continuation depth can never exceed the pair count.
        a.mark(f"vale_it_capacity_{lid}")
        a.mov_r64_membase_disp("rax", "rsp", 0x58)
        a.shl_rax_imm8(5)
        a.mov_r64_r64("rcx", "r15")
        a.sub_r64_r64("rcx", "r14")
        a.cmp_r64_r64("rax", "rcx")
        a.jcc('b', f"vale_it_insert_{lid}")
        a.mov_membase_disp_r64("rsp", 0x30, "r10")
        a.mov_membase_disp_r64("rsp", 0x38, "r11")
        a.mov_membase_disp_r64("rsp", 0x98, "rbx")
        a.mov_r64_membase_disp("rax", "rsp", 0x28)
        a.test_r64_r64("rax", "rax")
        a.jcc('ne', f"vale_it_rooted_{lid}")
        # On the first spill, publish all initialized inline pairs as precise
        # roots. Unused continuation slots are cleared before the record is
        # linked; raw indices in record/hash metadata never become GC values.
        a.mov_r64_r64("rdi", "r13")
        a.mov_r64_r64("rcx", "r15")
        a.sub_r64_r64("rcx", "r13")
        a.shr_r64_imm8("rcx", 3)
        a.mov_rax_imm64(enc_void())
        a.rep_stosq()
        self.emit_gc_push_root_frame(0x60, 0x30, 0x58)
        self.emit_gc_push_root_frame(0x80, 0xA0, 0xA0 + 2 * INLINE_BYTES)
        a.mov_membase_disp_imm32("rsp", 0x28, 1, qword=True)
        a.mark(f"vale_it_rooted_{lid}")
        # Double both banks. The workspace is a real traced array: all visited
        # arrays are independently retained, even after their frame completes.
        a.mov_r64_r64("rcx", "r15")
        a.sub_r64_r64("rcx", "r14")
        a.add_r64_r64("rcx", "rcx")
        a.jcc('b', f"vale_it_exhausted_{lid}")
        a.add_r64_r64("rcx", "rcx")
        a.jcc('b', f"vale_it_exhausted_{lid}")
        # OBJ_ARRAY's length field is u32; refuse an unrepresentable workspace
        # through the fatal resource path rather than truncate its root span.
        a.mov_r64_r64("rax", "rcx")
        a.shr_r64_imm8("rax", 35)
        a.test_r64_r64("rax", "rax")
        a.jcc('ne', f"vale_it_exhausted_{lid}")
        a.add_r64_imm("rcx", 8)
        a.jcc('b', f"vale_it_exhausted_{lid}")
        a.call('fn_alloc')
        a.mov_membase_disp_imm32("rax", 0, OBJ_ARRAY, qword=False)
        a.mov_membase_disp_imm32("rax", 4, 0, qword=False)
        a.lea_r64_membase_disp("r12", "rax", 8)
        a.mov_r64_r64("rdi", "r12")
        a.mov_r64_r64("rcx", "r15")
        a.sub_r64_r64("rcx", "r14")
        a.shr_r64_imm8("rcx", 1)
        a.mov_rax_imm64(enc_void())
        a.rep_stosq()
        # Use the 64-bit REP count directly. The generic byte-copy helper has
        # a u32 byte-count contract, smaller than a representable workspace.
        a.mov_r64_r64("rdi", "r12")
        a.mov_r64_r64("rsi", "r14")
        a.mov_r64_r64("rcx", "r13")
        a.sub_r64_r64("rcx", "r14")
        a.shr_r64_imm8("rcx", 3)
        a.rep_movsq()
        # Rehash into the larger bank; copying bucket offsets would silently
        # break collision chains when the mask changes.
        a.mov_r64_r64("rbx", "r15")
        a.sub_r64_r64("rbx", "r14")
        a.add_r64_r64("rbx", "rbx")
        a.lea_r64_membase_disp("r8", "rbx", -16)
        a.mov_membase_disp_r64("rsp", 0x78, "r8")
        a.add_r64_r64("rbx", "r12")
        a.mov_r64_r64("rsi", "r15")
        a.mov_r64_r64("rdi", "r15")
        a.sub_r64_r64("rdi", "r14")
        a.add_r64_r64("rdi", "r15")
        a.mark(f"vale_it_rehash_{lid}")
        a.cmp_r64_r64("rsi", "rdi")
        a.jcc('ae', f"vale_it_rehashed_{lid}")
        a.mov_r64_membase_disp("r10", "rsi", 0)
        a.cmp_r64_imm("r10", enc_void())
        a.jcc('e', f"vale_it_rehash_next_{lid}")
        a.mov_r64_membase_disp("r11", "rsi", 8)
        a.call(f"vale_it_hash_{lid}")
        a.mark(f"vale_it_rehash_probe_{lid}")
        a.mov_r64_mem_bis("rax", "rbx", "r9", 1, 0)
        a.cmp_r64_imm("rax", enc_void())
        a.jcc('e', f"vale_it_rehash_store_{lid}")
        a.add_r64_imm("r9", 16)
        a.and_r64_r64("r9", "r8")
        a.jmp(f"vale_it_rehash_probe_{lid}")
        a.mark(f"vale_it_rehash_store_{lid}")
        a.mov_mem_bis_r64("rbx", "r9", 1, 0, "r10")
        a.mov_mem_bis_r64("rbx", "r9", 1, 8, "r11")
        a.mark(f"vale_it_rehash_next_{lid}")
        a.add_r64_imm("rsi", 16)
        a.jmp(f"vale_it_rehash_{lid}")
        a.mark(f"vale_it_rehashed_{lid}")
        a.sub_r64_r64("r13", "r14")
        a.add_r64_r64("r13", "r12")
        a.mov_r64_r64("r15", "rbx")
        a.mov_r64_r64("r14", "r12")
        a.mov_r64_r64("rax", "r15")
        a.sub_r64_r64("rax", "r14")
        a.shr_r64_imm8("rax", 2)
        a.mov_membase_disp_r32("r12", -4, "eax")
        a.lea_r64_membase_disp("rax", "r12", -8)
        a.mov_membase_disp_r64("rsp", 0x50, "rax")
        a.mov_r64_membase_disp("rbx", "rsp", 0x98)
        a.mov_r64_membase_disp("r10", "rsp", 0x30)
        a.mov_r64_membase_disp("r11", "rsp", 0x38)
        a.jmp(f"vale_it_lookup_{lid}")
        a.mark(f"vale_it_insert_{lid}")
        a.mov_mem_bis_r64("r15", "r9", 1, 0, "r10")
        a.mov_mem_bis_r64("r15", "r9", 1, 8, "r11")
        a.mov_r64_membase_disp("rax", "rsp", 0x58)
        a.inc_r64("rax")
        a.mov_membase_disp_r64("rsp", 0x58, "rax")
        a.mark(f"vale_it_push_{lid}")
        a.mov_membase_disp_r64("r13", 0, "r10")
        a.mov_membase_disp_r64("r13", 8, "r11")
        a.mov_membase_disp_imm32("r13", 16, enc_int(0), qword=True)
        a.shl_r64_imm8("rbx", 3)
        a.or_r64_imm("rbx", TAG_INT)
        a.mov_membase_disp_r64("r13", 24, "rbx")
        a.add_r64_imm("r13", 32)
        a.jmp(l_loop)

        # if type == OBJ_FLOAT
        a.mark(l_is_flt)
        a.cmp_r32_r32("eax", "edx")
        a.jcc('ne', l_type_mismatch)
        a.cmp_r32_imm("eax", OBJ_FLOAT)
        a.jcc('ne', l_is_other)
        # Compare doubles: NaN => false
        a.movsd_xmm_membase_disp("xmm0", "r10", 8)  # movsd xmm0,[r10+8]
        a.movsd_xmm_membase_disp("xmm1", "r11", 8)  # movsd xmm1,[r11+8]
        a.ucomisd_xmm_xmm("xmm0", "xmm1")  # ucomisd xmm0,xmm1
        a.jcc('p', l_false)  # unordered
        a.jcc('ne', l_false)  # not equal
        a.jmp(l_loop)

        # Opaque pointer wrappers compare the native bits, never their box addresses.
        a.mark(l_is_other)
        a.cmp_r32_imm('eax', OBJ_NATIVE_PTR)
        a.jcc('ne', l_type_mismatch)
        a.mov_r64_membase_disp('rax', 'r10', 8)
        a.mov_r64_membase_disp('rdx', 'r11', 8)
        a.cmp_r64_r64('rax', 'rdx')
        a.jcc('e', l_loop)
        a.mark(l_type_mismatch)
        a.jmp(l_false)

        # ---- numeric path (int/bool/float mix) ----
        a.mark(l_num)
        # If both immediates (non-pointer) -> compare raw integers
        a.cmp_r64_imm("r8", 0)  # cmp r8,0
        l_num_mix = f"vale_it_num_mix_{lid}"
        a.jcc('e', l_num_mix)
        a.cmp_r64_imm("r9", 0)  # cmp r9,0
        a.jcc('e', l_num_mix)
        a.cmp_r64_imm("r8", TAG_FLOAT)
        a.jcc('e', l_num_mix)
        a.cmp_r64_imm("r9", TAG_FLOAT)
        a.jcc('e', l_num_mix)
        # rax = v1>>3, rdx = v2>>3
        a.mov_r64_r64("rax", "r10")  # mov rax,r10
        a.sar_r64_imm8("rax", 3)  # sar rax,3
        a.mov_r64_r64("rdx", "r11")  # mov rdx,r11
        a.sar_r64_imm8("rdx", 3)  # sar rdx,3
        a.cmp_r64_r64("rax", "rdx")  # cmp rax,rdx
        a.jcc('ne', l_false)
        a.jmp(l_loop)

        # Mixed numeric or float: convert both to double and compare
        a.mark(l_num_mix)
        # v1 -> xmm0
        l_v1_imm = f"vale_it_v1_imm_{lid}"
        l_v1_immf = f"vale_it_v1_immf_{lid}"
        l_v1_done = f"vale_it_v1_done_{lid}"
        a.cmp_r64_imm("r8", 0)  # cmp r8,0
        a.jcc('ne', l_v1_imm)
        # pointer: must be float
        a.mov_r32_membase_disp("eax", "r10", 0)  # mov eax,[r10]
        a.cmp_r32_imm("eax", OBJ_FLOAT)
        a.jcc('ne', l_false)
        a.movsd_xmm_membase_disp("xmm0", "r10", 8)  # movsd xmm0,[r10+8]
        a.jmp(l_v1_done)

        a.mark(l_v1_imm)
        a.cmp_r64_imm("r8", TAG_FLOAT)
        a.jcc('e', l_v1_immf)
        a.mov_r64_r64("rax", "r10")  # mov rax,r10
        a.sar_r64_imm8("rax", 3)  # sar rax,3
        a.cvtsi2sd_xmm_r64("xmm0", "rax")  # cvtsi2sd xmm0,rax
        a.jmp(l_v1_done)

        a.mark(l_v1_immf)
        a.mov_r64_r64("rax", "r10")
        self.emit_to_double_xmm(0, l_false)

        a.mark(l_v1_done)

        # v2 -> xmm1
        l_v2_imm = f"vale_it_v2_imm_{lid}"
        l_v2_immf = f"vale_it_v2_immf_{lid}"
        l_v2_done = f"vale_it_v2_done_{lid}"
        a.cmp_r64_imm("r9", 0)  # cmp r9,0
        a.jcc('ne', l_v2_imm)
        a.mov_r32_membase_disp("edx", "r11", 0)  # mov edx,[r11]
        a.cmp_r32_imm("edx", OBJ_FLOAT)
        a.jcc('ne', l_false)
        a.movsd_xmm_membase_disp("xmm1", "r11", 8)  # movsd xmm1,[r11+8]
        a.jmp(l_v2_done)

        a.mark(l_v2_imm)
        a.cmp_r64_imm("r9", TAG_FLOAT)
        a.jcc('e', l_v2_immf)
        a.mov_r64_r64("rax", "r11")  # mov rax,r11
        a.sar_r64_imm8("rax", 3)  # sar rax,3
        a.cvtsi2sd_xmm_r64("xmm1", "rax")  # cvtsi2sd xmm1,rax
        a.jmp(l_v2_done)

        a.mark(l_v2_immf)
        a.mov_r64_r64("rax", "r11")
        self.emit_to_double_xmm(1, l_false)

        a.mark(l_v2_done)
        a.ucomisd_xmm_xmm("xmm0", "xmm1")  # ucomisd xmm0,xmm1
        a.jcc('p', l_false)
        a.jcc('ne', l_false)
        a.jmp(l_loop)

        # ---- return paths ----
        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)

        a.mark(l_enum)
        a.jmp(l_false)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))

        a.mark(l_done)
        a.mov_r64_membase_disp("rcx", "rsp", 0x28)
        a.test_r64_r64("rcx", "rcx")
        a.jcc('e', f"vale_it_unrooted_{lid}")
        self.emit_gc_pop_root_frame(0x80)
        self.emit_gc_pop_root_frame(0x60)
        a.mark(f"vale_it_unrooted_{lid}")
        a.add_rsp_imm32(FRAME_BYTES)
        a.pop_r15()
        a.pop_r14()
        a.pop_r13()
        a.pop_r12()
        a.pop_reg("rdi")  # pop rdi
        a.pop_reg("rsi")  # pop rsi
        a.pop_rbx()
        a.ret()

        # Local non-allocating leaf: R10/R11 are an ordered pointer pair,
        # R8 is a byte-offset mask, R9 receives a bucket offset. Mixing both
        # pointers before masking avoids aligned/adjacent allocator clusters.
        a.mark(f"vale_it_hash_{lid}")
        a.mov_r64_r64("rax", "r10")
        a.shr_r64_imm8("rax", 3)
        a.imul_r64_r64_imm("rax", "rax", 0x45D9F3B)
        a.mov_r64_r64("rdx", "r11")
        a.shr_r64_imm8("rdx", 3)
        a.xor_r64_r64("rax", "rdx")
        a.mov_r64_r64("rdx", "rax")
        a.shr_r64_imm8("rdx", 16)
        a.xor_r64_r64("rax", "rdx")
        a.imul_r64_r64_imm("rax", "rax", 0x45D9F3B)
        a.mov_r64_r64("rdx", "rax")
        a.shr_r64_imm8("rdx", 16)
        a.xor_r64_r64("rax", "rdx")
        a.shl_rax_imm8(4)
        a.and_r64_r64("rax", "r8")
        a.mov_r64_r64("r9", "rax")
        a.ret()

        # Resource exhaustion must not masquerade as a legitimate inequality.
        # Normal exhaustion uses fn_alloc's diagnostic/fatal path; this guard
        # covers an impossible-to-represent doubled workspace size.
        a.mark(f"vale_it_exhausted_{lid}")
        a.mov_rcx_imm32(1)
        a.call_rip_qword('iat_ExitProcess')
        a.emit(bytes.fromhex('0f0b'))

    # ------------------------------------------------------------------
    # Program arguments (main(args))
    # ------------------------------------------------------------------

    def emit_init_argvw_function(self) -> None:
        """Internal helper: initialize argv/argc globals for main(args).

        Calls Windows APIs:
          - GetCommandLineW()
          - CommandLineToArgvW(cmdline, &ml_argc)  -> argvW
        Stores:
          - ml_argc (u32)
          - ml_argvw (u64 pointer to LPWSTR*)
        Note: argvW must be freed with LocalFree.
        """
        a = self.asm
        a.mark('fn_init_argvw')

        # Windows x64 ABI: keep 16-byte alignment at CALLs + 32-byte shadow space.
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_ok = f"argvw_ok_{lid}"
        l_done = f"argvw_done_{lid}"

        # cmd = GetCommandLineW()
        a.call_rip_qword('iat_GetCommandLineW')

        # argvw = CommandLineToArgvW(cmd, &ml_argc)
        a.mov_r64_r64("rcx", "rax")  # rcx = cmdline
        a.lea_rdx_rip('ml_argc')  # rdx = &argc (int*)
        a.call_rip_qword('iat_CommandLineToArgvW')

        # if argvw == NULL: argc=0; ml_argvw=0
        a.test_r64_r64("rax", "rax")
        a.jcc('ne', l_ok)
        a.xor_r32_r32("eax", "eax")
        a.mov_rip_dword_eax('ml_argc')
        a.xor_r64_r64("rax", "rax")
        a.mov_rip_qword_rax('ml_argvw')
        a.jmp(l_done)

        a.mark(l_ok)
        # store argvw ptr
        a.mov_rip_qword_rax('ml_argvw')

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_build_args_function(self) -> None:
        """Internal helper: build MiniLang args array (array<string>) from Windows argv.

        - Calls fn_init_argvw() internally to populate ml_argc/ml_argvw.
        - Builds a heap OBJ_ARRAY of heap OBJ_STRING items (UTF-8).
        - Uses argv[1..] (skips program path).
        - Frees argvw buffer via LocalFree and clears ml_argc/ml_argvw.
        - Returns: RAX = tagged pointer to OBJ_ARRAY.
        """
        if bool(getattr(self, 'is_elf_target', False)):
            self._emit_build_args_linux()
            return
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_build_args')

        # Stack frame:
        #  - keep 32B shadow space for calls
        #  - keep 0x20..0x38 available for extra call args (WideCharToMultiByte has 8 params)
        # Locals:
        #   [rsp+0x40] array_base (qword)
        #   [rsp+0x48] n (dword)
        #   [rsp+0x4C] i (dword)
        #   [rsp+0x50] argvw (qword)
        #   [rsp+0x58] wide_ptr (qword)
        #   [rsp+0x60] tmp (dword)
        #   [rsp+0x64] len (dword)
        a.sub_rsp_imm32(0x88)

        lid = self.new_label_id()
        l_n0 = f"args_n0_{lid}"
        l_loop = f"args_loop_{lid}"
        l_done = f"args_done_{lid}"
        l_len0 = f"args_len0_{lid}"
        l_free = f"args_free_{lid}"

        # init argv/argc globals (ml_argc, ml_argvw)
        a.call('fn_init_argvw')

        # n = max(ml_argc - 1, 0)
        a.mov_eax_rip_dword('ml_argc')
        a.cmp_r32_imm('eax', 1)
        a.jcc('le', l_n0)
        a.dec_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x48, 'eax')
        a.jmp(l_done + "_alloc")

        a.mark(l_n0)
        a.xor_r32_r32('eax', 'eax')
        a.mov_membase_disp_r32('rsp', 0x48, 'eax')

        a.mark(l_done + "_alloc")
        # argvw ptr
        a.mov_rax_rip_qword('ml_argvw')
        a.mov_membase_disp_r64('rsp', 0x50, 'rax')

        # i = 0
        a.mov_membase_disp_imm32('rsp', 0x4C, 0, qword=False)

        # Allocate OBJ_ARRAY: size = 8 + n*8
        a.mov_r32_membase_disp('ecx', 'rsp', 0x48)
        a.shl_r32_imm8('ecx', 3)
        a.add_r32_imm('ecx', 8)
        a.call('fn_alloc')

        a.mov_r11_rax()
        # header: [base]=OBJ_ARRAY, [base+4]=n
        a.mov_membase_disp_imm32('r11', 0, OBJ_ARRAY, qword=False)
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.mov_membase_disp_r32('r11', 4, 'eax')

        # store + root array
        a.mov_membase_disp_r64('rsp', 0x40, 'r11')
        a.mov_rip_qword_r11('gc_tmp0')

        # if n == 0 => skip loop
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_free)

        # loop i=0..n-1
        a.mark(l_loop)
        a.mov_r32_membase_disp('eax', 'rsp', 0x4C)  # eax=i
        a.mov_r32_membase_disp('ecx', 'rsp', 0x48)  # ecx=n
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ge', l_free)

        # wide_ptr = argvw[i+1]
        a.mov_r32_r32('edx', 'eax')  # edx=i
        a.inc_r32('edx')  # edx=i+1
        a.mov_r64_membase_disp('r10', 'rsp', 0x50)  # r10=argvw
        a.shl_r64_imm8('rdx', 3)  # rdx=(i+1)*8
        a.mov_r64_r64('rax', 'r10')
        a.add_r64_r64('rax', 'rdx')
        a.mov_r64_membase_disp('r8', 'rax', 0)  # r8 = wide_ptr
        a.mov_membase_disp_r64('rsp', 0x58, 'r8')

        # bytes_with_nul = WideCharToMultiByte(CP_UTF8,0,wide_ptr,-1,NULL,0,NULL,NULL)
        a.mov_r32_imm32('ecx', 65001)  # CP_UTF8
        a.xor_r32_r32('edx', 'edx')  # flags=0
        a.mov_r32_imm32('r9d', 0xFFFFFFFF)  # -1 (include NUL)
        a.mov_membase_disp_imm32('rsp', 0x20, 0, qword=True)  # lpMultiByteStr=NULL
        a.mov_membase_disp_imm32('rsp', 0x28, 0, qword=True)  # cbMultiByte=0
        a.mov_membase_disp_imm32('rsp', 0x30, 0, qword=True)  # defaultChar=NULL
        a.mov_membase_disp_imm32('rsp', 0x38, 0, qword=True)  # usedDefaultChar=NULL
        a.call_rip_qword('iat_WideCharToMultiByte')
        a.mov_membase_disp_r32('rsp', 0x60, 'eax')

        # len = max(bytes_with_nul - 1, 0)
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', l_len0)
        a.dec_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x64, 'eax')
        a.jmp(l_len0 + "_done")

        a.mark(l_len0)
        a.xor_r32_r32('eax', 'eax')
        a.mov_membase_disp_r32('rsp', 0x64, 'eax')

        a.mark(l_len0 + "_done")

        # Allocate OBJ_STRING: size = 9 + len
        a.mov_r32_membase_disp('ecx', 'rsp', 0x64)
        a.add_r32_imm('ecx', 9)
        a.call('fn_alloc')

        a.mov_r11_rax()

        # header: [base]=OBJ_STRING, [base+4]=len
        a.mov_membase_disp_imm32('r11', 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp('eax', 'rsp', 0x64)
        a.mov_membase_disp_r32('r11', 4, 'eax')

        # save string base across API call (r11 is volatile)
        a.mov_membase_disp_r64('rsp', 0x68, 'r11')

        # dest_ptr = base+8
        a.lea_r64_membase_disp('r10', 'r11', 8)
        a.mov_membase_disp_r64('rsp', 0x70, 'r10')  # save dest_ptr across API call (r10 is volatile)

        # WideCharToMultiByte(CP_UTF8,0,wide_ptr,-1,dest,len+1,NULL,NULL)
        a.mov_r32_imm32('ecx', 65001)
        a.xor_r32_r32('edx', 'edx')
        a.mov_r64_membase_disp('r8', 'rsp', 0x58)  # wide_ptr
        a.mov_r32_imm32('r9d', 0xFFFFFFFF)
        a.mov_membase_disp_r64('rsp', 0x20, 'r10')  # dest
        a.mov_membase_disp_imm32('rsp', 0x28, 0, qword=True)
        a.mov_r32_membase_disp('eax', 'rsp', 0x64)
        a.inc_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x28, 'eax')  # len+1
        a.mov_membase_disp_imm32('rsp', 0x30, 0, qword=True)
        a.mov_membase_disp_imm32('rsp', 0x38, 0, qword=True)
        a.call_rip_qword('iat_WideCharToMultiByte')

        # ensure NUL at dest[len]
        a.mov_r64_membase_disp('r10', 'rsp', 0x70)  # restore dest_ptr (r10 is volatile across call)
        a.mov_r64_r64('rax', 'r10')
        a.mov_r32_membase_disp('ecx', 'rsp', 0x64)
        a.add_r64_r64('rax', 'rcx')
        a.mov_membase_disp_imm8('rax', 0, 0)

        # store element: array_base[ i ] = string_ptr
        a.mov_r64_membase_disp('r10', 'rsp', 0x40)  # array_base
        a.lea_r64_membase_disp('rax', 'r10', 8)  # elems base
        a.mov_r32_membase_disp('edx', 'rsp', 0x4C)  # i
        a.shl_r64_imm8('rdx', 3)
        a.add_r64_r64('rax', 'rdx')
        a.mov_r64_membase_disp('r11', 'rsp', 0x68)  # restore string_base (r11 is volatile across call)
        a.mov_membase_disp_r64('rax', 0, 'r11')

        # i++
        a.mov_r32_membase_disp('eax', 'rsp', 0x4C)
        a.inc_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x4C, 'eax')
        a.jmp(l_loop)

        # free argvw buffer if present
        a.mark(l_free)
        a.mov_rax_rip_qword('ml_argvw')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', l_free + "_skip")

        a.mov_r64_r64('rcx', 'rax')
        a.call_rip_qword('iat_LocalFree')

        a.mark(l_free + "_skip")
        # clear argc/argv globals
        a.xor_r32_r32('eax', 'eax')
        a.mov_rip_dword_eax('ml_argc')
        a.xor_r64_r64('rax', 'rax')
        a.mov_rip_qword_rax('ml_argvw')

        # return array_base
        a.mov_r64_membase_disp('rax', 'rsp', 0x40)
        a.add_rsp_imm32(0x88)
        a.ret()

    # ============================================================
    # First-class builtin function values (OBJ_BUILTIN)
    # ============================================================

    def emit_builtin_len_function(self) -> None:
        """Emit fn_builtin_len(x):

        RCX = tagged value (expects array/string)
        RAX = tagged int length (0 if unsupported)

        Note: This is used as the code_ptr of the OBJ_BUILTIN for `len`.
        """
        a = self.asm
        a.mark('fn_builtin_len')
        lid = self.new_label_id()
        l_ok = f"bl_ok_{lid}"
        l_ret0 = f"bl_ret0_{lid}"

        # rax = rcx
        a.mov_r64_r64('rax', 'rcx')

        # tag check: (rax & 7) == TAG_PTR
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_ret0)

        # edx = [rax] (object type)
        a.movzx_r32_membase_disp('edx', 'rax', 0)
        a.cmp_r32_imm('edx', OBJ_STRING)
        a.jcc('e', l_ok)
        a.cmp_r32_imm('edx', OBJ_ARRAY)
        a.jcc('e', l_ok)
        a.cmp_r32_imm('edx', OBJ_ARRAY_IMM)
        a.jcc('e', l_ok)
        a.cmp_r32_imm('edx', OBJ_BYTES)
        a.jcc('e', l_ok)
        a.jmp(l_ret0)

        a.mark(l_ok)
        # edx = dword [rax+4] (len)
        a.mov_r32_membase_disp('edx', 'rax', 4)
        a.mov_r32_r32('eax', 'edx')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_INT)
        a.ret()

        a.mark(l_ret0)
        a.mov_rax_imm64(TAG_INT)  # enc_int(0)
        a.ret()

    def emit_builtin_input_function(self) -> None:
        """Emit fn_builtin_input(...):

        Calling convention:
        - Args are in RCX/RDX/R8/R9 like normal.
        - Additionally, R10D contains nargs (set by the indirect-call dispatcher).

        For now we accept 0 or 1 args and ignore the prompt argument.
        """
        a = self.asm
        a.mark('fn_builtin_input')
        lid = self.new_label_id()
        l_call = f"bi_call_{lid}"
        l_ret_void = f"bi_ret_void_{lid}"

        a.cmp_r32_imm('r10d', 0)
        a.jcc('e', l_call)
        a.cmp_r32_imm('r10d', 1)
        a.jcc('e', l_call)
        a.jmp(l_ret_void)

        a.mark(l_call)
        a.call('fn_input')
        a.ret()

        a.mark(l_ret_void)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_builtin_gc_collect_async_function(self) -> None:
        """First-class async request, or exactly one default-mode collection."""
        a = self.asm
        a.mark('fn_builtin_gc_collect_async')
        a.sub_rsp_imm8(0x28)
        collector = 'fn_gc_concurrent_request' if self.heap_config.get('gc_concurrent') else 'fn_gc_collect'
        self.emit_gc_release_handoffs()
        a.call(collector)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_builtin_gc_frame_step_function(self) -> None:
        """Grant the Windows concurrent worker a soft microsecond budget for this frame."""
        a = self.asm
        a.mark('fn_builtin_gc_frame_step')
        if not self.heap_config.get('gc_concurrent') or not self.heap_config.get('gc_frame_requested'):
            a.mov_rax_imm64(enc_bool(False))
            a.ret()
            return
        self.ensure_concurrent_gc_data()
        if 'QueryPerformanceFrequency' not in self.imports[KERNEL32]:
            self.imports[KERNEL32].append('QueryPerformanceFrequency')
        a.cmp_r32_imm('r10d', 1)
        a.jcc('ne', 'gc_frame_step_invalid')
        a.mov_r64_r64('rax', 'rcx')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_INT)
        a.jcc('ne', 'gc_frame_step_invalid')
        a.sar_r64_imm8('rcx', 3)
        a.cmp_r64_imm('rcx', 0)
        a.jcc('l', 'gc_frame_step_invalid')
        # Win64 shadow space plus budget, QPC and frequency locals.
        a.sub_rsp_imm8(0x38)
        a.test_r64_r64('rcx', 'rcx')
        a.jcc('e', 'gc_frame_step_disable')
        a.cmp_r64_imm('rcx', 1000000)
        a.jcc('be', 'gc_frame_step_clamped')
        a.mov_rcx_imm32(1000000)
        a.mark('gc_frame_step_clamped')
        a.mov_membase_disp_r64('rsp', 0x30, 'rcx')
        a.lea_r64_membase_disp('rcx', 'rsp', 0x20)
        a.mov_rax_rip_qword('iat_QueryPerformanceCounter')
        a.call_rax()
        a.lea_r64_membase_disp('rcx', 'rsp', 0x28)
        a.mov_rax_rip_qword('iat_QueryPerformanceFrequency')
        a.call_rax()
        a.mov_r64_membase_disp('rax', 'rsp', 0x30)
        a.mov_r64_membase_disp('rdx', 'rsp', 0x28)
        a.imul_r64_r64('rax', 'rdx')
        a.xor_r32_r32('edx', 'edx')
        a.mov_rcx_imm32(1000000)
        a.div_r64('rcx')
        a.mov_r64_membase_disp('rdx', 'rsp', 0x20)
        a.add_r64_r64('rax', 'rdx')
        a.mov_rip_qword_rax('gc_frame_deadline')
        a.mov_rax_imm64(1)
        a.mov_rip_qword_rax('gc_frame_mode')
        a.jmp('gc_frame_step_signal')
        a.mark('gc_frame_step_disable')
        a.xor_r32_r32('eax', 'eax')
        a.mov_rip_qword_rax('gc_frame_mode')
        a.mark('gc_frame_step_signal')
        a.mov_rax_rip_qword('gc_frame_go')
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', 'gc_frame_step_done')
        a.mov_r64_r64('rcx', 'rax')
        a.mov_rax_rip_qword('iat_SetEvent')
        a.call_rax()
        a.mark('gc_frame_step_done')
        a.add_rsp_imm8(0x38)
        a.mov_rax_imm64(enc_bool(True))
        a.ret()
        a.mark('gc_frame_step_invalid')
        a.mov_rax_imm64(enc_bool(False))
        a.ret()

    def emit_builtin_gc_collect_function(self) -> None:
        """Emit fn_builtin_gc_collect():

        Calls the GC and returns VOID.
        """
        a = self.asm
        a.mark('fn_builtin_gc_collect')
        # A first-class builtin is a real callee: reserve Win64 shadow space
        # and align RSP before entering the collector and its OS callbacks.
        a.sub_rsp_imm8(0x28)
        self.emit_gc_release_handoffs()
        a.call('fn_gc_collect')
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_builtin_copyBytes_function(self) -> None:
        """Emit fn_builtin_copyBytes(dst, dstOff, src, srcOff, len).

        Calling convention:
        - RCX/RDX/R8/R9 = first four tagged MiniLang args
        - [rsp+0x28]    = 5th tagged MiniLang arg
        - R10D          = nargs

        Returns VOID and treats invalid arguments as a no-op.
        """
        a = self.asm
        a.mark('fn_builtin_copyBytes')
        lid = self.new_label_id()
        l_ret_void = f"bcopy_ret_void_{lid}"
        l_len_dst = f"bcopy_len_dst_{lid}"
        l_len_src = f"bcopy_len_src_{lid}"

        a.cmp_r32_imm('r10d', 5)
        a.jcc('ne', l_ret_void)

        a.mov_r64_r64('r11', 'rcx')  # dst object
        a.mov_r64_r64('r10', 'r8')   # src object
        a.mov_r64_r64('r8', 'r9')    # srcOff tagged

        # dst must be OBJ_BYTES
        a.mov_r64_r64('rax', 'r11')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_ret_void)

        # dstOff -> r9d
        a.mov_r64_r64('rax', 'rdx')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r9d', 'eax')

        # src must be OBJ_BYTES
        a.mov_r64_r64('rax', 'r10')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.mov_r32_membase_disp('eax', 'r10', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_ret_void)

        # srcOff -> r8d
        a.mov_r64_r64('rax', 'r8')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r8d', 'eax')

        # len -> edx
        a.mov_r64_membase_disp('rax', 'rsp', 0x28)
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('edx', 'eax')

        # Clamp length to available tail room in both buffers.
        a.mov_r32_membase_disp('eax', 'r11', 4)
        a.cmp_r32_r32('r9d', 'eax')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('eax', 'r9d')

        a.mov_r32_membase_disp('ecx', 'r10', 4)
        a.cmp_r32_r32('r8d', 'ecx')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('ecx', 'r8d')

        a.cmp_r32_r32('edx', 'eax')
        a.jcc('le', l_len_dst)
        a.mov_r32_r32('edx', 'eax')
        a.mark(l_len_dst)
        a.cmp_r32_r32('edx', 'ecx')
        a.jcc('le', l_len_src)
        a.mov_r32_r32('edx', 'ecx')
        a.mark(l_len_src)
        a.test_r32_r32('edx', 'edx')
        a.jcc('le', l_ret_void)

        a.mov_membase_disp_r32('rsp', 0x20, 'edx')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.add_r64_r64('rcx', 'r9')
        a.lea_r64_membase_disp('rdx', 'r10', 8)
        a.add_r64_r64('rdx', 'r8')
        a.mov_r32_membase_disp('r8d', 'rsp', 0x20)
        a.call('fn_move_bytes')

        a.mark(l_ret_void)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_typed_array_element_function(self) -> None:
        """Check R10 against the contract byte in EDX, preserving store inputs."""
        a = self.asm
        a.mark('fn_typed_array_element')
        lid = self.new_label_id()
        hit, miss = f"tarray_element_ok_{lid}", f"tarray_element_bad_{lid}"
        other, flt, boolean, pointer, byte = (
            f"tarray_element_{name}_{lid}" for name in ('other', 'float', 'bool', 'ptr', 'bytes'))
        a.mov_r32_r32('r8d', 'edx')
        a.shr_r32_imm8('r8d', 8)
        a.cmp_r32_imm('r8d', 128)
        a.jcc('b', other)
        a.cmp_r64_imm('r10', enc_void())
        a.jcc('e', hit)
        a.and_r32_imm('r8d', 127)
        a.mark(other)
        a.mov_r32_r32('r9d', 'r10d')
        a.and_r32_imm('r9d', 7)
        a.cmp_r32_imm('r8d', 1)
        a.jcc('ne', flt)
        a.cmp_r32_imm('r9d', TAG_INT)
        a.jcc('e', hit)
        a.jmp(miss)
        a.mark(flt)
        a.cmp_r32_imm('r8d', 2)
        a.jcc('ne', boolean)
        a.cmp_r32_imm('r9d', TAG_FLOAT)
        a.jcc('e', hit)
        a.jmp(pointer)
        a.mark(boolean)
        a.cmp_r32_imm('r8d', 3)
        a.jcc('ne', pointer)
        a.cmp_r32_imm('r9d', TAG_BOOL)
        a.jcc('e', hit)
        a.jmp(miss)
        a.mark(pointer)
        a.cmp_r32_imm('r9d', TAG_PTR)
        a.jcc('ne', miss)
        a.test_r64_r64('r10', 'r10')
        a.jcc('e', miss)
        a.movzx_r32_membase_disp('eax', 'r10', 0)
        a.cmp_r32_imm('r8d', 2)
        a.jcc('ne', byte)
        a.cmp_r32_imm('eax', OBJ_FLOAT)
        a.jcc('e', hit)
        a.jmp(miss)
        a.mark(byte)
        a.cmp_r32_imm('r8d', 4)
        a.jcc('ne', f"tarray_element_bytes_only_{lid}")
        a.cmp_r32_imm('eax', OBJ_STRING)
        a.jcc('e', hit)
        a.jmp(miss)
        a.mark(f"tarray_element_bytes_only_{lid}")
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('e', hit)
        a.mark(miss)
        a.xor_r32_r32('eax', 'eax')
        a.ret()
        a.mark(hit)
        a.mov_r32_imm32('eax', 1)
        a.ret()

    def emit_builtin_copyArray_function(self) -> None:
        """Emit copyArray(dst, dstOff, src, srcOff, len).

        The operation performs a shallow native copy of tagged array cells.
        Invalid arguments are a no-op and the length is clipped to both array
        tails, matching the defensive contract of ``copyBytes``.
        """
        a = self.asm
        a.mark('fn_builtin_copyArray')
        lid = self.new_label_id()
        l_ret_void = f"acopy_ret_void_{lid}"
        l_len_dst = f"acopy_len_dst_{lid}"
        l_len_src = f"acopy_len_src_{lid}"
        l_dst_type_ok = f"acopy_dst_type_ok_{lid}"
        l_src_type_ok = f"acopy_src_type_ok_{lid}"

        a.cmp_r32_imm('r10d', 5)
        a.jcc('ne', l_ret_void)

        a.mov_r64_r64('r11', 'rcx')  # dst object
        a.mov_r64_r64('r10', 'r8')   # src object
        a.mov_r64_r64('r8', 'r9')    # srcOff tagged

        # Promote an immediate-only destination just like indexed assignment;
        # copied cells may contain managed references that the GC must scan.
        a.mov_r64_r64('rax', 'r11')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.movzx_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_ARRAY)
        a.jcc('e', l_dst_type_ok)
        a.cmp_r32_imm('eax', OBJ_ARRAY_IMM)
        a.jcc('ne', l_ret_void)
        # A typed immediate destination must keep its contract and its scan
        # policy. The source contract is checked before copying any cells.
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_ARRAY_IMM)
        a.jcc('ne', l_dst_type_ok)
        a.mov_membase_disp_imm32('r11', 0, OBJ_ARRAY, qword=False)
        a.mark(l_dst_type_ok)

        # dstOff -> r9d
        a.mov_r64_r64('rax', 'rdx')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r9d', 'eax')

        # src may also be an immutable literal array because it is read-only.
        a.mov_r64_r64('rax', 'r10')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.movzx_r32_membase_disp('eax', 'r10', 0)
        a.cmp_r32_imm('eax', OBJ_ARRAY)
        a.jcc('e', l_src_type_ok)
        a.cmp_r32_imm('eax', OBJ_ARRAY_IMM)
        a.jcc('ne', l_ret_void)
        a.mark(l_src_type_ok)
        l_compatible = f"acopy_contract_ok_{lid}"
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', 255)
        a.jcc('be', l_compatible)
        a.mov_r32_membase_disp('ecx', 'r10', 0)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ne', l_ret_void)
        a.mark(l_compatible)

        # srcOff -> r8d
        a.mov_r64_r64('rax', 'r8')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r8d', 'eax')

        # len -> edx
        a.mov_r64_membase_disp('rax', 'rsp', 0x28)
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('edx', 'eax')

        # Clamp length to available tail room in both arrays.
        a.mov_r32_membase_disp('eax', 'r11', 4)
        a.cmp_r32_r32('r9d', 'eax')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('eax', 'r9d')

        a.mov_r32_membase_disp('ecx', 'r10', 4)
        a.cmp_r32_r32('r8d', 'ecx')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('ecx', 'r8d')

        a.cmp_r32_r32('edx', 'eax')
        a.jcc('le', l_len_dst)
        a.mov_r32_r32('edx', 'eax')
        a.mark(l_len_dst)
        a.cmp_r32_r32('edx', 'ecx')
        a.jcc('le', l_len_src)
        a.mov_r32_r32('edx', 'ecx')
        a.mark(l_len_src)
        a.test_r32_r32('edx', 'edx')
        a.jcc('le', l_ret_void)

        # Array payloads start at +8 and contain eight-byte tagged values.
        a.mov_membase_disp_r32('rsp', 0x20, 'edx')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.shl_r64_imm8('r9', 3)
        a.add_r64_r64('rcx', 'r9')
        a.lea_r64_membase_disp('rdx', 'r10', 8)
        a.shl_r64_imm8('r8', 3)
        a.add_r64_r64('rdx', 'r8')
        a.mov_r32_membase_disp('r8d', 'rsp', 0x20)
        a.shl_r64_imm8('r8', 3)
        self.emit_gc_write_barrier_range()
        a.call('fn_move_bytes')

        a.mark(l_ret_void)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_builtin_copyStringBytes_function(self) -> None:
        """Emit fn_builtin_copyStringBytes(dst, dstOff, srcString, srcOff, len).

        Calling convention:
        - RCX/RDX/R8/R9 = first four tagged MiniLang args
        - [rsp+0x28]    = 5th tagged MiniLang arg
        - R10D          = nargs

        Returns VOID and treats invalid arguments as a no-op.
        """
        a = self.asm
        a.mark('fn_builtin_copyStringBytes')
        lid = self.new_label_id()
        l_ret_void = f"bcopys_ret_void_{lid}"
        l_len_dst = f"bcopys_len_dst_{lid}"
        l_len_src = f"bcopys_len_src_{lid}"

        a.cmp_r32_imm('r10d', 5)
        a.jcc('ne', l_ret_void)

        a.mov_r64_r64('r11', 'rcx')  # dst bytes object
        a.mov_r64_r64('r10', 'r8')   # src string object
        a.mov_r64_r64('r8', 'r9')    # srcOff tagged

        # dst must be OBJ_BYTES
        a.mov_r64_r64('rax', 'r11')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_ret_void)

        # dstOff -> r9d
        a.mov_r64_r64('rax', 'rdx')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r9d', 'eax')

        # src must be OBJ_STRING
        a.mov_r64_r64('rax', 'r10')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.mov_r32_membase_disp('eax', 'r10', 0)
        a.cmp_r32_imm('eax', OBJ_STRING)
        a.jcc('ne', l_ret_void)

        # srcOff -> r8d
        a.mov_r64_r64('rax', 'r8')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r8d', 'eax')

        # len -> edx
        a.mov_r64_membase_disp('rax', 'rsp', 0x28)
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('edx', 'eax')

        # Clamp length to available tail room in both buffers.
        a.mov_r32_membase_disp('eax', 'r11', 4)
        a.cmp_r32_r32('r9d', 'eax')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('eax', 'r9d')

        a.mov_r32_membase_disp('ecx', 'r10', 4)
        a.cmp_r32_r32('r8d', 'ecx')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('ecx', 'r8d')

        a.cmp_r32_r32('edx', 'eax')
        a.jcc('le', l_len_dst)
        a.mov_r32_r32('edx', 'eax')
        a.mark(l_len_dst)
        a.cmp_r32_r32('edx', 'ecx')
        a.jcc('le', l_len_src)
        a.mov_r32_r32('edx', 'ecx')
        a.mark(l_len_src)
        a.test_r32_r32('edx', 'edx')
        a.jcc('le', l_ret_void)

        a.mov_membase_disp_r32('rsp', 0x20, 'edx')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.add_r64_r64('rcx', 'r9')
        a.lea_r64_membase_disp('rdx', 'r10', 8)
        a.add_r64_r64('rdx', 'r8')
        a.mov_r32_membase_disp('r8d', 'rsp', 0x20)
        a.call('fn_copy_bytes')

        a.mark(l_ret_void)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_builtin_fillBytes_function(self) -> None:
        """Emit fn_builtin_fillBytes(dst, off, len, fill).

        Calling convention:
        - RCX/RDX/R8/R9 = tagged MiniLang args
        - R10D          = nargs

        Returns VOID and treats invalid arguments as a no-op.
        """
        a = self.asm
        a.mark('fn_builtin_fillBytes')
        lid = self.new_label_id()
        l_ret_void = f"bfill_ret_void_{lid}"
        l_len_ok = f"bfill_len_ok_{lid}"

        a.cmp_r32_imm('r10d', 4)
        a.jcc('ne', l_ret_void)

        a.mov_r64_r64('r11', 'rcx')  # dst object
        a.mov_r64_r64('r10', 'r9')   # fill tagged

        # dst must be OBJ_BYTES
        a.mov_r64_r64('rax', 'r11')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_PTR)
        a.jcc('ne', l_ret_void)
        a.mov_r32_membase_disp('eax', 'r11', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_ret_void)

        # off -> r9d
        a.mov_r64_r64('rax', 'rdx')
        a.mov_r64_r64('r9', 'rax')
        a.and_r64_imm('r9', 7)
        a.cmp_r64_imm('r9', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r9d', 'eax')

        # len -> edx
        a.mov_r64_r64('rax', 'r8')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('edx', 'eax')

        # fill -> r8d
        a.mov_r64_r64('rax', 'r10')
        a.mov_r64_r64('rcx', 'rax')
        a.and_r64_imm('rcx', 7)
        a.cmp_r64_imm('rcx', TAG_INT)
        a.jcc('ne', l_ret_void)
        a.sar_r64_imm8('rax', 3)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_ret_void)
        a.cmp_r64_imm('rax', 255)
        a.jcc('g', l_ret_void)
        a.mov_r32_r32('r8d', 'eax')

        # Clamp len to destination tail room and dispatch.
        a.mov_r32_membase_disp('eax', 'r11', 4)
        a.cmp_r32_r32('r9d', 'eax')
        a.jcc('ge', l_ret_void)
        a.sub_r32_r32('eax', 'r9d')
        a.cmp_r32_r32('edx', 'eax')
        a.jcc('le', l_len_ok)
        a.mov_r32_r32('edx', 'eax')
        a.mark(l_len_ok)
        a.test_r32_r32('edx', 'edx')
        a.jcc('le', l_ret_void)

        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.add_r64_r64('rcx', 'r9')
        a.call('fn_fill_bytes')

        a.mark(l_ret_void)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def emit_builtin_gc_set_limit_function(self) -> None:
        """Emit fn_builtin_gc_set_limit(limit_bytes):

        - Accepts exactly 1 argument (R10D = nargs).
        - Argument must be an int (TAG_INT). Non-int disables periodic GC.
        - If limit_bytes <= 0: disables periodic GC by setting a very large limit.

        Side effects:
        - Updates gc_bytes_limit and gc_young_bytes_limit
        - Resets gc_bytes_since and gc_young_bytes_since to 0
        - Returns VOID
        """
        # The limit applies to the next allocation.  Retiring the caller's
        # prepaid TLAB below prevents already-reserved bytes from postponing a
        # deliberately tiny test/application limit until the next refill.
        self.used_helpers.add('fn_alloc')
        a = self.asm
        a.mark('fn_builtin_gc_set_limit')
        lid = self.new_label_id()
        l_call = f"bgsl_call_{lid}"
        l_ret_void = f"bgsl_ret_void_{lid}"
        l_disable = f"bgsl_disable_{lid}"
        l_done = f"bgsl_done_{lid}"
        l_not_int = f"bgsl_not_int_{lid}"

        # Require exactly 1 arg
        a.cmp_r32_imm('r10d', 1)
        a.jcc('e', l_call)
        a.jmp(l_ret_void)

        a.mark(l_call)

        # Check tag == TAG_INT
        a.mov_r64_r64('rax', 'rcx')
        a.mov_r64_r64('rdx', 'rax')
        a.and_r64_imm('rdx', 7)
        a.cmp_r64_imm('rdx', TAG_INT)
        a.jcc('ne', l_not_int)

        # decode: sar rax,3
        a.sar_rax_imm8(3)

        # if rax <= 0 -> disable
        a.cmp_r64_imm('rax', 0)
        a.jcc('le', l_disable)

        # gc_bytes_limit / gc_young_bytes_limit = rax
        a.mov_rip_qword_rax('gc_bytes_limit')
        a.mov_rip_qword_rax('gc_young_bytes_limit')
        # gc_bytes_since / gc_young_bytes_since = 0
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax('gc_bytes_since')
        a.mov_rip_qword_rax('gc_young_bytes_since')
        a.jmp(l_done)

        a.mark(l_not_int)
        # fallthrough to disable
        a.jmp(l_disable)

        a.mark(l_disable)
        # gc_bytes_limit / gc_young_bytes_limit = very large (effectively disables periodic GC)
        a.mov_rax_imm64(0x7FFFFFFFFFFFFFFF)
        a.mov_rip_qword_rax('gc_bytes_limit')
        a.mov_rip_qword_rax('gc_young_bytes_limit')
        # gc_bytes_since / gc_young_bytes_since = 0
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax('gc_bytes_since')
        a.mov_rip_qword_rax('gc_young_bytes_since')

        a.mark(l_done)
        a.mov_rax_imm64(0)
        a.mov_rip_qword_rax("gc_adaptive")
        a.sub_rsp_imm8(0x28)
        a.call('tlab_retire_internal')
        a.add_rsp_imm8(0x28)
        a.mov_rax_imm64(enc_void())
        a.ret()

        a.mark(l_ret_void)
        a.mov_rax_imm64(enc_void())
        a.ret()

    def _emit_build_args_linux(self) -> None:
        """Build ``main(args)`` directly from the UTF-8 argv supplied by ELF startup."""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_build_args')
        # Locals: array, count, index, argv, source, string and byte length.
        a.sub_rsp_imm32(0x88)
        a.mov_membase_disp_r64('rsp', 0x78, 'rsi')
        a.mov_membase_disp_r64('rsp', 0x80, 'rdi')
        lid = self.new_label_id()
        l_zero = f'linux_args_zero_{lid}'
        l_alloc = f'linux_args_alloc_{lid}'
        l_loop = f'linux_args_loop_{lid}'
        l_done = f'linux_args_done_{lid}'

        a.mov_eax_rip_dword('ml_argc')
        a.cmp_r32_imm('eax', 1)
        a.jcc('le', l_zero)
        a.dec_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x48, 'eax')
        a.jmp(l_alloc)
        a.mark(l_zero)
        a.xor_r32_r32('eax', 'eax')
        a.mov_membase_disp_r32('rsp', 0x48, 'eax')

        a.mark(l_alloc)
        a.mov_rax_rip_qword('ml_argvw')
        a.mov_membase_disp_r64('rsp', 0x50, 'rax')
        a.mov_membase_disp_imm32('rsp', 0x4C, 0, qword=False)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x48)
        a.shl_r32_imm8('ecx', 3)
        a.add_r32_imm('ecx', 8)
        a.call('fn_alloc')
        a.mov_r11_rax()
        a.mov_membase_disp_imm32('r11', 0, OBJ_ARRAY, qword=False)
        a.mov_r32_membase_disp('eax', 'rsp', 0x48)
        a.mov_membase_disp_r32('r11', 4, 'eax')
        a.mov_membase_disp_r64('rsp', 0x40, 'r11')
        a.mov_rip_qword_r11('gc_tmp0')

        a.mark(l_loop)
        a.mov_r32_membase_disp('eax', 'rsp', 0x4C)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x48)
        a.cmp_r32_r32('eax', 'ecx')
        a.jcc('ge', l_done)
        a.mov_r32_r32('edx', 'eax')
        a.inc_r32('edx')
        a.shl_r64_imm8('rdx', 3)
        a.mov_r64_membase_disp('rax', 'rsp', 0x50)
        a.add_r64_r64('rax', 'rdx')
        a.mov_r64_membase_disp('rcx', 'rax', 0)
        a.mov_membase_disp_r64('rsp', 0x58, 'rcx')
        a.call('fn_strlen')
        a.mov_membase_disp_r32('rsp', 0x60, 'edx')

        a.mov_r32_r32('ecx', 'edx')
        a.add_r32_imm('ecx', 9)
        a.call('fn_alloc')
        a.mov_membase_disp_r64('rsp', 0x68, 'rax')
        a.mov_membase_disp_imm32('rax', 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp('ecx', 'rsp', 0x60)
        a.mov_membase_disp_r32('rax', 4, 'ecx')
        a.mov_r64_membase_disp('rsi', 'rsp', 0x58)
        a.lea_r64_membase_disp('rdi', 'rax', 8)
        a.rep_movsb()
        a.mov_membase_disp_imm8('rdi', 0, 0)

        a.mov_r64_membase_disp('r10', 'rsp', 0x40)
        a.mov_r32_membase_disp('edx', 'rsp', 0x4C)
        a.mov_r64_membase_disp('r11', 'rsp', 0x68)
        a.mov_mem_bis_r64('r10', 'rdx', 8, 8, 'r11')
        a.mov_r32_membase_disp('eax', 'rsp', 0x4C)
        a.inc_r32('eax')
        a.mov_membase_disp_r32('rsp', 0x4C, 'eax')
        a.jmp(l_loop)

        a.mark(l_done)
        a.xor_r32_r32('eax', 'eax')
        a.mov_rip_dword_eax('ml_argc')
        a.xor_r64_r64('rax', 'rax')
        a.mov_rip_qword_rax('ml_argvw')
        a.mov_r64_membase_disp('rax', 'rsp', 0x40)
        a.mov_r64_membase_disp('rsi', 'rsp', 0x78)
        a.mov_r64_membase_disp('rdi', 'rsp', 0x80)
        a.add_rsp_imm32(0x88)
        a.ret()


    def emit_callStats_function(self) -> None:
        """Internal helper for call profiling: callStats() -> array<callStat>.

        Only meaningful when compiling with --profile-calls / call_profile=True.
        When disabled, this helper returns void (callStats() should not be reachable).
        """
        a = self.asm

        a.mark('fn_callStats')

        if not bool(getattr(self, 'call_profile', False)):
            a.mov_rax_imm64(enc_void())
            a.ret()
            return

        n = int(getattr(self, '_callprof_n', 0) or 0)
        name_labels = list(getattr(self, '_callprof_name_labels', []) or [])

        # Win64 ABI: 32B shadow space + 8B local (keep 16B alignment for calls)
        a.sub_rsp_imm8(0x28)

        # Allocate OBJ_ARRAY: size = 8 + n*8
        a.mov_r32_imm32('ecx', n)
        a.shl_r32_imm8('ecx', 3)
        a.add_r32_imm('ecx', 8)
        a.call('fn_alloc')

        a.mov_r11_rax()

        # header: [base]=OBJ_ARRAY, [base+4]=n
        a.mov_membase_disp_imm32('r11', 0, OBJ_ARRAY, qword=False)
        a.mov_membase_disp_imm32('r11', 4, n, qword=False)

        # Save array pointer to local slot and root it across allocations.
        a.mov_membase_disp_r64('rsp', 0x20, 'r11')
        a.mov_rip_qword_r11('gc_tmp0')

        # Build entries (unrolled; n is compile-time known in the compiler output).
        for i in range(n):
            # Allocate callStat struct (8-byte header + 2 fields): size = 24
            a.mov_rcx_imm32(24)
            a.call('fn_alloc')
            a.mov_r64_r64('r10', 'rax')  # r10 = struct

            # header: type / struct_id
            a.mov_membase_disp_imm32('r10', 0, OBJ_STRUCT, qword=False)
            a.mov_membase_disp_imm32('r10', 4, CALLSTAT_STRUCT_ID, qword=False)

            # field0: name (boxed string constant in .rdata)
            if i < len(name_labels) and name_labels[i]:
                a.lea_rax_rip(str(name_labels[i]))
                a.mov_membase_disp_r64('r10', 8, 'rax')
            else:
                a.mov_membase_disp_imm32('r10', 8, enc_void(), qword=True)

            # field1: calls (load u64 counter, tag as int)
            a.lea_r11_rip('callprof_counts')
            a.mov_r64_membase_disp('rax', 'r11', i * 8)
            a.shl_r64_imm8('rax', 3)
            a.or_rax_imm8(TAG_INT)
            a.mov_membase_disp_r64('r10', 16, 'rax')

            # store struct into array element slot
            a.mov_r64_membase_disp('r11', 'rsp', 0x20)  # arr ptr
            a.mov_membase_disp_r64('r11', 8 + i * 8, 'r10')

        # Unroot temp
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax('gc_tmp0')

        # Return array pointer
        a.mov_r64_membase_disp('rax', 'rsp', 0x20)

        a.add_rsp_imm8(0x28)
        a.ret()
