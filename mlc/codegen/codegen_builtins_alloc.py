"""
Allocation-using language builtins (runtime helpers).

This mixin contains builtins that are part of the MiniLang runtime surface but
*perform heap allocation* (or otherwise strongly couple to heap objects).

Moved out of codegen_memory.py:
- heap init / allocator
- GC globals + root-frame wiring
- GC collect

Builtins in this module:
- input()
- box_float()
- value_to_string()
- add_string()
- add_array()
"""

from __future__ import annotations

from ..constants import (OBJ_STRING, OBJ_ARRAY, OBJ_ARRAY_IMM, OBJ_BYTES, OBJ_FLOAT, OBJ_STRUCTTYPE, OBJ_STRUCT, ERROR_STRUCT_ID,
                         TAG_PTR, TAG_INT, TAG_BOOL, TAG_VOID, TAG_ENUM, TAG_FLOAT,
                         ERR_STRINGIFY_UNSUPPORTED, )
from ..tools import enc_void, enc_int, enc_bool

# I/O buffers
INPUT_READ_MAX = 4095  # ReadFile max bytes (keeps NUL space)


class CodegenBuiltinsAlloc:
    """Mixin that emits allocation-using runtime builtins.

    Each `emit_*` method registers (or overwrites) a helper function in the
    generated assembly, typically allocating MiniLang heap objects such as
    strings, arrays, bytes, or boxed floats.
    """

    def emit_input_function(self) -> None:
        """
        Emit builtin fn_input() -> string.

        Reads a single line from STDIN via ReadFile into a static buffer, strips CR/LF,
        allocates a new OBJ_STRING and copies the bytes.

        Correctness requirements:
        - Stack alignment must satisfy Windows x64 ABI (16-byte at CALL, plus 32-byte shadow space).
        - INPUT_READ_MAX must leave room for NUL termination.

Returns:
    Emits or overwrites the `fn_input` helper.
"""
        a = self.asm
        a.mark('fn_input')

        # GUI / windows-subsystem executables should not try to read from an
        # inherited console. Return an empty string instead.
        if getattr(self, 'is_windows_subsystem', False):
            a.lea_rax_rip('obj_empty_string')
            a.ret()
            return

        # Windows x64 ABI:
        # - stack must be 16-byte aligned at each CALL instruction
        # - caller must reserve 32 bytes of "shadow space" for callees
        #
        # fn_input is itself a *callee* (called from MiniLang code),
        # so at entry RSP is typically 8 mod 16. We fix alignment and
        # reserve shadow space for the WinAPI calls inside this helper.
        # Keep a handle and byte count above the WinAPI shadow space. Reading a
        # byte at a time is deliberate: ReadFile on a redirected pipe may return
        # several logical lines at once, and the old implementation discarded
        # everything after the first newline. Interactive SQL shells then lost
        # queued commands and spun forever after the pipe reached EOF.
        a.sub_rsp_imm8(0x38)

        # GetStdHandle(STD_INPUT_HANDLE=-10)
        a.mov_rcx_imm32(0xFFFFFFF6)
        a.mov_rax_rip_qword('iat_GetStdHandle')
        a.call_rax()
        a.mov_membase_disp_r64('rsp', 0x28, 'rax')
        a.xor_r32_r32('eax', 'eax')
        a.mov_membase_disp_r32('rsp', 0x30, 'eax')

        lid = self.new_label_id()
        l_read_top = f"in_read_top_{lid}"
        l_read_ok = f"in_read_ok_{lid}"
        l_eof = f"in_eof_{lid}"
        l_finish = f"in_finish_{lid}"
        l_increment = f"in_increment_{lid}"
        l_return_empty = f"in_return_empty_{lid}"

        a.mark(l_read_top)
        a.mov_r32_membase_disp('eax', 'rsp', 0x30)
        a.cmp_r32_imm('eax', INPUT_READ_MAX)
        a.jcc('ge', l_finish)

        # ReadFile(handle, inbuf + length, 1, &bytesRead, NULL)
        a.mov_r64_membase_disp('rcx', 'rsp', 0x28)
        a.lea_rax_rip('inbuf')
        a.mov_r32_membase_disp('r8d', 'rsp', 0x30)
        a.add_r64_r64('rax', 'r8')
        a.mov_r64_r64('rdx', 'rax')
        a.mov_r8d_imm32(1)
        a.lea_r9_rip('bytesRead')
        a.mov_qword_ptr_rsp20_rax_zero()
        a.mov_rax_rip_qword('iat_ReadFile')
        a.call_rax()
        a.test_r32_r32("eax", "eax")  # test eax,eax
        a.jcc('ne', l_read_ok)
        a.jmp(l_eof)
        a.mark(l_read_ok)
        a.mov_eax_rip_dword('bytesRead')
        a.cmp_r32_imm('eax', 0)
        a.jcc('e', l_eof)

        # LF terminates the logical line. CR is consumed but not retained, so a
        # Windows CRLF pair produces exactly one input result.
        a.lea_rax_rip('inbuf')
        a.mov_r32_membase_disp('ecx', 'rsp', 0x30)
        a.add_r64_r64('rax', 'rcx')
        a.movzx_r32_membase_disp('eax', 'rax', 0)
        a.cmp_r32_imm('eax', 10)
        a.jcc('e', l_finish)
        a.cmp_r32_imm('eax', 13)
        a.jcc('ne', l_increment)
        a.jmp(l_read_top)

        a.mark(l_increment)
        a.mov_r32_membase_disp('eax', 'rsp', 0x30)
        a.add_r32_imm('eax', 1)
        a.mov_membase_disp_r32('rsp', 0x30, 'eax')
        a.jmp(l_read_top)

        # EOF is distinct from a user-entered blank line. MiniLang callers can
        # detect it with typeof(value) != "string" and terminate cleanly.
        a.mark(l_eof)
        a.mov_r32_membase_disp('eax', 'rsp', 0x30)
        a.cmp_r32_imm('eax', 0)
        a.jcc('ne', l_finish)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x38)
        a.ret()

        a.mark(l_finish)
        a.mov_r32_membase_disp('r9d', 'rsp', 0x30)

        # Empty input/result -> shared immutable empty string.
        l_nonempty = f"in_nonempty_{lid}"
        a.cmp_r32_imm("r9d", 0)
        a.jcc('ne', l_nonempty)
        a.mark(l_return_empty)
        a.lea_rax_rip('obj_empty_string')
        a.add_rsp_imm8(0x38)
        a.ret()
        a.mark(l_nonempty)

        # allocate size = 8 + len + 1 = len + 9
        # R9 is volatile under the Windows x64 ABI and fn_alloc is free to
        # overwrite it. Preserve the effective input length in the caller's
        # local slot above the 32-byte shadow space before making the call.
        # Reusing a clobbered R9D here previously assigned multi-gigabyte
        # lengths to short interactive input strings and exhausted the heap on
        # the first subsequent concatenation.
        a.mov_membase_disp_r32('rsp', 0x20, 'r9d')
        a.mov_r32_r32("ecx", "r9d")  # mov ecx,r9d
        a.add_r32_imm("ecx", 9)  # add ecx,9
        a.call('fn_alloc')
        a.mov_r32_membase_disp('r9d', 'rsp', 0x20)

        # r11 = base
        a.mov_r11_rax()

        # header: [base]=OBJ_STRING, [base+4]=len
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)  # mov dword [r11],OBJ_STRING
        a.mov_membase_disp_r32("r11", 4, "r9d")  # mov [r11+4], r9d

        a.mov_membase_disp_r64('rsp', 0x20, 'r11')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.lea_rdx_rip('inbuf')
        a.mov_r32_r32('r8d', 'r9d')
        a.call('fn_copy_bytes')
        a.mov_r64_membase_disp('r11', 'rsp', 0x20)
        a.mov_r32_membase_disp('r9d', 'r11', 4)

        # write NUL terminator at [base+8+len]
        a.mov_rax_r11()
        a.add_r64_r64("rax", "r9")  # add rax,r9
        a.add_rax_imm8(8)
        a.mov_membase_disp_imm8("rax", 0, 0)  # mov byte [rax],0

        # return base
        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_decode_function(self) -> None:
        """Emit builtin fn_decode(bytes) -> string.

        Semantics (native backend):
        - If RCX is a bytes object, allocate a new OBJ_STRING of the same length and
          copy the raw bytes (plus NUL terminator).
        - On unsupported input, return VOID (native backend has no exceptions).

        ABI:
          RCX = value
          RAX = OBJ_STRING* (TAG_PTR) or VOID

Returns:
    Emits or overwrites the `fn_decode` helper.
"""
        a = self.asm
        a.mark('fn_decode')

        # Align stack + shadow space for the internal call (Windows x64 ABI)
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"dec_fail_{lid}"

        # rax = rcx
        a.mov_r64_r64('rax', 'rcx')

        # tag check: must be PTR
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_fail)

        # type check: must be OBJ_BYTES
        # IMPORTANT: do NOT clobber RDX here (it holds the 2nd argument: off Value).
        # Using EDX would zero-extend into RDX and destroy the argument.
        a.mov_r32_membase_disp('r11d', 'rax', 0)
        a.cmp_r32_imm('r11d', OBJ_BYTES)
        a.jcc('ne', l_fail)

        # save src ptr across fn_alloc (shadow space is [rsp..rsp+0x1F])
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')

        # len = dword [src+4]
        a.mov_r32_membase_disp('r9d', 'rax', 4)

        l_nonempty = f"dec_nonempty_{lid}"
        a.cmp_r32_imm('r9d', 0)
        a.jcc('ne', l_nonempty)
        a.lea_rax_rip('obj_empty_string')
        a.add_rsp_imm8(0x28)
        a.ret()
        a.mark(l_nonempty)

        # alloc size = len + 9
        a.mov_r32_r32('ecx', 'r9d')
        a.add_r32_imm('ecx', 9)
        a.call('fn_alloc')

        # dest base in r11
        a.mov_r11_rax()

        # reload src ptr + len (fn_alloc clobbers volatile regs)
        a.mov_r64_membase_disp('r10', 'rsp', 0x20)
        a.mov_r32_membase_disp('r9d', 'r10', 4)

        # header: [dest]=OBJ_STRING, [dest+4]=len
        a.mov_membase_disp_imm32('r11', 0, OBJ_STRING, qword=False)
        a.mov_membase_disp_r32('r11', 4, 'r9d')

        a.mov_membase_disp_r64('rsp', 0x20, 'r11')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.lea_r64_membase_disp('rdx', 'r10', 8)
        a.mov_r32_r32('r8d', 'r9d')
        a.call('fn_copy_bytes')
        a.mov_r64_membase_disp('r11', 'rsp', 0x20)
        a.mov_r32_membase_disp('r9d', 'r11', 4)

        # NUL terminator at [dest+8+len]
        a.mov_rax_r11()
        a.add_r64_r64('rax', 'r9')
        a.add_rax_imm8(8)
        a.mov_membase_disp_imm8('rax', 0, 0)

        # return dest
        a.mov_rax_r11()
        a.add_rsp_imm8(0x28)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_decodeZ_function(self) -> None:
        """Emit builtin fn_decodeZ(bytes) -> string.

        Like decode(bytes) but only copies up to the first NUL byte (0x00), or the
        end of the bytes object.

        ABI:
          RCX = bytes value
          RAX = OBJ_STRING* (TAG_PTR) or VOID

Returns:
    Emits or overwrites the `fn_decodeZ` helper.
"""
        a = self.asm
        a.mark('fn_decodeZ')

        # Align stack + shadow space for the internal call (Windows x64 ABI)
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"decZ_fail_{lid}"
        # rax = rcx
        a.mov_r64_r64('rax', 'rcx')

        # tag check: must be PTR
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_fail)

        # type check: must be OBJ_BYTES
        a.mov_r32_membase_disp('r11d', 'rax', 0)
        a.cmp_r32_imm('r11d', OBJ_BYTES)
        a.jcc('ne', l_fail)

        # save src ptr across fn_alloc
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')

        # maxlen = dword [src+4]
        a.mov_r32_membase_disp('edx', 'rax', 4)
        a.lea_r64_membase_disp('rcx', 'rax', 8)
        a.call('fn_scan_nul_bytes')
        a.mov_r32_r32('r9d', 'edx')

        l_nonempty2 = f"decZ_nonempty_{lid}"
        a.cmp_r32_imm('r9d', 0)
        a.jcc('ne', l_nonempty2)
        a.lea_rax_rip('obj_empty_string')
        a.add_rsp_imm8(0x28)
        a.ret()
        a.mark(l_nonempty2)

        # alloc size = len + 9
        a.mov_r32_r32('ecx', 'r9d')
        a.add_r32_imm('ecx', 9)
        a.call('fn_alloc')

        # dest base in r11
        a.mov_r11_rax()

        # reload src ptr + len (fn_alloc clobbers volatile regs)
        a.mov_r64_membase_disp('r10', 'rsp', 0x20)
        a.mov_r32_r32('r8d', 'r9d')  # keep len in r8d for later

        # header: [dest]=OBJ_STRING, [dest+4]=len
        a.mov_membase_disp_imm32('r11', 0, OBJ_STRING, qword=False)
        a.mov_membase_disp_r32('r11', 4, 'r9d')

        a.mov_membase_disp_r64('rsp', 0x20, 'r11')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.lea_r64_membase_disp('rdx', 'r10', 8)
        a.mov_r32_r32('r8d', 'r8d')
        a.call('fn_copy_bytes')
        a.mov_r64_membase_disp('r11', 'rsp', 0x20)
        a.mov_r32_membase_disp('r8d', 'r11', 4)

        # NUL terminator at [dest+8+len]
        a.mov_rax_r11()
        a.add_r64_r64('rax', 'r8')
        a.add_rax_imm8(8)
        a.mov_membase_disp_imm8('rax', 0, 0)

        # return dest
        a.mov_rax_r11()
        a.add_rsp_imm8(0x28)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_decode16Z_function(self) -> None:
        """Emit builtin fn_decode16Z(bytes) -> string.

        Interprets bytes payload as UTF-16LE and copies up to the first NUL wide
        char (0x0000), then converts to UTF-8 via WideCharToMultiByte.

        ABI:
          RCX = bytes value
          RAX = OBJ_STRING* (TAG_PTR) or VOID

Returns:
    Emits or overwrites the `fn_decode16Z` helper.
"""
        a = self.asm
        a.mark('fn_decode16Z')

        # Need shadow space + 4 stack args for WideCharToMultiByte, plus locals.
        a.sub_rsp_imm8(0x68)

        lid = self.new_label_id()
        l_fail = f"dec16Z_fail_{lid}"
        l_empty = f"dec16Z_empty_{lid}"

        # rax = rcx
        a.mov_r64_r64('rax', 'rcx')

        # tag check: must be PTR
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_fail)

        # type check: must be OBJ_BYTES
        a.mov_r32_membase_disp('r11d', 'rax', 0)
        a.cmp_r32_imm('r11d', OBJ_BYTES)
        a.jcc('ne', l_fail)

        a.mov_membase_disp_r64('rsp', 0x40, 'rax')

        # len_bytes = dword [src+4], max_wchars = len_bytes >> 1
        a.mov_r32_membase_disp('edx', 'rax', 4)
        a.shr_r32_imm8('edx', 1)
        a.lea_r64_membase_disp('rcx', 'rax', 8)
        a.call('fn_scan_nul_wchars')
        a.mov_r32_r32('r8d', 'edx')

        # save src payload ptr and wlen for later calls
        a.mov_r64_membase_disp('r11', 'rsp', 0x40)
        a.lea_r64_membase_disp('r11', 'r11', 8)
        a.mov_membase_disp_r64('rsp', 0x40, 'r11')  # src payload
        a.mov_membase_disp_r64('rsp', 0x48, 'r8')  # wlen (qword)

        # if wlen == 0 => empty string
        a.cmp_r32_imm('r8d', 0)
        a.jcc('e', l_empty)

        # First call: WideCharToMultiByte(CP_UTF8,0,src,wlen,NULL,0,NULL,NULL)
        a.mov_rcx_imm32(65001)
        a.xor_r32_r32('edx', 'edx')
        a.mov_r64_membase_disp('r8', 'rsp', 0x40)  # src
        a.mov_r64_membase_disp('rax', 'rsp', 0x48)  # wlen
        a.mov_r32_r32('r9d', 'eax')

        a.mov_membase_disp_imm32('rsp', 0x20, 0, qword=True)  # dst
        a.mov_membase_disp_imm32('rsp', 0x28, 0, qword=True)  # dst cap
        a.mov_membase_disp_imm32('rsp', 0x30, 0, qword=True)  # default char
        a.mov_membase_disp_imm32('rsp', 0x38, 0, qword=True)  # used default

        a.mov_rax_rip_qword('iat_WideCharToMultiByte')
        a.call_rax()

        a.cmp_r64_imm8('rax', 0)
        a.jcc('e', l_fail)

        # needed bytes in eax
        a.mov_r32_r32('r9d', 'eax')
        a.mov_membase_disp_r64('rsp', 0x58, 'rax')  # save needed

        # alloc size = needed + 9
        a.mov_r32_r32('ecx', 'r9d')
        a.add_r32_imm('ecx', 9)
        a.call('fn_alloc')

        a.mov_r11_rax()  # dest base

        # header
        a.mov_membase_disp_imm32('r11', 0, OBJ_STRING, qword=False)
        a.mov_membase_disp_r32('r11', 4, 'r9d')

        # Second call: WideCharToMultiByte(..., dst, needed, NULL, NULL)
        a.mov_rcx_imm32(65001)
        a.xor_r32_r32('edx', 'edx')
        a.mov_r64_membase_disp('r8', 'rsp', 0x40)  # src
        a.mov_r64_membase_disp('rax', 'rsp', 0x48)  # wlen
        a.mov_r32_r32('r9d', 'eax')

        a.lea_r64_membase_disp('rax', 'r11', 8)
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')
        a.mov_r64_membase_disp('rax', 'rsp', 0x58)
        a.mov_membase_disp_r64('rsp', 0x28, 'rax')
        a.mov_membase_disp_imm32('rsp', 0x30, 0, qword=True)
        a.mov_membase_disp_imm32('rsp', 0x38, 0, qword=True)

        a.mov_rax_rip_qword('iat_WideCharToMultiByte')
        a.call_rax()

        a.cmp_r64_imm8('rax', 0)
        a.jcc('e', l_fail)

        # NUL terminator at [dest+8+len]
        a.mov_r64_membase_disp('rax', 'rsp', 0x58)  # needed
        a.lea_r64_membase_disp('r10', 'r11', 8)
        a.add_r64_r64('r10', 'rax')
        a.mov_membase_disp_imm8('r10', 0, 0)

        a.mov_rax_r11()
        a.add_rsp_imm8(0x68)
        a.ret()

        a.mark(l_empty)
        a.lea_rax_rip('obj_empty_string')
        a.add_rsp_imm8(0x68)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x68)
        a.ret()

    def emit_hex_function(self) -> None:
        """Emit builtin fn_hex(bytes) -> string.

        Semantics:
        - If RCX is a bytes object, return a new OBJ_STRING containing lowercase hex.
        - On unsupported input, return VOID.

        ABI:
          RCX = value
          RAX = OBJ_STRING* (TAG_PTR) or VOID

Returns:
    Emits or overwrites the `fn_hex` helper.
"""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_hex')

        # 32B shadow + 24B locals (alignment)
        a.sub_rsp_imm8(0x38)

        lid = self.new_label_id()
        l_fail = f"hex_fail_{lid}"
        l_top = f"hex_top_{lid}"
        l_done = f"hex_done_{lid}"

        # rax = rcx
        a.mov_r64_r64('rax', 'rcx')

        # tag check: must be PTR
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_fail)

        # type check: must be OBJ_BYTES
        # IMPORTANT: do NOT clobber RDX here (it holds the 2nd argument: off Value).
        # Using EDX would zero-extend into RDX and destroy the argument.
        a.mov_r32_membase_disp('r11d', 'rax', 0)
        a.cmp_r32_imm('r11d', OBJ_BYTES)
        a.jcc('ne', l_fail)

        # Root src for GC safety
        a.mov_rip_qword_rax('gc_tmp2')

        # save src ptr
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')

        # len = dword [src+4] -> r8d
        a.mov_r32_membase_disp('r8d', 'rax', 4)

        # overflow guard: outLen = len*2 must fit signed 32-bit (conservative)
        a.cmp_r32_imm('r8d', 0x3FFFFFFF)
        a.jcc('a', l_fail)

        # outLen = len*2 -> r9d
        a.mov_r32_r32('r9d', 'r8d')
        a.add_r32_r32('r9d', 'r8d')
        a.mov_membase_disp_r32('rsp', 0x28, 'r9d')  # spill outLen

        l_nonempty = f"hex_nonempty_{lid}"
        a.cmp_r32_imm('r9d', 0)
        a.jcc('ne', l_nonempty)
        a.lea_rax_rip('obj_empty_string')
        a.add_rsp_imm8(0x38)
        a.ret()
        a.mark(l_nonempty)

        # alloc size = outLen + 9
        a.mov_r32_r32('ecx', 'r9d')
        a.add_r32_imm('ecx', 9)
        a.call('fn_alloc')

        # dest base in r11
        a.mov_r11_rax()

        # reload src ptr + len/outLen (fn_alloc clobbers volatile regs)
        a.mov_r64_membase_disp('r10', 'rsp', 0x20)  # src
        a.mov_r32_membase_disp('r8d', 'r10', 4)  # len
        a.mov_r32_membase_disp('r9d', 'rsp', 0x28)  # outLen

        # header: [dest]=OBJ_STRING, [dest+4]=outLen
        a.mov_membase_disp_imm32('r11', 0, OBJ_STRING, qword=False)
        a.mov_membase_disp_r32('r11', 4, 'r9d')

        # Preserve nonvolatile regs we use
        a.push_reg('rsi')
        a.push_reg('rdi')
        a.push_reg('r12')

        # r12 = &hex_tbl
        a.lea_rax_rip('hex_tbl')
        a.mov_r64_r64('r12', 'rax')

        # rsi = src payload, rdi = dest payload
        a.lea_r64_membase_disp('rsi', 'r10', 8)
        a.lea_r64_membase_disp('rdi', 'r11', 8)

        # r10d = remaining = len
        a.mov_r32_r32('r10d', 'r8d')

        a.mark(l_top)
        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_done)

        # r8d = byte value (0..255)
        a.movzx_r32_membase_disp('r8d', 'rsi', 0)

        # r9d = hi nibble, r8d = lo nibble
        a.mov_r32_r32('r9d', 'r8d')
        a.shr_r64_imm8('r9', 4)
        a.and_r32_imm('r8d', 0x0F)

        # write hi char
        a.lea_r64_mem_bis('rax', 'r12', 'r9', 1, 0)
        a.mov_r8_membase_disp('al', 'rax', 0)
        a.mov_membase_disp_r8('rdi', 0, 'al')
        a.inc_r64('rdi')

        # write lo char
        a.lea_r64_mem_bis('rax', 'r12', 'r8', 1, 0)
        a.mov_r8_membase_disp('al', 'rax', 0)
        a.mov_membase_disp_r8('rdi', 0, 'al')
        a.inc_r64('rdi')

        # advance src, remaining--
        a.inc_r64('rsi')
        a.dec_r32('r10d')
        a.jmp(l_top)

        a.mark(l_done)

        a.pop_reg('r12')
        a.pop_reg('rdi')
        a.pop_reg('rsi')

        # NUL terminator at [dest+8+outLen]
        a.mov_rax_r11()
        a.add_rax_imm8(8)
        a.mov_r32_membase_disp('r9d', 'rsp', 0x28)
        a.add_r64_r64('rax', 'r9')
        a.mov_membase_disp_imm8('rax', 0, 0)

        # return dest
        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_fromHex_function(self) -> None:
        """Emit builtin fn_fromHex(string) -> bytes.

        Accepts ASCII hex digits with optional separators (space, tab, CR/LF, '_', '-', ':')
        and an optional leading '0x' / '0X'. Case-insensitive.

        On invalid input (non-hex, odd number of digits, wrong type), returns VOID.

        ABI:
          RCX = value
          RAX = OBJ_BYTES* (TAG_PTR) or VOID

Returns:
    Emits or overwrites the `fn_fromHex` helper.
"""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_fromHex')

        # Preserve nonvolatile regs (Win64 ABI): rsi, rdi, r12-r15
        a.push_reg('rsi')
        a.push_reg('rdi')
        a.push_reg('r12')
        a.push_reg('r13')
        a.push_reg('r14')
        a.push_reg('r15')

        # 32B shadow + 56B locals (alignment)
        a.sub_rsp_imm8(0x58)

        lid = self.new_label_id()
        l_fail = f"fh_fail_{lid}"
        l_count_top = f"fh_count_top_{lid}"
        l_count_done = f"fh_count_done_{lid}"
        l_parse_top = f"fh_parse_top_{lid}"
        l_parse_prefix_done = f"fh_parse_prefix_done_{lid}"
        l_parse_skip = f"fh_parse_skip_{lid}"
        l_parse_next = f"fh_parse_next_{lid}"
        l_parse_done = f"fh_parse_done_{lid}"
        l_is_sep = f"fh_is_sep_{lid}"
        l_not_sep = f"fh_not_sep_{lid}"
        l_is_digit = f"fh_is_digit_{lid}"
        l_set_hi = f"fh_set_hi_{lid}"
        l_have_hi = f"fh_have_hi_{lid}"

        # rax = rcx
        a.mov_r64_r64('rax', 'rcx')

        # tag check: must be PTR
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_fail)

        # type check: must be OBJ_STRING
        a.mov_r32_membase_disp('edx', 'rax', 0)
        a.cmp_r32_imm('edx', OBJ_STRING)
        a.jcc('ne', l_fail)

        # Root src string for GC safety
        a.mov_rip_qword_rax('gc_tmp2')

        # save src ptr
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')

        # len -> r8d, data -> rsi
        a.mov_r32_membase_disp('r8d', 'rax', 4)
        a.lea_r64_membase_disp('rsi', 'rax', 8)

        # start idx = 0 (r9d)
        a.xor_r32_r32('r9d', 'r9d')

        # optional 0x / 0X prefix at start (only if len >= 2)
        a.cmp_r32_imm('r8d', 2)
        l_no_prefix = f"fh_no_prefix_{lid}"
        a.jcc('b', l_no_prefix)

        # c0 = s[0]
        a.movzx_r32_membase_disp('r10d', 'rsi', 0)
        a.cmp_r32_imm('r10d', ord('0'))
        a.jcc('ne', l_no_prefix)
        # c1 = s[1]
        a.movzx_r32_membase_disp('r10d', 'rsi', 1)
        a.cmp_r32_imm('r10d', ord('x'))
        l_chk_X = f"fh_chk_X_{lid}"
        a.jcc('e', l_chk_X)
        a.cmp_r32_imm('r10d', ord('X'))
        a.jcc('ne', l_no_prefix)
        a.mark(l_chk_X)
        # start idx = 2
        a.mov_r32_imm32('r9d', 2)

        a.mark(l_no_prefix)

        # digit_count = 0 (r10d)
        a.xor_r32_r32('r10d', 'r10d')

        # ---------------- pass 1: count digits + validate ----------------
        a.mark(l_count_top)
        a.cmp_r32_r32('r9d', 'r8d')
        a.jcc('ge', l_count_done)

        # ch -> r11d
        a.lea_r64_mem_bis('rax', 'rsi', 'r9', 1, 0)
        a.movzx_r32_membase_disp('r11d', 'rax', 0)

        # separator?
        a.cmp_r32_imm('r11d', 32)  # space
        a.jcc('e', l_is_sep)
        a.cmp_r32_imm('r11d', 9)  # tab
        a.jcc('e', l_is_sep)
        a.cmp_r32_imm('r11d', 10)  # \n
        a.jcc('e', l_is_sep)
        a.cmp_r32_imm('r11d', 13)  # \r
        a.jcc('e', l_is_sep)
        a.cmp_r32_imm('r11d', ord('_'))
        a.jcc('e', l_is_sep)
        a.cmp_r32_imm('r11d', ord('-'))
        a.jcc('e', l_is_sep)
        a.cmp_r32_imm('r11d', ord(':'))
        a.jcc('e', l_is_sep)
        a.jmp(l_not_sep)

        a.mark(l_is_sep)
        a.inc_r32('r9d')
        a.jmp(l_count_top)

        a.mark(l_not_sep)

        # hex digit?
        # '0'..'9'
        a.cmp_r32_imm('r11d', ord('0'))
        l_chk_a = f"fh_chk_a_{lid}"
        a.jcc('b', l_chk_a)
        a.cmp_r32_imm('r11d', ord('9'))
        a.jcc('be', l_is_digit)

        a.mark(l_chk_a)
        # 'a'..'f'
        a.cmp_r32_imm('r11d', ord('a'))
        l_chk_A = f"fh_chk_A_{lid}"
        a.jcc('b', l_chk_A)
        a.cmp_r32_imm('r11d', ord('f'))
        a.jcc('be', l_is_digit)

        a.mark(l_chk_A)
        # 'A'..'F'
        a.cmp_r32_imm('r11d', ord('A'))
        a.jcc('b', l_fail)
        a.cmp_r32_imm('r11d', ord('F'))
        a.jcc('a', l_fail)

        a.mark(l_is_digit)
        a.inc_r32('r10d')  # digit_count++
        a.inc_r32('r9d')  # idx++
        a.jmp(l_count_top)

        a.mark(l_count_done)

        # require even digit_count
        a.test_r64_imm32('r10', 1)
        a.jcc('nz', l_fail)

        # outLen = digit_count/2 (r10d >>= 1)
        a.shr_r64_imm8('r10', 1)

        # allocate bytes(outLen, 0)
        a.mov_r32_r32('ecx', 'r10d')
        a.xor_r32_r32('edx', 'edx')
        a.call('fn_bytes_alloc')

        # dest bytes in r11
        a.mov_r11_rax()
        a.mov_rip_qword_rax('gc_tmp3')  # root dest too

        # reload src ptr + len + data ptr
        a.mov_r64_membase_disp('r12', 'rsp', 0x20)
        a.mov_r32_membase_disp('r8d', 'r12', 4)
        a.lea_r64_membase_disp('rsi', 'r12', 8)

        # recompute start idx (r9d) with same prefix rule
        a.xor_r32_r32('r9d', 'r9d')
        a.cmp_r32_imm('r8d', 2)
        a.jcc('b', l_parse_prefix_done)  # no prefix possible
        a.movzx_r32_membase_disp('r13d', 'rsi', 0)
        a.cmp_r32_imm('r13d', ord('0'))
        a.jcc('ne', l_parse_prefix_done)
        a.movzx_r32_membase_disp('r13d', 'rsi', 1)
        a.cmp_r32_imm('r13d', ord('x'))
        l_pchk_X = f"fh_pchk_X_{lid}"
        a.jcc('e', l_pchk_X)
        a.cmp_r32_imm('r13d', ord('X'))
        a.jcc('ne', l_parse_prefix_done)
        a.mark(l_pchk_X)
        a.mov_r32_imm32('r9d', 2)

        a.mark(l_parse_prefix_done)

        # dest payload pointer in rdi
        a.lea_r64_membase_disp('rdi', 'r11', 8)

        # state: have_hi (r14d) = 0, hi_nibble (r15d) = 0
        a.xor_r32_r32('r14d', 'r14d')
        a.xor_r32_r32('r15d', 'r15d')

        # ---------------- pass 2: parse + store ----------------
        a.mark(l_parse_top)
        a.cmp_r32_r32('r9d', 'r8d')
        a.jcc('ge', l_parse_done)

        # ch -> r13d
        a.lea_r64_mem_bis('rax', 'rsi', 'r9', 1, 0)
        a.movzx_r32_membase_disp('r13d', 'rax', 0)

        # separator? (same set)
        a.cmp_r32_imm('r13d', 32)
        a.jcc('e', l_parse_skip)
        a.cmp_r32_imm('r13d', 9)
        a.jcc('e', l_parse_skip)
        a.cmp_r32_imm('r13d', 10)
        a.jcc('e', l_parse_skip)
        a.cmp_r32_imm('r13d', 13)
        a.jcc('e', l_parse_skip)
        a.cmp_r32_imm('r13d', ord('_'))
        a.jcc('e', l_parse_skip)
        a.cmp_r32_imm('r13d', ord('-'))
        a.jcc('e', l_parse_skip)
        a.cmp_r32_imm('r13d', ord(':'))
        a.jcc('e', l_parse_skip)
        # else hex digit decode to nibble in r13d
        # '0'..'9'
        a.cmp_r32_imm('r13d', ord('0'))
        l_pchk_a = f"fh_pchk_a_{lid}"
        a.jcc('b', l_pchk_a)
        a.cmp_r32_imm('r13d', ord('9'))
        l_pis_a = f"fh_pis_a_{lid}"
        a.jcc('be', l_pis_a)

        a.mark(l_pchk_a)
        # 'a'..'f'
        a.cmp_r32_imm('r13d', ord('a'))
        l_pchk_A2 = f"fh_pchk_A2_{lid}"
        a.jcc('b', l_pchk_A2)
        a.cmp_r32_imm('r13d', ord('f'))
        l_pis_f = f"fh_pis_f_{lid}"
        a.jcc('be', l_pis_f)

        a.mark(l_pchk_A2)
        # 'A'..'F'
        a.cmp_r32_imm('r13d', ord('A'))
        a.jcc('b', l_fail)
        a.cmp_r32_imm('r13d', ord('F'))
        a.jcc('a', l_fail)

        # decode A..F
        a.sub_r32_imm('r13d', ord('A') - 10)
        a.jmp(l_have_hi)

        a.mark(l_pis_a)
        a.sub_r32_imm('r13d', ord('0'))
        a.jmp(l_have_hi)

        a.mark(l_pis_f)
        a.sub_r32_imm('r13d', ord('a') - 10)

        # have nibble in r13d
        a.mark(l_have_hi)
        # if have_hi==0 -> set hi_nibble
        a.test_r32_r32('r14d', 'r14d')
        a.jcc('z', l_set_hi)

        # else: byte = (hi<<4) + nibble
        a.mov_r32_r32('eax', 'r15d')
        a.shl_r32_imm8('eax', 4)
        a.add_r32_r32('eax', 'r13d')
        a.mov_membase_disp_r8('rdi', 0, 'al')
        a.inc_r64('rdi')
        a.xor_r32_r32('r14d', 'r14d')  # have_hi=0
        a.jmp(l_parse_next)

        a.mark(l_set_hi)
        a.mov_r32_r32('r15d', 'r13d')
        a.mov_r32_imm32('r14d', 1)  # have_hi=1

        a.mark(l_parse_next)
        a.inc_r32('r9d')
        a.jmp(l_parse_top)

        # skip separators
        a.mark(l_parse_skip)
        a.inc_r32('r9d')
        a.jmp(l_parse_top)

        a.mark(l_parse_done)
        # must not end in half-byte
        a.test_r32_r32('r14d', 'r14d')
        a.jcc('nz', l_fail)

        # return dest
        a.mov_rax_r11()
        a.add_rsp_imm8(0x58)
        a.pop_reg('r15')
        a.pop_reg('r14')
        a.pop_reg('r13')
        a.pop_reg('r12')
        a.pop_reg('rdi')
        a.pop_reg('rsi')
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.add_rsp_imm8(0x58)
        a.pop_reg('r15')
        a.pop_reg('r14')
        a.pop_reg('r13')
        a.pop_reg('r12')
        a.pop_reg('rdi')
        a.pop_reg('rsi')
        a.ret()

    # ------------------------------------------------------------------
    # Debug helpers: heap_count(), heap_bytes_used()
    # ------------------------------------------------------------------

    def emit_box_native_pointer_function(self) -> None:
        """Preserve all 64 pointer bits, using an int only when lossless.

        Native pointers do not own their referents. The optional box is a GC
        leaf; its payload is deliberately never traced as a MiniLang value.
        """
        from ..constants import OBJ_NATIVE_PTR
        a = self.asm
        a.mark('fn_box_native_pointer')
        small = f'native_pointer_small_{self.new_label_id()}'
        a.mov_r64_r64('r10', 'rax')
        a.shl_r64_imm8('r10', 3)
        a.sar_r64_imm8('r10', 3)
        a.cmp_r64_r64('r10', 'rax')
        a.jcc('e', small)
        # This runtime helper has no root-frame entry for its raw spill.
        a.sub_rsp_imm8(0x38)
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')
        a.mov_rcx_imm32(16)
        a.call('fn_alloc')
        a.mov_r64_membase_disp('r10', 'rsp', 0x20)
        a.mov_membase_disp_imm32('rax', 0, OBJ_NATIVE_PTR, qword=False)
        a.mov_membase_disp_imm32('rax', 4, 0, qword=False)
        a.mov_membase_disp_r64('rax', 8, 'r10')
        a.add_rsp_imm8(0x38)
        a.ret()
        a.mark(small)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_INT)
        a.ret()

    def emit_box_float_function(self) -> None:
        """
        Emit fn_box_float(): box XMM0 into a heap OBJ_FLOAT.

        - Allocates 16 bytes payload (type+pad + f64).
        - Stores OBJ_FLOAT and writes the double.

        Correctness requirements:
        - Ensure XMM0 is used according to the calling convention used by your compiler.

Returns:
    Emits or overwrites the `fn_box_float` helper.
"""
        a = self.asm
        a.mark('fn_box_float')
        # Align stack + shadow space for the internal call (Windows x64 ABI),
        # plus one raw-double spill slot.  XMM0 is volatile: fn_alloc may run a
        # full collection and call OS synchronization helpers before returning.
        # Keeping the payload only in XMM0 therefore produced a correctly
        # tagged OBJ_FLOAT with a corrupted numeric payload.
        a.sub_rsp_imm8(0x38)
        a.movsd_membase_disp_xmm('rsp', 0x20, 'xmm0')
        # allocate 16 bytes
        a.mov_rcx_imm32(16)
        a.call('fn_alloc')
        a.movsd_xmm_membase_disp('xmm0', 'rsp', 0x20)
        # [rax] = OBJ_FLOAT, [rax+4]=0
        a.mov_membase_disp_imm32("rax", 0, 4, qword=False)  # mov dword [rax],OBJ_FLOAT
        a.mov_membase_disp_imm32("rax", 4, 0, qword=False)
        # store f64
        a.movsd_membase_disp_xmm("rax", 8, "xmm0")  # movsd [rax+8],xmm0
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_value_to_string_function(self) -> None:
        """
        Emit fn_value_to_string(value) -> OBJ_STRING* (TAG_PTR).

        Converts a tagged value into a string object:
        - string: returns itself
        - int: allocates decimal string via fn_int_to_dec
        - bool: returns boxed constants "true"/"false"
        - float: uses _gcvt into a temp buffer and allocates a new string
        - array: returns boxed "<array>"
        - other: returns boxed "<unsupported>"

        Correctness notes:
        - Any path that calls fn_alloc may trigger GC; keep temporaries either in
          shadow-stack roots or in globals scanned by GC.

Returns:
    Emits or overwrites the `fn_value_to_string` helper.
"""
        # Ensure boxed strings for enum variants exist in .rdata (for enum -> string conversion).
        # This is emitted once per compilation (helpers are emitted once).
        if not getattr(self, "_enum_obj_strings_emitted", False):
            for enum_qname, eid in self.enum_id.items():
                variants = self.enum_variants.get(enum_qname, [])
                for vid, vname in enumerate(variants):
                    lbl = f"enumv_{eid}_{vid}"
                    if lbl not in self.rdata.labels:
                        # enum_qname is already namespace-qualified (e.g. "geom.Color")
                        self.rdata.add_obj_string(lbl, f"{enum_qname}.{vname}")
            self._enum_obj_strings_emitted = True

        a = self.asm
        a.mark('fn_value_to_string')

        # 32 bytes shadow space + 16 bytes locals (keep 16-byte alignment for CALLs)
        # locals: [rsp+0x20] = tmp ptr, [rsp+0x28] = tmp len (u32)
        a.sub_rsp_imm8(0x38)

        # rax = rcx (value)
        a.mov_r64_r64("rax", "rcx")  # mov rax,rcx

        lid = self.new_label_id()
        l_ptr = f"v2s_ptr_{lid}"
        l_int = f"v2s_int_{lid}"
        l_bool = f"v2s_bool_{lid}"
        l_enum = f"v2s_enum_{lid}"
        l_void = f"v2s_void_{lid}"
        l_float_imm = f"v2s_float_imm_{lid}"
        l_float = f"v2s_float_{lid}"
        l_array = f"v2s_array_{lid}"
        l_bytes = f"v2s_bytes_{lid}"
        l_stt = f"v2s_stt_{lid}"
        l_uns = f"v2s_uns_{lid}"
        l_done = f"v2s_done_{lid}"

        # void?
        a.cmp_rax_imm8(TAG_VOID)
        a.jcc('e', l_void)

        # tag = rdx = rax & 7
        a.mov_r64_r64("rdx", "rax")  # mov rdx,rax
        a.and_r64_imm("rdx", 7)  # and rdx,7

        # ptr?
        a.cmp_r64_imm("rdx", 0)  # cmp rdx,TAG_PTR
        a.jcc('e', l_ptr)
        # int?
        a.cmp_r64_imm("rdx", 1)  # cmp rdx,TAG_INT
        a.jcc('e', l_int)
        # bool?
        a.cmp_r64_imm("rdx", 2)  # cmp rdx,TAG_BOOL
        a.jcc('e', l_bool)
        # enum?
        a.cmp_r64_imm("rdx", TAG_ENUM)  # cmp rdx,TAG_ENUM
        a.jcc('e', l_enum)
        # immediate float?
        a.cmp_r64_imm("rdx", TAG_FLOAT)
        a.jcc('e', l_float_imm)
        a.jmp(l_uns)

        # --- void -> "void" ---
        a.mark(l_void)
        a.lea_rax_rip('obj_void')
        a.jmp(l_done)

        # --- ptr cases: string / float / array ---
        a.mark(l_ptr)
        # edx = [rax] (obj type)
        a.movzx_r32_membase_disp("edx", "rax", 0)  # mov edx,[rax]
        # if OBJ_STRING => return as-is
        a.cmp_r32_imm("edx", OBJ_STRING)
        a.jcc('e', l_done)
        # if OBJ_FLOAT => convert via _gcvt
        a.cmp_r32_imm("edx", OBJ_FLOAT)
        a.jcc('e', l_float)
        # if OBJ_ARRAY / OBJ_ARRAY_IMM => <array>
        a.cmp_r32_imm("edx", OBJ_ARRAY)
        a.jcc('e', l_array)
        a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
        a.jcc('e', l_array)
        a.cmp_r32_imm("edx", OBJ_BYTES)
        a.jcc('e', l_bytes)
        # if OBJ_STRUCTTYPE => "struct"
        a.cmp_r32_imm("edx", OBJ_STRUCTTYPE)
        a.jcc('e', l_stt)

        a.jmp(l_uns)

        # --- array -> <array> ---
        a.mark(l_array)
        a.lea_rax_rip('obj_array')
        a.jmp(l_done)

        # --- bytes -> <bytes> ---
        a.mark(l_bytes)
        a.lea_rax_rip('obj_bytes')
        a.jmp(l_done)

        # --- bool -> boxed constant true/false ---
        a.mark(l_bool)
        # test bit3 (0x8): true if set
        a.test_rax_imm32(8)
        l_bfalse = f"v2s_bfalse_{lid}"
        a.jcc('z', l_bfalse)
        a.lea_rax_rip('obj_true')
        a.jmp(l_done)
        a.mark(l_bfalse)
        a.lea_rax_rip('obj_false')
        a.jmp(l_done)

        # --- enum -> boxed constant "Enum.Variant" (no heap alloc) ---
        a.mark(l_enum)
        # Decode payload: (value >> 3) = enum_id | (variant_id << 16)
        a.mov_r64_r64("r8", "rax")  # mov r8,rax
        a.shr_r64_imm8("r8", 3)  # shr r8,3
        a.mov_r64_r64("r9", "r8")  # mov r9,r8
        a.shr_r64_imm8("r9", 16)  # shr r9,16
        a.and_r32_imm("r8d", 0xFFFF)  # enum_id
        a.and_r32_imm("r9d", 0xFFFF)  # variant_id

        # Select pre-boxed string for this enum value.
        # Use a compare chain to keep runtime simple (enum counts are expected to be small).
        for enum_qname, eid in self.enum_id.items():
            variants = self.enum_variants.get(enum_qname, [])
            for vid, _vname in enumerate(variants):
                lbl = f"enumv_{eid}_{vid}"
                l_next = f"v2s_enum_next_{lid}_{eid}_{vid}"
                a.cmp_r32_imm("r8d", eid)
                a.jcc('ne', l_next)
                a.cmp_r32_imm("r9d", vid)
                a.jcc('ne', l_next)
                a.lea_rax_rip(lbl)
                a.jmp(l_done)
                a.mark(l_next)

        # Fallback (should not happen): <unsupported>
        a.lea_rax_rip('obj_uns')
        a.jmp(l_done)

        # --- int -> decimal string (allocate) ---
        #
        # Format directly into the newly allocated string.  The former path
        # called fn_int_to_dec(), whose process-global ``intbuf`` was overwritten
        # by concurrent native threads between conversion and the following
        # allocation/copy.  Besides corrupting display text, this could turn a
        # database path such as ``t21.tbl`` into ``t62.tbl``.  Keeping the tagged
        # input in the caller frame across fn_alloc and emitting digits into the
        # owned object makes ordinary int stringification thread-local.
        a.mark(l_int)
        int_count_nonzero = f"v2s_int_count_nonzero_{lid}"
        int_count_loop = f"v2s_int_count_loop_{lid}"
        int_count_done = f"v2s_int_count_done_{lid}"
        int_digits_positive = f"v2s_int_digits_positive_{lid}"
        int_digits_loop = f"v2s_int_digits_loop_{lid}"
        int_digits_done = f"v2s_int_digits_done_{lid}"

        # Preserve the tagged value as a valid precise-GC root.
        a.mov_membase_disp_r64("rsp", 32, "rax")
        a.mov_r64_r64("r10", "rax")
        a.sar_r64_imm8("r10", 3)
        a.mov_r64_r64("r11", "r10")
        a.xor_r32_r32("r9d", "r9d")
        a.test_r64_r64("r11", "r11")
        a.jcc('ge', int_count_nonzero)
        a.neg_r64("r11")
        a.inc_r32("r9d")  # sign
        a.mark(int_count_nonzero)
        # Hoisted reciprocal for exact unsigned division by ten.
        a.mov_r64_imm64('r8', 0xCCCCCCCCCCCCCCCD)
        a.test_r64_r64("r11", "r11")
        a.jcc('nz', int_count_loop)
        a.inc_r32("r9d")  # zero has one digit
        a.jmp(int_count_done)
        a.mark(int_count_loop)
        a.mov_r64_r64("rax", "r11")
        a.mul_r64('r8')
        a.shr_r64_imm8('rdx', 3)
        a.mov_r64_r64('r11', 'rdx')
        a.inc_r32("r9d")
        a.test_r64_r64("r11", "r11")
        a.jcc('nz', int_count_loop)
        a.mark(int_count_done)
        a.mov_membase_disp_r32("rsp", 40, "r9d")

        # ecx = payload length + object header + NUL
        a.mov_r32_r32("ecx", "r9d")
        a.add_r32_imm("ecx", 9)  # add ecx,9
        a.call('fn_alloc')

        # Restore the input and length after the allocator's volatile clobbers.
        a.mov_r64_membase_disp("r10", "rsp", 32)
        a.sar_r64_imm8("r10", 3)
        a.mov_r32_membase_disp("r9d", "rsp", 40)
        a.mov_membase_disp_imm32("rax", 0, OBJ_STRING, qword=False)
        a.mov_membase_disp_r32("rax", 4, "r9d")
        a.mov_membase_disp_r64("rsp", 32, "rax")
        a.lea_r64_membase_disp("r11", "rax", 8)
        a.add_r64_r64("r11", "r9")
        a.mov_membase_disp_imm8("r11", 0, 0)

        a.mov_r64_imm64('r8', 0xCCCCCCCCCCCCCCCD)
        a.test_r64_r64("r10", "r10")
        a.jcc('nz', int_digits_positive)
        a.dec_r64("r11")
        a.mov_membase_disp_imm8("r11", 0, 0x30)
        a.jmp(int_digits_done)
        a.mark(int_digits_positive)
        a.jcc('ge', int_digits_loop)
        a.mov_r64_membase_disp("rax", "rsp", 32)
        a.mov_membase_disp_imm8("rax", 8, 0x2D)
        a.neg_r64("r10")
        a.mark(int_digits_loop)
        a.mov_r64_r64("rax", "r10")
        a.mul_r64('r8')
        a.shr_r64_imm8('rdx', 3)
        a.mov_r64_r64('rax', 'rdx')
        a.imul_r64_r64_imm('rcx', 'rdx', 10)
        a.sub_r64_r64('r10', 'rcx')
        a.mov_r64_r64('rdx', 'r10')
        a.add_r8_imm8("dl", 48)
        a.dec_r64("r11")
        a.mov_membase_disp_r8("r11", 0, "dl")
        a.mov_r64_r64("r10", "rax")
        a.test_r64_r64("r10", "r10")
        a.jcc('nz', int_digits_loop)
        a.mark(int_digits_done)
        a.mov_r64_membase_disp("rax", "rsp", 32)
        a.jmp(l_done)

        a.mark(l_float_imm)
        self.emit_to_double_xmm(0, l_uns)
        l_float_fmt = f"v2s_float_fmt_{lid}"
        a.jmp(l_float_fmt)

        # --- float -> decimal string via _gcvt (allocate) ---
        a.mark(l_float)
        self.emit_to_double_xmm(0, l_uns)
        a.mark(l_float_fmt)
        # Allocate the destination first and let _gcvt write into that owned
        # object's payload.  The former process-global ``floatbuf`` had the same
        # cross-thread overwrite window as intbuf.
        a.movsd_membase_disp_xmm("rsp", 32, "xmm0")
        a.mov_rcx_imm32(72)  # 8-byte header plus a 64-byte _gcvt buffer
        a.call('fn_alloc')
        a.mov_membase_disp_r64("rsp", 40, "rax")
        a.movsd_xmm_membase_disp("xmm0", "rsp", 32)
        # edx = digits (15)
        a.mov_r32_imm32("edx", 15)
        # r8 = allocated string payload
        a.lea_r64_membase_disp("r8", "rax", 8)
        # call _gcvt(xmm0, edx, r8)
        a.mov_rax_rip_qword('iat__gcvt')
        a.call_rax()

        # strlen(rcx=payload) -> edx=len
        a.mov_r64_r64("rcx", "rax")  # mov rcx,rax
        a.call('fn_strlen')
        a.mov_r32_r32("r9d", "edx")
        a.mov_r64_membase_disp("rax", "rsp", 40)
        a.mov_membase_disp_imm32("rax", 0, OBJ_STRING, qword=False)
        a.mov_membase_disp_r32("rax", 4, "r9d")
        a.jmp(l_done)

        # --- unsupported -> <unsupported> ---
        # --- structtype -> "struct" ---
        a.mark(l_stt)
        a.lea_rax_rip('obj_type_struct')
        a.jmp(l_done)

        a.mark(l_uns)
        a.lea_rax_rip('obj_uns')

        a.mark(l_done)
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_string_add_function(self) -> None:
        """
        Emit fn_add_string(a,b) -> concatenated string.

        - Converts both operands via fn_value_to_string.
        - Allocates a new OBJ_STRING with len = len(s1)+len(s2).
        - Copies bytes and writes a NUL terminator.

        Correctness requirements:
        - Total allocation size must include header + len + NUL.
        - If GC can run during fn_alloc, s1/s2 must remain live (either conservative scan
          or explicit rooting).

Returns:
    Emits or overwrites the `fn_add_string` helper.
"""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_add_string')
        # reserve 32B shadow + 24B locals (keep alignment)
        a.sub_rsp_imm8(0x38)

        # If stringification produces <unsupported> or "void", return an `error(...)`
        # value instead of silently concatenating placeholder strings.
        lid = self.new_label_id()
        l_fail_uns = f"addstr_fail_uns_{lid}"
        l_fail_void = f"addstr_fail_void_{lid}"
        l_s1_convert = f"addstr_s1_convert_{lid}"
        l_s1_ready = f"addstr_s1_ready_{lid}"
        l_s2_convert = f"addstr_s2_convert_{lid}"
        l_s2_ready = f"addstr_s2_ready_{lid}"

        lbl_msg_uns = f"objstr_{len(self.rdata.labels)}"
        self.rdata.add_obj_string(lbl_msg_uns, "Cannot stringify unsupported value for string concatenation")
        lbl_msg_void = f"objstr_{len(self.rdata.labels)}"
        self.rdata.add_obj_string(lbl_msg_void, "Cannot stringify void for string concatenation")

        # Save b (RDX) at [rsp+0x20] (non-shadow local)
        a.mov_membase_disp_r64("rsp", 32, "rdx")  # mov [rsp+0x20],rdx

        # Reject actual void operands before converting values to strings.  A
        # post-conversion pointer comparison is not sufficient: pooled literal
        # strings such as "void" legitimately share obj_void's address.
        a.cmp_r64_imm("rcx", TAG_VOID)
        a.jcc('e', l_fail_void)
        a.cmp_r64_imm("rdx", TAG_VOID)
        a.jcc('e', l_fail_void)

        # s1 = a if already string, else value_to_string(a)
        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc('ne', l_s1_convert)
        a.mov_r32_membase_disp("r10d", "rax", 0)
        a.cmp_r32_imm("r10d", OBJ_STRING)
        a.jcc('e', l_s1_ready)
        a.mark(l_s1_convert)
        a.call('fn_value_to_string')
        # Reject only a conversion result, not an already-string operand with
        # identical pooled text.
        a.lea_r11_rip('obj_uns')
        a.cmp_r64_r64('rax', 'r11')
        a.jcc('e', l_fail_uns)
        a.mark(l_s1_ready)

        # save s1 across calls (callee may clobber volatile r10)
        a.mov_membase_disp_r64("rsp", 40, "rax")  # mov [rsp+0x28],rax

        # Root s1 for GC (stack locals are NOT scanned)
        a.mov_rip_qword_rax('gc_tmp2')

        # s2 = b if already string, else value_to_string(b)
        a.mov_r64_membase_disp("rcx", "rsp", 32)  # mov rcx,[rsp+0x20]
        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc('ne', l_s2_convert)
        a.mov_r32_membase_disp("r10d", "rax", 0)
        a.cmp_r32_imm("r10d", OBJ_STRING)
        a.jcc('e', l_s2_ready)
        a.mark(l_s2_convert)
        a.call('fn_value_to_string')
        # As above, only conversions may yield the unsupported sentinel.
        a.lea_r11_rip('obj_uns')
        a.cmp_r64_r64('rax', 'r11')
        a.jcc('e', l_fail_uns)
        a.mark(l_s2_ready)

        a.mov_r11_rax()  # r11 = s2
        # save s2 across calls
        a.mov_membase_disp_r64("rsp", 48, "r11")  # mov [rsp+0x30],r11

        # Root s2 for GC
        a.mov_rip_qword_r11('gc_tmp3')

        # reload s1 into r10
        a.mov_r64_membase_disp("r10", "rsp", 40)  # mov r10,[rsp+0x28]

        # r8d = len1, r9d = len2
        a.mov_r32_membase_disp("r8d", "r10", 4)  # mov r8d,[r10+4]
        a.mov_r32_membase_disp("r9d", "r11", 4)  # mov r9d,[r11+4]

        # ecx = totalLen = len1 + len2
        a.mov_r32_r32("ecx", "r8d")  # mov ecx,r8d
        a.add_r32_r32("ecx", "r9d")  # add ecx,r9d

        l_add_nonempty = f"addstr_nonempty_{self.new_label_id()}"
        a.cmp_r32_imm("ecx", 0)
        a.jcc('ne', l_add_nonempty)
        a.lea_rax_rip('obj_empty_string')
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax('gc_tmp2')
        a.mov_rip_qword_rax('gc_tmp3')
        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()
        a.mark(l_add_nonempty)
        # Both conversions have already completed. Immutable identity results
        # can share storage, but must still clear the temporary GC roots.
        a.mov_r64_r64("rax", "r11")
        a.test_r32_r32("r8d", "r8d")
        a.jcc("e", l_add_nonempty + "_return")
        a.mov_r64_r64("rax", "r10")
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_add_nonempty + "_return")

        # Save totalLen across the alloc call.
        # Note: R8/R9 are volatile and fn_alloc may clobber them.
        # We can reuse the old "saved b" slot at [rsp+0x20] now.
        a.mov_membase_disp_r32("rsp", 32, "ecx")  # mov [rsp+0x20],ecx

        # ecx = totalLen + 9
        a.add_r32_imm("ecx", 9)  # add ecx,9
        a.call('fn_alloc')

        # reload totalLen into r8d
        a.mov_r32_membase_disp("r8d", "rsp", 32)  # mov r8d,[rsp+0x20]

        # rdx = base
        a.mov_rdx_rax()

        # header: [base]=OBJ_STRING ; [base+4]=totalLen
        a.mov_membase_disp_imm32("rdx", 0, OBJ_STRING, qword=False)  # mov dword [rdx],OBJ_STRING
        a.mov_membase_disp_r32("rdx", 4, "r8d")  # mov [rdx+4],r8d

        # IMPORTANT: Reload s1/s2 BEFORE pushing anything.
        # push/pop changes RSP and would shift our local offsets.
        # fn_alloc may have clobbered volatile registers, but our stack locals are stable.
        a.mov_r64_membase_disp("r10", "rsp", 40)  # mov r10,[rsp+0x28]
        a.mov_r64_membase_disp("r11", "rsp", 48)  # mov r11,[rsp+0x30]

        a.mov_membase_disp_r64("rsp", 32, "rdx")
        a.lea_r64_membase_disp("rcx", "rdx", 8)
        a.lea_r64_membase_disp("rdx", "r10", 8)
        a.mov_r32_membase_disp("r8d", "r10", 4)
        a.call('fn_copy_bytes')

        a.mov_r64_membase_disp("rdx", "rsp", 32)
        a.mov_r64_membase_disp("r10", "rsp", 40)
        a.mov_r64_membase_disp("r11", "rsp", 48)
        a.lea_r64_membase_disp("rcx", "rdx", 8)
        a.mov_r32_membase_disp("eax", "r10", 4)
        a.add_r64_r64("rcx", "rax")
        a.lea_r64_membase_disp("rdx", "r11", 8)
        a.mov_r32_membase_disp("r8d", "r11", 4)
        a.call('fn_copy_bytes')

        a.mov_r64_membase_disp("rdx", "rsp", 32)
        a.mov_r32_membase_disp("r8d", "rdx", 4)
        a.lea_r64_membase_disp("r11", "rdx", 8)
        a.add_r64_r64("r11", "r8")
        a.mov_membase_disp_imm8("r11", 0, 0)

        # return rax = base
        a.mov_r64_r64("rax", "rdx")  # mov rax,rdx

        # IMPORTANT: Don't clobber the return value while clearing GC temp roots.
        # Save the newly allocated string pointer, clear roots, then restore RAX.
        a.mark(l_add_nonempty + "_return")
        a.mov_r11_rax()  # r11 = return value (base)
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax('gc_tmp2')
        a.mov_rip_qword_rax('gc_tmp3')
        a.mov_rax_r11()  # restore return value

        a.add_rsp_imm8(0x38)
        a.ret()

        # ---- failure paths: build error(code,msg,script,func,line) and return it ----
        def _emit_addstr_error(msg_lbl: str) -> None:
            # Clear GC temp roots (avoid pinning old values)
            a.mov_rax_imm64(enc_void())
            a.mov_rip_qword_rax('gc_tmp2')
            a.mov_rip_qword_rax('gc_tmp3')

            # Allocate error struct (8-byte header + 5 fields)
            a.mov_rcx_imm32(48)
            a.call('fn_alloc')
            a.mov_r11_rax()
            a.mov_membase_disp_imm32('r11', 0, OBJ_STRUCT, qword=False)
            a.mov_membase_disp_imm32('r11', 4, ERROR_STRUCT_ID, qword=False)

            a.mov_rax_imm64(enc_int(int(ERR_STRINGIFY_UNSUPPORTED)))
            a.mov_membase_disp_r64('r11', 8, 'rax')

            a.lea_rax_rip(msg_lbl)
            a.mov_membase_disp_r64('r11', 16, 'rax')

            a.mov_rax_rip_qword('dbg_loc_script')
            a.mov_membase_disp_r64('r11', 24, 'rax')
            a.mov_rax_rip_qword('dbg_loc_func')
            a.mov_membase_disp_r64('r11', 32, 'rax')
            a.mov_rax_rip_qword('dbg_loc_line')
            a.mov_membase_disp_r64('r11', 40, 'rax')

            a.mov_rax_r11()
            a.add_rsp_imm8(0x38)
            a.ret()

        a.mark(l_fail_uns)
        _emit_addstr_error(lbl_msg_uns)

        a.mark(l_fail_void)
        _emit_addstr_error(lbl_msg_void)

    def emit_string_slice_function(self) -> None:
        """Emit fn_string_slice(string, off, len) -> string.

        Mirrors std.string.substr semantics:
        - invalid types -> void
        - negative start counts from the end
        - start is clamped into [0, len(s)]
        - len <= 0 yields ""
        - overly large len is clamped to the remaining tail
        """
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_string_slice')
        a.sub_rsp_imm8(0x48)

        lid = self.new_label_id()
        l_fail = f"strslice_fail_{lid}"
        l_off_nonneg = f"strslice_off_nonneg_{lid}"
        l_off_ge0 = f"strslice_off_ge0_{lid}"
        l_off_ok = f"strslice_off_ok_{lid}"
        l_len_pos = f"strslice_len_pos_{lid}"
        l_len_clamped = f"strslice_len_clamped_{lid}"
        l_need_copy = f"strslice_need_copy_{lid}"
        l_done = f"strslice_done_{lid}"

        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r11d", "rax", 0)
        a.cmp_r32_imm("r11d", OBJ_STRING)
        a.jcc("ne", l_fail)

        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_membase_disp_r64("rsp", 0x20, "rax")
        a.mov_r32_membase_disp("r9d", "rax", 4)

        a.mov_r64_r64("rax", "rdx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_INT)
        a.jcc("ne", l_fail)
        a.sar_r64_imm8("rax", 3)
        a.cmp_r64_imm("rax", 0)
        a.jcc("ge", l_off_nonneg)
        a.add_r64_r64("rax", "r9")
        a.mark(l_off_nonneg)
        a.cmp_r64_imm("rax", 0)
        a.jcc("ge", l_off_ge0)
        a.xor_r32_r32("eax", "eax")
        a.mark(l_off_ge0)
        a.cmp_r64_r64("rax", "r9")
        a.jcc("le", l_off_ok)
        a.mov_r64_r64("rax", "r9")
        a.mark(l_off_ok)
        a.mov_membase_disp_r64("rsp", 0x28, "rax")

        a.mov_r64_r64("rax", "r8")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_INT)
        a.jcc("ne", l_fail)
        a.sar_r64_imm8("rax", 3)
        a.cmp_r64_imm("rax", 0)
        a.jcc("g", l_len_pos)
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)
        a.mark(l_len_pos)
        a.cmp_r64_imm("rax", 0x7FFFFFFF)
        a.jcc("g", l_fail)
        a.mov_membase_disp_r32("rsp", 0x30, "eax")

        a.mov_r64_membase_disp("rax", "rsp", 0x28)
        a.mov_r64_r64("r11", "r9")
        a.sub_r64_r64("r11", "rax")
        a.mov_r32_membase_disp("r10d", "rsp", 0x30)
        a.cmp_r64_r64("r10", "r11")
        a.jcc("le", l_len_clamped)
        a.mov_r32_r32("r10d", "r11d")
        a.mark(l_len_clamped)
        a.test_r32_r32("r10d", "r10d")
        a.jcc("g", l_need_copy)
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_need_copy)
        a.mov_r64_membase_disp("r11", "rsp", 0x28)
        a.test_r32_r32("r11d", "r11d")
        a.jcc("ne", l_need_copy + "_full")
        a.cmp_r32_r32("r10d", "r9d")
        a.jcc("ne", l_need_copy + "_full")
        a.mov_r64_membase_disp("rax", "rsp", 0x20)
        a.jmp(l_done)
        a.mark(l_need_copy + "_full")

        a.mov_membase_disp_r32("rsp", 0x34, "r10d")
        a.mov_r32_r32("ecx", "r10d")
        a.add_r32_imm("ecx", 9)
        a.call("fn_alloc")

        a.mov_r11_rax()
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp("edx", "rsp", 0x34)
        a.mov_membase_disp_r32("r11", 4, "edx")

        a.mov_membase_disp_r64("rsp", 0x38, "r11")
        a.mov_r64_membase_disp("r10", "rsp", 0x20)
        a.mov_r64_membase_disp("r9", "rsp", 0x28)
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.lea_r64_mem_bis("rdx", "r10", "r9", 1, 8)
        a.mov_r32_membase_disp("r8d", "rsp", 0x34)
        a.call("fn_copy_bytes")
        a.mov_r64_membase_disp("r11", "rsp", 0x38)
        a.mov_r32_membase_disp("r10d", "rsp", 0x34)
        a.lea_r64_membase_disp("rax", "r11", 8)
        a.add_r64_r64("rax", "r10")
        a.mov_membase_disp_imm8("rax", 0, 0)
        a.mov_rax_r11()

        a.mark(l_done)
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_rax_r11()
        a.add_rsp_imm8(0x48)
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.add_rsp_imm8(0x48)
        a.ret()

    def emit_string_indexof_function(self) -> None:
        """Emit fn_string_indexof(string, needle, start) -> int|void."""
        a = self.asm
        a.mark("fn_string_indexof")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"stridx_fail_{lid}"
        l_not_found = f"stridx_not_found_{lid}"
        l_start_nonneg = f"stridx_start_nonneg_{lid}"
        l_start_in_range = f"stridx_start_in_range_{lid}"
        l_prepare = f"stridx_prepare_{lid}"
        l_outer = f"stridx_outer_{lid}"
        l_inner = f"stridx_inner_{lid}"
        l_found = f"stridx_found_{lid}"
        l_done = f"stridx_done_{lid}"

        a.mov_r64_r64("r11", "rcx")
        a.mov_r64_r64("rax", "r11")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r11", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "r11", 4)

        a.mov_r64_r64("r10", "rdx")
        a.mov_r64_r64("rax", "r10")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r10", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)

        a.mov_r64_r64("rax", "r8")
        a.mov_r64_r64("rdx", "rax")
        a.and_r64_imm("rdx", 7)
        a.cmp_r64_imm("rdx", TAG_INT)
        a.jcc("ne", l_fail)
        a.sar_r64_imm8("r8", 3)
        a.cmp_r64_imm("r8", 0)
        a.jcc("ge", l_start_nonneg)
        a.xor_r32_r32("r8d", "r8d")
        a.mark(l_start_nonneg)
        a.cmp_r64_r64("r8", "r9")
        a.jcc("le", l_start_in_range)
        a.mov_r64_r64("r8", "r9")
        a.mark(l_start_in_range)

        a.mov_r32_membase_disp("edx", "r10", 4)
        a.mov_membase_disp_r32("rsp", 0x20, "edx")
        a.test_r32_r32("edx", "edx")
        a.jcc("ne", l_prepare)
        a.mov_r64_r64("rax", "r8")
        a.shl_r64_imm8("rax", 3)
        a.or_r64_imm8("rax", TAG_INT)
        a.jmp(l_done)

        a.mark(l_prepare)
        a.cmp_r32_r32("edx", "r9d")
        a.jcc("g", l_not_found)
        a.mov_membase_disp_r32("rsp", 0x24, "r8d")
        a.lea_r64_mem_bis("rcx", "r11", "r8", 1, 8)
        a.mov_r32_r32("eax", "r9d")
        a.sub_r32_r32("eax", "r8d")
        a.mov_r32_r32("edx", "eax")
        a.lea_r64_membase_disp("r8", "r10", 8)
        a.mov_r32_membase_disp("r9d", "rsp", 0x20)
        a.call("fn_mem_indexof")
        a.cmp_r32_imm("eax", 0xFFFFFFFF)
        a.jcc("e", l_not_found)
        a.mov_r32_membase_disp("r9d", "rsp", 0x24)
        a.add_r32_r32("eax", "r9d")

        a.mark(l_found)
        a.shl_r64_imm8("rax", 3)
        a.or_r64_imm8("rax", TAG_INT)
        a.jmp(l_done)

        a.mark(l_not_found)
        a.mov_rax_imm64(enc_int(-1))
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_lastindexof_function(self) -> None:
        """Emit fn_string_lastindexof(string, needle) -> int|void."""
        a = self.asm
        a.mark("fn_string_lastindexof")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"strridx_fail_{lid}"
        l_not_found = f"strridx_not_found_{lid}"
        l_prepare = f"strridx_prepare_{lid}"
        l_outer = f"strridx_outer_{lid}"
        l_inner = f"strridx_inner_{lid}"
        l_found = f"strridx_found_{lid}"
        l_done = f"strridx_done_{lid}"

        a.mov_r64_r64("r11", "rcx")
        a.mov_r64_r64("rax", "r11")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r11", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "r11", 4)

        a.mov_r64_r64("r10", "rdx")
        a.mov_r64_r64("rax", "r10")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r10", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("edx", "r10", 4)
        a.mov_membase_disp_r32("rsp", 0x20, "edx")
        a.test_r32_r32("edx", "edx")
        a.jcc("ne", l_prepare)
        a.mov_r64_r64("rax", "r9")
        a.shl_r64_imm8("rax", 3)
        a.or_r64_imm8("rax", TAG_INT)
        a.jmp(l_done)

        a.mark(l_prepare)
        a.cmp_r32_r32("edx", "r9d")
        a.jcc("g", l_not_found)
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.mov_r32_r32("edx", "r9d")
        a.lea_r64_membase_disp("r8", "r10", 8)
        a.mov_r32_membase_disp("r9d", "rsp", 0x20)
        a.call("fn_mem_lastindexof")
        a.cmp_r32_imm("eax", 0xFFFFFFFF)
        a.jcc("e", l_not_found)

        a.mark(l_found)
        a.shl_r64_imm8("rax", 3)
        a.or_r64_imm8("rax", TAG_INT)
        a.jmp(l_done)

        a.mark(l_not_found)
        a.mov_rax_imm64(enc_int(-1))
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_startswith_function(self) -> None:
        """Emit fn_string_startswith(string, prefix) -> bool."""
        a = self.asm
        a.mark("fn_string_startswith")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_false = f"strsw_false_{lid}"
        l_true = f"strsw_true_{lid}"
        l_done = f"strsw_done_{lid}"

        a.mov_r64_r64("r8", "rcx")
        a.mov_r64_r64("r9", "rdx")
        a.mov_r64_r64("rax", "r8")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r64_r64("rax", "r9")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r8", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r9", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)

        a.cmp_r64_r64("r8", "r9")
        a.jcc("e", l_true)

        a.mov_r32_membase_disp("r10d", "r8", 4)
        a.mov_r32_membase_disp("r11d", "r9", 4)
        a.test_r32_r32("r11d", "r11d")
        a.jcc("e", l_true)
        a.cmp_r32_r32("r11d", "r10d")
        a.jcc("g", l_false)
        a.lea_r64_membase_disp("rcx", "r8", 8)
        a.lea_r64_membase_disp("rdx", "r9", 8)
        a.mov_r32_r32("r8d", "r11d")
        a.call("fn_mem_eq_bytes")
        a.jmp(l_done)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_endswith_function(self) -> None:
        """Emit fn_string_endswith(string, suffix) -> bool."""
        a = self.asm
        a.mark("fn_string_endswith")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_false = f"strew_false_{lid}"
        l_true = f"strew_true_{lid}"
        l_done = f"strew_done_{lid}"

        a.mov_r64_r64("r8", "rcx")
        a.mov_r64_r64("r9", "rdx")
        a.mov_r64_r64("rax", "r8")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r64_r64("rax", "r9")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r8", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r9", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)

        a.cmp_r64_r64("r8", "r9")
        a.jcc("e", l_true)

        a.mov_r32_membase_disp("r10d", "r8", 4)
        a.mov_r32_membase_disp("r11d", "r9", 4)
        a.test_r32_r32("r11d", "r11d")
        a.jcc("e", l_true)
        a.cmp_r32_r32("r11d", "r10d")
        a.jcc("g", l_false)
        a.lea_r64_membase_disp("rcx", "r8", 8)
        a.sub_r64_r64("r10", "r11")
        a.add_r64_r64("rcx", "r10")
        a.lea_r64_membase_disp("rdx", "r9", 8)
        a.mov_r32_r32("r8d", "r11d")
        a.call("fn_mem_eq_bytes")
        a.jmp(l_done)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.jmp(l_done)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_repeat_function(self) -> None:
        """Emit fn_string_repeat(string, count) -> string."""
        self.ensure_gc_data()
        a = self.asm
        a.mark("fn_string_repeat")
        a.sub_rsp_imm8(0x48)

        lid = self.new_label_id()
        l_fail = f"strrep_fail_{lid}"
        l_count_ok = f"strrep_count_ok_{lid}"
        l_count_pos = f"strrep_count_pos_{lid}"
        l_have_total = f"strrep_have_total_{lid}"
        l_loop = f"strrep_loop_{lid}"
        l_done = f"strrep_done_{lid}"

        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r11d", "rax", 0)
        a.cmp_r32_imm("r11d", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_membase_disp_r64("rsp", 0x20, "rax")
        a.mov_r32_membase_disp("r9d", "rax", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("ne", l_count_ok)
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_count_ok)
        a.mov_r64_r64("rax", "rdx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_INT)
        a.jcc("ne", l_fail)
        a.sar_r64_imm8("rax", 3)
        a.cmp_r64_imm("rax", 0)
        a.jcc("g", l_count_pos)
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_count_pos)
        a.cmp_r64_imm("rax", 0x7FFFFFFF)
        a.jcc("g", l_fail)

        a.mov_r64_r64("r10", "rax")
        a.mov_r64_r64("rax", "r9")
        a.imul_r64_r64("rax", "r10")
        a.cmp_r64_imm("rax", 0x7FFFFFFF)
        a.jcc("g", l_fail)
        a.mov_membase_disp_r32("rsp", 0x30, "eax")
        a.mark(l_have_total)

        # Preserve validation before sharing the immutable input for count one.
        a.cmp_r64_imm("r10", 1)
        a.jcc("ne", l_have_total + "_alloc")
        a.mov_r64_membase_disp("rax", "rsp", 0x20)
        a.jmp(l_done)
        a.mark(l_have_total + "_alloc")

        a.mov_r32_membase_disp("ecx", "rsp", 0x30)
        a.add_r32_imm("ecx", 9)
        a.call("fn_alloc")

        a.mov_r11_rax()
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp("edx", "rsp", 0x30)
        a.mov_membase_disp_r32("r11", 4, "edx")
        a.mov_membase_disp_r64("rsp", 0x38, "r11")

        # Seed once, then double the initialized prefix. Each chunk is no
        # larger than the prefix, so source and destination never overlap.
        # Copying cannot allocate; the result needs no extra GC temporary root.
        a.mov_r64_membase_disp("r10", "rsp", 0x20)
        a.mov_r32_membase_disp("r8d", "r10", 4)
        # A one-byte seed is a fill operation, including embedded NUL.
        a.cmp_r32_imm("r8d", 1)
        a.jcc("ne", l_loop + "_seed")
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.mov_r32_membase_disp("edx", "rsp", 0x30)
        a.movzx_r32_membase_disp("r8d", "r10", 8)
        a.call("fn_fill_bytes")
        a.jmp(l_loop + "_done")
        a.mark(l_loop + "_seed")
        a.mov_membase_disp_r32("rsp", 0x28, "r8d")
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.lea_r64_membase_disp("rdx", "r10", 8)
        a.call("fn_copy_bytes")
        a.mark(l_loop)
        a.mov_r32_membase_disp("eax", "rsp", 0x28)
        a.mov_r32_membase_disp("r8d", "rsp", 0x30)
        a.sub_r32_r32("r8d", "eax")
        a.cmp_r32_r32("r8d", "eax")
        a.jcc("be", l_loop + "_chunk")
        a.mov_r32_r32("r8d", "eax")
        a.mark(l_loop + "_chunk")
        a.mov_r64_membase_disp("r11", "rsp", 0x38)
        a.lea_r64_membase_disp("rdx", "r11", 8)
        a.mov_r64_r64("rcx", "rdx")
        a.add_r64_r64("rcx", "rax")
        a.add_r32_r32("eax", "r8d")
        a.mov_membase_disp_r32("rsp", 0x28, "eax")
        a.call("fn_copy_bytes")
        a.mov_r32_membase_disp("eax", "rsp", 0x28)
        a.mov_r32_membase_disp("edx", "rsp", 0x30)
        a.cmp_r32_r32("eax", "edx")
        a.jcc("b", l_loop)

        a.mark(l_loop + "_done")
        a.mov_r64_membase_disp("r11", "rsp", 0x38)
        a.mov_r32_membase_disp("r10d", "rsp", 0x30)
        a.lea_r64_membase_disp("rax", "r11", 8)
        a.add_r64_r64("rax", "r10")
        a.mov_membase_disp_imm8("rax", 0, 0)
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_rax_r11()
        a.add_rsp_imm8(0x48)
        a.ret()

    def emit_string_ltrim_ascii_function(self) -> None:
        """Emit fn_string_ltrim_ascii(string) -> string."""
        a = self.asm
        a.mark("fn_string_ltrim_ascii")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"strltrim_fail_{lid}"
        l_scan = f"strltrim_scan_{lid}"
        l_inc = f"strltrim_inc_{lid}"
        l_found = f"strltrim_found_{lid}"
        l_done = f"strltrim_done_{lid}"

        a.mov_r64_r64("r11", "rcx")
        a.mov_r64_r64("rax", "r11")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r11", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "r11", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_done + "_empty")
        a.xor_r32_r32("r8d", "r8d")
        a.mark(l_scan)
        a.cmp_r32_r32("r8d", "r9d")
        a.jcc("ge", l_found)
        a.lea_r64_mem_bis("rax", "r11", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.cmp_r32_imm("edx", 32)
        a.jcc("e", l_inc)
        a.cmp_r32_imm("edx", 9)
        a.jcc("e", l_inc)
        a.cmp_r32_imm("edx", 10)
        a.jcc("e", l_inc)
        a.cmp_r32_imm("edx", 13)
        a.jcc("ne", l_found)
        a.mark(l_inc)
        a.inc_r32("r8d")
        a.jmp(l_scan)

        a.mark(l_found)
        a.test_r32_r32("r8d", "r8d")
        a.jcc("e", l_done + "_same")
        a.cmp_r32_r32("r8d", "r9d")
        a.jcc("e", l_done + "_empty")
        a.mov_r64_r64("rcx", "r11")
        a.mov_r64_r64("rdx", "r8")
        a.shl_r64_imm8("rdx", 3)
        a.or_r64_imm8("rdx", TAG_INT)
        a.mov_r32_r32("r10d", "r9d")
        a.sub_r32_r32("r10d", "r8d")
        a.mov_r64_r64("r8", "r10")
        a.shl_r64_imm8("r8", 3)
        a.or_r64_imm8("r8", TAG_INT)
        a.call("fn_string_slice")
        a.jmp(l_done)

        a.mark(l_done + "_same")
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_rtrim_ascii_function(self) -> None:
        """Emit fn_string_rtrim_ascii(string) -> string."""
        a = self.asm
        a.mark("fn_string_rtrim_ascii")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"strrtrim_fail_{lid}"
        l_scan = f"strrtrim_scan_{lid}"
        l_dec = f"strrtrim_dec_{lid}"
        l_done = f"strrtrim_done_{lid}"

        a.mov_r64_r64("r11", "rcx")
        a.mov_r64_r64("rax", "r11")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r11", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "r11", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_done + "_empty")
        a.mov_r32_r32("r8d", "r9d")
        a.dec_r32("r8d")

        a.mark(l_scan)
        a.cmp_r32_imm("r8d", 0)
        a.jcc("l", l_done + "_empty")
        a.lea_r64_mem_bis("rax", "r11", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.cmp_r32_imm("edx", 32)
        a.jcc("e", l_dec)
        a.cmp_r32_imm("edx", 9)
        a.jcc("e", l_dec)
        a.cmp_r32_imm("edx", 10)
        a.jcc("e", l_dec)
        a.cmp_r32_imm("edx", 13)
        a.jcc("ne", l_done + "_check")
        a.mark(l_dec)
        a.dec_r32("r8d")
        a.jmp(l_scan)

        a.mark(l_done + "_check")
        a.mov_r32_r32("eax", "r9d")
        a.dec_r32("eax")
        a.cmp_r32_r32("r8d", "eax")
        a.jcc("e", l_done + "_same")
        a.mov_r64_r64("rcx", "r11")
        a.xor_r32_r32("edx", "edx")
        a.or_r64_imm8("rdx", TAG_INT)
        a.inc_r64("r8")
        a.shl_r64_imm8("r8", 3)
        a.or_r64_imm8("r8", TAG_INT)
        a.call("fn_string_slice")
        a.jmp(l_done)

        a.mark(l_done + "_same")
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_trim_ascii_function(self) -> None:
        """Emit fn_string_trim_ascii(string) -> string."""
        a = self.asm
        a.mark("fn_string_trim_ascii")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"strtrim_fail_{lid}"
        l_left = f"strtrim_left_{lid}"
        l_left_inc = f"strtrim_left_inc_{lid}"
        l_right = f"strtrim_right_{lid}"
        l_right_dec = f"strtrim_right_dec_{lid}"
        l_done = f"strtrim_done_{lid}"

        a.mov_r64_r64("r11", "rcx")
        a.mov_r64_r64("rax", "r11")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r11", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "r11", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_done + "_empty")
        a.xor_r32_r32("r8d", "r8d")

        a.mark(l_left)
        a.cmp_r32_r32("r8d", "r9d")
        a.jcc("ge", l_done + "_empty")
        a.lea_r64_mem_bis("rax", "r11", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.cmp_r32_imm("edx", 32)
        a.jcc("e", l_left_inc)
        a.cmp_r32_imm("edx", 9)
        a.jcc("e", l_left_inc)
        a.cmp_r32_imm("edx", 10)
        a.jcc("e", l_left_inc)
        a.cmp_r32_imm("edx", 13)
        a.jcc("ne", l_right)
        a.mark(l_left_inc)
        a.inc_r32("r8d")
        a.jmp(l_left)

        a.mark(l_right)
        a.mov_r32_r32("r10d", "r9d")
        a.dec_r32("r10d")
        a.mark(l_right + "_loop")
        a.cmp_r32_r32("r10d", "r8d")
        a.jcc("l", l_done + "_empty")
        a.lea_r64_mem_bis("rax", "r11", "r10", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.cmp_r32_imm("edx", 32)
        a.jcc("e", l_right_dec)
        a.cmp_r32_imm("edx", 9)
        a.jcc("e", l_right_dec)
        a.cmp_r32_imm("edx", 10)
        a.jcc("e", l_right_dec)
        a.cmp_r32_imm("edx", 13)
        a.jcc("ne", l_done + "_check")
        a.mark(l_right_dec)
        a.dec_r32("r10d")
        a.jmp(l_right + "_loop")

        a.mark(l_done + "_check")
        a.test_r32_r32("r8d", "r8d")
        a.jcc("ne", l_done + "_slice")
        a.mov_r32_r32("eax", "r9d")
        a.dec_r32("eax")
        a.cmp_r32_r32("r10d", "eax")
        a.jcc("e", l_done + "_same")

        a.mark(l_done + "_slice")
        a.mov_r64_r64("rcx", "r11")
        a.mov_r64_r64("rdx", "r8")
        a.shl_r64_imm8("rdx", 3)
        a.or_r64_imm8("rdx", TAG_INT)
        a.mov_r64_r64("rax", "r10")
        a.sub_r64_r64("rax", "r8")
        a.inc_r64("rax")
        a.mov_r64_r64("r8", "rax")
        a.shl_r64_imm8("r8", 3)
        a.or_r64_imm8("r8", TAG_INT)
        a.call("fn_string_slice")
        a.jmp(l_done)

        a.mark(l_done + "_same")
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_is_blank_ascii_function(self) -> None:
        """Emit fn_string_is_blank_ascii(string) -> bool."""
        a = self.asm
        a.mark("fn_string_is_blank_ascii")

        lid = self.new_label_id()
        l_false = f"strblank_false_{lid}"
        l_true = f"strblank_true_{lid}"
        l_loop = f"strblank_loop_{lid}"

        a.mov_r64_r64("r8", "rcx")
        a.mov_r64_r64("rax", "r8")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r8", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("r9d", "r8", 4)
        a.xor_r32_r32("ecx", "ecx")
        a.mark(l_loop)
        a.cmp_r32_r32("ecx", "r9d")
        a.jcc("ge", l_true)
        a.lea_r64_mem_bis("rax", "r8", "rcx", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.cmp_r32_imm("edx", 32)
        a.jcc("e", l_loop + "_next")
        a.cmp_r32_imm("edx", 9)
        a.jcc("e", l_loop + "_next")
        a.cmp_r32_imm("edx", 10)
        a.jcc("e", l_loop + "_next")
        a.cmp_r32_imm("edx", 13)
        a.jcc("ne", l_false)
        a.mark(l_loop + "_next")
        a.inc_r32("ecx")
        a.jmp(l_loop)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))
        a.ret()

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))
        a.ret()

    def emit_string_reverse_function(self) -> None:
        """Emit fn_string_reverse(string) -> string."""
        self.ensure_gc_data()
        a = self.asm
        a.mark("fn_string_reverse")
        a.sub_rsp_imm8(0x38)

        lid = self.new_label_id()
        l_fail = f"strrev_fail_{lid}"
        l_loop = f"strrev_loop_{lid}"
        l_done = f"strrev_done_{lid}"

        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r11d", "rax", 0)
        a.cmp_r32_imm("r11d", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "rax", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_done + "_empty")
        a.cmp_r32_imm("r9d", 1)
        a.jcc("e", l_done + "_same")

        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_membase_disp_r64("rsp", 0x20, "rax")
        a.mov_membase_disp_r32("rsp", 0x28, "r9d")
        a.mov_r32_r32("ecx", "r9d")
        a.add_r32_imm("ecx", 9)
        a.call("fn_alloc")

        a.mov_r11_rax()
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp("edx", "rsp", 0x28)
        a.mov_membase_disp_r32("r11", 4, "edx")
        a.mov_membase_disp_r64("rsp", 0x30, "r11")
        a.xor_r32_r32("r8d", "r8d")

        a.mark(l_loop)
        a.mov_r32_membase_disp("eax", "rsp", 0x28)
        a.cmp_r32_r32("r8d", "eax")
        a.jcc("ge", l_loop + "_done")
        a.mov_r32_r32("r10d", "eax")
        a.dec_r32("r10d")
        a.sub_r32_r32("r10d", "r8d")
        a.mov_r64_membase_disp("r11", "rsp", 0x20)
        a.lea_r64_mem_bis("rax", "r11", "r10", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.mov_r64_membase_disp("r11", "rsp", 0x30)
        a.lea_r64_mem_bis("rax", "r11", "r8", 1, 8)
        a.mov_membase_disp_r8("rax", 0, "dl")
        a.inc_r32("r8d")
        a.jmp(l_loop)

        a.mark(l_loop + "_done")
        a.mov_r64_membase_disp("r11", "rsp", 0x30)
        a.mov_r32_membase_disp("r10d", "rsp", 0x28)
        a.lea_r64_membase_disp("rax", "r11", 8)
        a.add_r64_r64("rax", "r10")
        a.mov_membase_disp_imm8("rax", 0, 0)
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_done + "_same")
        a.mov_r64_r64("rax", "rcx")
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_string_to_lower_ascii_function(self) -> None:
        """Emit fn_string_to_lower_ascii(string) -> string."""
        self.ensure_gc_data()
        a = self.asm
        a.mark("fn_string_to_lower_ascii")
        a.sub_rsp_imm8(0x38)

        lid = self.new_label_id()
        l_fail = f"strlower_fail_{lid}"
        l_scan = f"strlower_scan_{lid}"
        l_has_change = f"strlower_has_change_{lid}"
        l_loop = f"strlower_loop_{lid}"
        l_done = f"strlower_done_{lid}"

        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r11d", "rax", 0)
        a.cmp_r32_imm("r11d", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "rax", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_done + "_empty")

        a.xor_r32_r32("r8d", "r8d")
        a.mark(l_scan)
        a.cmp_r32_r32("r8d", "r9d")
        a.jcc("ge", l_done + "_same")
        a.lea_r64_mem_bis("r10", "rax", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "r10", 0)
        a.cmp_r32_imm("edx", 65)
        a.jcc("b", l_scan + "_next")
        a.cmp_r32_imm("edx", 90)
        a.jcc("be", l_has_change)
        a.mark(l_scan + "_next")
        a.inc_r32("r8d")
        a.jmp(l_scan)

        a.mark(l_has_change)
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_membase_disp_r64("rsp", 0x20, "rax")
        a.mov_membase_disp_r32("rsp", 0x28, "r9d")
        a.mov_r32_r32("ecx", "r9d")
        a.add_r32_imm("ecx", 9)
        a.call("fn_alloc")
        a.mov_r11_rax()
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp("edx", "rsp", 0x28)
        a.mov_membase_disp_r32("r11", 4, "edx")
        a.mov_membase_disp_r64("rsp", 0x30, "r11")
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.mov_r64_membase_disp("rdx", "rsp", 0x20)
        a.lea_r64_membase_disp("rdx", "rdx", 8)
        a.mov_r32_membase_disp("r8d", "rsp", 0x28)
        a.call("fn_copy_bytes")
        a.xor_r32_r32("r8d", "r8d")

        a.mark(l_loop)
        a.mov_r32_membase_disp("eax", "rsp", 0x28)
        a.cmp_r32_r32("r8d", "eax")
        a.jcc("ge", l_loop + "_done")
        a.mov_r64_membase_disp("r11", "rsp", 0x30)
        a.lea_r64_mem_bis("r10", "r11", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "r10", 0)
        a.cmp_r32_imm("edx", 65)
        a.jcc("b", l_loop + "_next")
        a.cmp_r32_imm("edx", 90)
        a.jcc("a", l_loop + "_next")
        a.add_r32_imm("edx", 32)
        a.mov_membase_disp_r8("r10", 0, "dl")
        a.mark(l_loop + "_next")
        a.inc_r32("r8d")
        a.jmp(l_loop)

        a.mark(l_loop + "_done")
        a.mov_r64_membase_disp("r11", "rsp", 0x30)
        a.mov_r32_membase_disp("r10d", "rsp", 0x28)
        a.lea_r64_membase_disp("rax", "r11", 8)
        a.add_r64_r64("rax", "r10")
        a.mov_membase_disp_imm8("rax", 0, 0)
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_done + "_same")
        a.mov_r64_r64("rax", "rcx")
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_string_to_upper_ascii_function(self) -> None:
        """Emit fn_string_to_upper_ascii(string) -> string."""
        self.ensure_gc_data()
        a = self.asm
        a.mark("fn_string_to_upper_ascii")
        a.sub_rsp_imm8(0x38)

        lid = self.new_label_id()
        l_fail = f"strupper_fail_{lid}"
        l_scan = f"strupper_scan_{lid}"
        l_has_change = f"strupper_has_change_{lid}"
        l_loop = f"strupper_loop_{lid}"
        l_done = f"strupper_done_{lid}"

        a.mov_r64_r64("rax", "rcx")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r11d", "rax", 0)
        a.cmp_r32_imm("r11d", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "rax", 4)
        a.test_r32_r32("r9d", "r9d")
        a.jcc("e", l_done + "_empty")

        a.xor_r32_r32("r8d", "r8d")
        a.mark(l_scan)
        a.cmp_r32_r32("r8d", "r9d")
        a.jcc("ge", l_done + "_same")
        a.lea_r64_mem_bis("r10", "rax", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "r10", 0)
        a.cmp_r32_imm("edx", 97)
        a.jcc("b", l_scan + "_next")
        a.cmp_r32_imm("edx", 122)
        a.jcc("be", l_has_change)
        a.mark(l_scan + "_next")
        a.inc_r32("r8d")
        a.jmp(l_scan)

        a.mark(l_has_change)
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_membase_disp_r64("rsp", 0x20, "rax")
        a.mov_membase_disp_r32("rsp", 0x28, "r9d")
        a.mov_r32_r32("ecx", "r9d")
        a.add_r32_imm("ecx", 9)
        a.call("fn_alloc")
        a.mov_r11_rax()
        a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp("edx", "rsp", 0x28)
        a.mov_membase_disp_r32("r11", 4, "edx")
        a.mov_membase_disp_r64("rsp", 0x30, "r11")
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.mov_r64_membase_disp("rdx", "rsp", 0x20)
        a.lea_r64_membase_disp("rdx", "rdx", 8)
        a.mov_r32_membase_disp("r8d", "rsp", 0x28)
        a.call("fn_copy_bytes")
        a.xor_r32_r32("r8d", "r8d")

        a.mark(l_loop)
        a.mov_r32_membase_disp("eax", "rsp", 0x28)
        a.cmp_r32_r32("r8d", "eax")
        a.jcc("ge", l_loop + "_done")
        a.mov_r64_membase_disp("r11", "rsp", 0x30)
        a.lea_r64_mem_bis("r10", "r11", "r8", 1, 8)
        a.movzx_r32_membase_disp("edx", "r10", 0)
        a.cmp_r32_imm("edx", 97)
        a.jcc("b", l_loop + "_next")
        a.cmp_r32_imm("edx", 122)
        a.jcc("a", l_loop + "_next")
        a.sub_r32_imm("edx", 32)
        a.mov_membase_disp_r8("r10", 0, "dl")
        a.mark(l_loop + "_next")
        a.inc_r32("r8d")
        a.jmp(l_loop)

        a.mark(l_loop + "_done")
        a.mov_r64_membase_disp("r11", "rsp", 0x30)
        a.mov_r32_membase_disp("r10d", "rsp", 0x28)
        a.lea_r64_membase_disp("rax", "r11", 8)
        a.add_r64_r64("rax", "r10")
        a.mov_membase_disp_imm8("rax", 0, 0)
        a.mov_rax_r11()
        a.jmp(l_done)

        a.mark(l_done + "_same")
        a.mov_r64_r64("rax", "rcx")
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_string_eq_ignore_case_ascii_function(self) -> None:
        """Emit fn_string_eq_ignore_case_ascii(a, b) -> bool."""
        a = self.asm
        a.mark("fn_string_eq_ignore_case_ascii")
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_false = f"streqic_false_{lid}"
        l_true = f"streqic_true_{lid}"
        l_loop = f"streqic_loop_{lid}"
        l_done = f"streqic_done_{lid}"

        a.mov_r64_r64("r8", "rcx")
        a.mov_r64_r64("r9", "rdx")
        a.mov_r64_r64("rax", "r8")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r64_r64("rax", "r9")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r8", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)
        a.mov_r32_membase_disp("eax", "r9", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_false)
        a.cmp_r64_r64("r8", "r9")
        a.jcc("e", l_true)
        a.mov_r32_membase_disp("r10d", "r8", 4)
        a.mov_r32_membase_disp("r11d", "r9", 4)
        a.cmp_r32_r32("r10d", "r11d")
        a.jcc("ne", l_false)
        a.xor_r32_r32("ecx", "ecx")

        a.mark(l_loop)
        a.cmp_r32_r32("ecx", "r10d")
        a.jcc("ge", l_true)
        a.lea_r64_mem_bis("rax", "r8", "rcx", 1, 8)
        a.movzx_r32_membase_disp("edx", "rax", 0)
        a.cmp_r32_imm("edx", 65)
        a.jcc("b", l_loop + "_aok")
        a.cmp_r32_imm("edx", 90)
        a.jcc("a", l_loop + "_aok")
        a.add_r32_imm("edx", 32)
        a.mark(l_loop + "_aok")
        a.lea_r64_mem_bis("rax", "r9", "rcx", 1, 8)
        a.movzx_r32_membase_disp("eax", "rax", 0)
        a.cmp_r32_imm("eax", 65)
        a.jcc("b", l_loop + "_bok")
        a.cmp_r32_imm("eax", 90)
        a.jcc("a", l_loop + "_bok")
        a.add_r32_imm("eax", 32)
        a.mark(l_loop + "_bok")
        a.cmp_r32_r32("eax", "edx")
        a.jcc("ne", l_false)
        a.inc_r32("ecx")
        a.jmp(l_loop)

        a.mark(l_true)
        a.mov_rax_imm64(enc_bool(True))
        a.jmp(l_done)

        a.mark(l_false)
        a.mov_rax_imm64(enc_bool(False))

        a.mark(l_done)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_string_join_function(self) -> None:
        """Emit fn_string_join(array<string>, sep) -> string."""
        self.ensure_gc_data()
        a = self.asm
        a.mark("fn_string_join")
        a.push_reg("rbx")
        a.push_reg("r13")
        a.push_reg("r14")
        a.sub_rsp_imm8(0x40)

        lid = self.new_label_id()
        l_fail = f"strjoin_fail_{lid}"
        l_len_loop = f"strjoin_len_loop_{lid}"
        l_copy_loop = f"strjoin_copy_loop_{lid}"
        l_done = f"strjoin_done_{lid}"

        a.mov_r64_r64("r8", "rcx")
        a.mov_r64_r64("r9", "rdx")
        a.mov_r64_r64("rax", "r8")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.movzx_r32_membase_disp("eax", "r8", 0)
        a.cmp_r32_imm("eax", OBJ_ARRAY)
        a.jcc("e", l_done + "_arr_ok")
        a.cmp_r32_imm("eax", OBJ_ARRAY_IMM)
        a.jcc("ne", l_fail)
        a.mark(l_done + "_arr_ok")
        a.mov_r64_r64("rax", "r9")
        a.and_r64_imm("rax", 7)
        a.cmp_r64_imm("rax", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("eax", "r9", 0)
        a.cmp_r32_imm("eax", OBJ_STRING)
        a.jcc("ne", l_fail)

        a.mov_rip_qword_r8("gc_tmp2")
        a.mov_rip_qword_r9("gc_tmp3")
        a.mov_membase_disp_r64("rsp", 0x20, "r8")
        a.mov_membase_disp_r64("rsp", 0x28, "r9")

        a.mov_r32_membase_disp("r10d", "r8", 4)
        a.test_r32_r32("r10d", "r10d")
        a.jcc("e", l_done + "_empty")
        a.mov_r32_membase_disp("r11d", "r9", 4)
        a.xor_r32_r32("ecx", "ecx")
        a.xor_r32_r32("eax", "eax")

        a.mark(l_len_loop)
        a.cmp_r32_r32("ecx", "r10d")
        a.jcc("ge", l_len_loop + "_done")
        a.mov_r64_mem_bis("rdx", "r8", "rcx", 8, 8)
        a.mov_r64_r64("r9", "rdx")
        a.and_r64_imm("r9", 7)
        a.cmp_r64_imm("r9", TAG_PTR)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("r9d", "rdx", 0)
        a.cmp_r32_imm("r9d", OBJ_STRING)
        a.jcc("ne", l_fail)
        a.mov_r32_membase_disp("edx", "rdx", 4)
        a.add_r32_r32("eax", "edx")
        a.cmp_r32_imm("ecx", 0)
        a.jcc("e", l_len_loop + "_next")
        a.mov_r64_membase_disp("rdx", "rsp", 0x28)
        a.mov_r32_membase_disp("edx", "rdx", 4)
        a.add_r32_r32("eax", "edx")
        a.mark(l_len_loop + "_next")
        a.cmp_r32_imm("eax", 0x7FFFFFFF)
        a.jcc("g", l_fail)
        a.inc_r32("ecx")
        a.mov_r64_membase_disp("r8", "rsp", 0x20)
        a.jmp(l_len_loop)

        a.mark(l_len_loop + "_done")
        a.test_r32_r32("eax", "eax")
        a.jcc("e", l_done + "_empty")
        # Only share after validating the separator and every array element.
        a.mov_r64_membase_disp("r8", "rsp", 0x20)
        a.mov_r32_membase_disp("r10d", "r8", 4)
        a.cmp_r32_imm("r10d", 1)
        a.jcc("ne", l_len_loop + "_many")
        a.mov_r64_membase_disp("rax", "r8", 8)
        a.jmp(l_done)
        a.mark(l_len_loop + "_many")
        a.mov_membase_disp_r32("rsp", 0x30, "eax")
        a.mov_r32_r32("ecx", "eax")
        a.add_r32_imm("ecx", 9)
        a.call("fn_alloc")

        a.mov_r64_r64("r14", "rax")
        a.mov_membase_disp_imm32("r14", 0, OBJ_STRING, qword=False)
        a.mov_r32_membase_disp("edx", "rsp", 0x30)
        a.mov_membase_disp_r32("r14", 4, "edx")
        a.xor_r64_r64("r13", "r13")
        a.xor_r32_r32("ebx", "ebx")

        a.mark(l_copy_loop)
        a.mov_r64_membase_disp("r8", "rsp", 0x20)
        a.mov_r32_membase_disp("r10d", "r8", 4)
        a.cmp_r32_r32("ebx", "r10d")
        a.jcc("ge", l_copy_loop + "_done")

        a.cmp_r32_imm("ebx", 0)
        a.jcc("e", l_copy_loop + "_no_sep")
        a.mov_r64_membase_disp("rdx", "rsp", 0x28)
        a.mov_r32_membase_disp("r10d", "rdx", 4)
        a.test_r32_r32("r10d", "r10d")
        a.jcc("e", l_copy_loop + "_no_sep")
        a.mov_membase_disp_r32("rsp", 0x30, "r10d")
        a.lea_r64_membase_disp("rcx", "r14", 8)
        a.add_r64_r64("rcx", "r13")
        a.lea_r64_membase_disp("rdx", "rdx", 8)
        a.mov_r32_r32("r8d", "r10d")
        a.call("fn_copy_bytes")
        a.mov_r32_membase_disp("r10d", "rsp", 0x30)
        a.add_r64_r64("r13", "r10")
        a.mark(l_copy_loop + "_no_sep")

        a.mov_r64_membase_disp("r8", "rsp", 0x20)
        a.mov_r64_mem_bis("rdx", "r8", "rbx", 8, 8)
        a.mov_r32_membase_disp("r10d", "rdx", 4)
        a.test_r32_r32("r10d", "r10d")
        a.jcc("e", l_copy_loop + "_next")
        a.mov_membase_disp_r32("rsp", 0x30, "r10d")
        a.lea_r64_membase_disp("rcx", "r14", 8)
        a.add_r64_r64("rcx", "r13")
        a.lea_r64_membase_disp("rdx", "rdx", 8)
        a.mov_r32_r32("r8d", "r10d")
        a.call("fn_copy_bytes")
        a.mov_r32_membase_disp("r10d", "rsp", 0x30)
        a.add_r64_r64("r13", "r10")
        a.mark(l_copy_loop + "_next")
        a.inc_r32("ebx")
        a.jmp(l_copy_loop)

        a.mark(l_copy_loop + "_done")
        a.lea_r64_membase_disp("rax", "r14", 8)
        a.add_r64_r64("rax", "r13")
        a.mov_membase_disp_imm8("rax", 0, 0)
        a.mov_r64_r64("rax", "r14")
        a.jmp(l_done)

        a.mark(l_done + "_empty")
        a.lea_rax_rip("obj_empty_string")
        a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())

        a.mark(l_done)
        a.mov_r11_rax()
        a.mov_rax_imm64(enc_void())
        a.mov_rip_qword_rax("gc_tmp2")
        a.mov_rip_qword_rax("gc_tmp3")
        a.mov_rax_r11()
        a.add_rsp_imm8(0x40)
        a.pop_reg("r14")
        a.pop_reg("r13")
        a.pop_reg("rbx")
        a.ret()

    def emit_array_add_function(self) -> None:
        """
        Emit fn_add_array(a,b) -> concatenated array.

        - Expects RCX/RDX to be TAG_PTR arrays.
        - Allocates OBJ_ARRAY with totalLen elements.
        - Copies elements from both arrays using a counted loop.

        Correctness requirements:
        - Allocation size must be 8 + totalLen*8 bytes (type/len + elements).
        - Array elements must be tagged values; the GC scans them in emit_gc_collect_function.

Returns:
    Emits or overwrites the `fn_add_array` helper.
"""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_add_array')

        # 32B shadow + 24B locals (alignment)
        a.sub_rsp_imm8(0x38)

        # Root arr1/arr2 for GC (stack locals are NOT scanned)
        a.mov_r64_r64("rax", "rcx")  # mov rax,rcx
        a.mov_rip_qword_rax('gc_tmp2')
        a.mov_rip_qword_rdx('gc_tmp3')

        # save arr1/arr2
        a.mov_membase_disp_r64("rsp", 32, "rcx")  # mov [rsp+0x20],rcx
        a.mov_membase_disp_r64("rsp", 40, "rdx")  # mov [rsp+0x28],rdx

        # r8d=len1, r9d=len2
        a.mov_r32_membase_disp("r8d", "rcx", 4)  # mov r8d,[rcx+4]
        a.mov_r32_membase_disp("r9d", "rdx", 4)  # mov r9d,[rdx+4]

        # eax = totalLen
        a.mov_r32_r32("eax", "r8d")  # mov eax,r8d
        a.add_r32_r32("eax", "r9d")  # add eax,r9d
        a.mov_membase_disp_r32("rsp", 48, "eax")  # mov [rsp+0x30],eax

        # Output stays pointer-free only when both inputs are pointer-free arrays.
        lid = self.new_label_id()
        l_store_out_type = f"addarr_store_out_type_{lid}"
        a.mov_r32_imm32("eax", OBJ_ARRAY)
        a.movzx_r32_membase_disp("r10d", "rcx", 0)
        a.cmp_r32_imm("r10d", OBJ_ARRAY_IMM)
        a.jcc("ne", l_store_out_type)
        a.movzx_r32_membase_disp("r10d", "rdx", 0)
        a.cmp_r32_imm("r10d", OBJ_ARRAY_IMM)
        a.jcc("ne", l_store_out_type)
        a.mov_r32_imm32("eax", OBJ_ARRAY_IMM)
        a.mark(l_store_out_type)
        a.mov_membase_disp_r32("rsp", 52, "eax")

        # rcx = sizeBytes = 8 + totalLen*8
        a.mov_r32_membase_disp("ecx", "rsp", 48)  # totalLen
        a.shl_r64_imm8("rcx", 3)  # shl rcx,3
        a.add_r64_imm("rcx", 8)  # add rcx,8

        a.call('fn_alloc')

        # rdx = base
        a.mov_rdx_rax()

        # header
        a.mov_r32_membase_disp("ecx", "rsp", 52)  # mov ecx,[rsp+0x34]
        a.mov_membase_disp_r32("rdx", 0, "ecx")
        a.mov_r32_membase_disp("ecx", "rsp", 48)  # mov ecx,[rsp+0x30]
        a.mov_membase_disp_r32("rdx", 4, "ecx")  # mov [rdx+4],ecx

        # reload arr1/arr2 pointers
        a.mov_r64_membase_disp("r10", "rsp", 32)  # mov r10,[rsp+0x20]
        a.mov_r64_membase_disp("r11", "rsp", 40)  # mov r11,[rsp+0x28]

        a.mov_membase_disp_r64("rsp", 48, "rdx")
        a.lea_r64_membase_disp("rcx", "rdx", 8)
        a.lea_r64_membase_disp("rdx", "r10", 8)
        a.mov_r32_membase_disp("r8d", "r10", 4)
        a.shl_r32_imm8("r8d", 3)
        a.call('fn_copy_bytes')

        a.mov_r64_membase_disp("rdx", "rsp", 48)
        a.mov_r64_membase_disp("r10", "rsp", 32)
        a.mov_r64_membase_disp("r11", "rsp", 40)
        a.lea_r64_membase_disp("rcx", "rdx", 8)
        a.mov_r32_membase_disp("eax", "r10", 4)
        a.shl_r32_imm8("eax", 3)
        a.add_r64_r64("rcx", "rax")
        a.lea_r64_membase_disp("rdx", "r11", 8)
        a.mov_r32_membase_disp("r8d", "r11", 4)
        a.shl_r32_imm8("r8d", 3)
        a.call('fn_copy_bytes')

        # return base in rax
        a.mov_r64_membase_disp("rax", "rsp", 48)

        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_bytes_alloc_function(self) -> None:
        """
        Emit fn_bytes_alloc(len_u32, fill_u8) -> OBJ_BYTES*

        ABI:
          RCX = length (u32, must be >= 0)
          RDX = fill byte (uses low 8 bits)
        Returns:
          RAX = pointer to OBJ_BYTES (TAG_PTR)
        """
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_bytes_alloc')

        lid = self.new_label_id()
        l_nonempty = f"bytes_alloc_nonempty_{lid}"
        a.test_r32_r32("ecx", "ecx")
        a.jcc('ne', l_nonempty)
        a.lea_rax_rip('obj_empty_bytes')
        a.ret()
        a.mark(l_nonempty)

        # 32B shadow + 24B locals (alignment)
        a.sub_rsp_imm8(0x38)

        # locals:
        #   [rsp+0x20] len (u32)
        #   [rsp+0x24] fill (u8 in low byte)
        a.mov_membase_disp_r32("rsp", 0x20, "ecx")
        a.mov_membase_disp_r32("rsp", 0x24, "edx")

        # rcx = alloc payload bytes = 8 + len
        a.mov_r32_membase_disp("ecx", "rsp", 0x20)
        a.add_r32_imm("ecx", 8)
        a.call('fn_alloc')

        # r11 = base
        a.mov_r11_rax()

        # header
        a.mov_membase_disp_imm32("r11", 0, OBJ_BYTES, qword=False)
        a.mov_r32_membase_disp("ecx", "rsp", 0x20)
        a.mov_membase_disp_r32("r11", 4, "ecx")

        a.mov_membase_disp_r64("rsp", 0x28, "r11")
        a.lea_r64_membase_disp("rcx", "r11", 8)
        a.mov_r32_membase_disp("edx", "rsp", 0x20)
        a.mov_r8_membase_disp("r8b", "rsp", 0x24)
        a.call('fn_fill_bytes')
        a.mov_r64_membase_disp("r11", "rsp", 0x28)

        a.mov_rax_r11()
        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_bytes_add_function(self) -> None:
        """
        Emit fn_add_bytes(a,b) -> concatenated bytes.

        - Expects RCX/RDX to be TAG_PTR to OBJ_BYTES.
        - Allocates OBJ_BYTES with totalLen bytes.
        - Copies payload using rep movsb.

        Correctness requirements:
        - Allocation size must be 8 + totalLen bytes (type/len + payload).
        - Payload contains raw bytes (no GC pointers).

Returns:
    Emits or overwrites the `fn_bytes_add` helper.
"""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_add_bytes')

        # 32B shadow + 24B locals (alignment)
        a.sub_rsp_imm8(0x38)

        # Root b1/b2 for GC (stack locals are NOT scanned)
        a.mov_r64_r64("rax", "rcx")
        a.mov_rip_qword_rax('gc_tmp2')
        a.mov_rip_qword_rdx('gc_tmp3')

        # save b1/b2
        a.mov_membase_disp_r64("rsp", 0x20, "rcx")
        a.mov_membase_disp_r64("rsp", 0x28, "rdx")

        # r8d=len1, r9d=len2
        a.mov_r32_membase_disp("r8d", "rcx", 4)
        a.mov_r32_membase_disp("r9d", "rdx", 4)

        # eax = totalLen
        a.mov_r32_r32("eax", "r8d")
        a.add_r32_r32("eax", "r9d")
        a.mov_membase_disp_r32("rsp", 0x30, "eax")

        l_nonempty = f"addbytes_nonempty_{self.new_label_id()}"
        a.cmp_r32_imm("eax", 0)
        a.jcc('ne', l_nonempty)
        a.lea_rax_rip('obj_empty_bytes')
        a.add_rsp_imm8(0x38)
        a.ret()
        a.mark(l_nonempty)

        # rcx = sizeBytes = 8 + totalLen
        a.mov_r32_r32("ecx", "eax")
        a.add_r32_imm("ecx", 8)
        a.call('fn_alloc')

        # rdx = base
        a.mov_rdx_rax()

        # header
        a.mov_membase_disp_imm32("rdx", 0, OBJ_BYTES, qword=False)
        a.mov_r32_membase_disp("ecx", "rsp", 0x30)
        a.mov_membase_disp_r32("rdx", 4, "ecx")

        # reload b1/b2 pointers
        a.mov_r64_membase_disp("r10", "rsp", 0x20)
        a.mov_r64_membase_disp("r11", "rsp", 0x28)

        # NOTE: r8/r9 are volatile across CALLs on Win64 ABI.
        # We used r8d/r9d before the fn_alloc call to compute totalLen,
        # but must reload them now for the copy counts.
        a.mov_r32_membase_disp("r8d", "r10", 4)  # len1
        a.mov_r32_membase_disp("r9d", "r11", 4)  # len2

        a.mov_membase_disp_r64("rsp", 0x30, "rdx")
        a.lea_r64_membase_disp("rcx", "rdx", 8)
        a.lea_r64_membase_disp("rdx", "r10", 8)
        a.mov_r32_r32("r8d", "r8d")
        a.call('fn_copy_bytes')

        a.mov_r64_membase_disp("rdx", "rsp", 0x30)
        a.mov_r64_membase_disp("r10", "rsp", 0x20)
        a.mov_r64_membase_disp("r11", "rsp", 0x28)
        a.lea_r64_membase_disp("rcx", "rdx", 8)
        a.mov_r32_membase_disp("eax", "r10", 4)
        a.add_r64_r64("rcx", "rax")
        a.lea_r64_membase_disp("rdx", "r11", 8)
        a.mov_r32_membase_disp("r8d", "r11", 4)
        a.call('fn_copy_bytes')

        # return base in rax
        a.mov_r64_membase_disp("rax", "rsp", 0x30)

        a.add_rsp_imm8(0x38)
        a.ret()

    def emit_bytes_eq_function(self) -> None:
        """Emit fn_bytes_eq(a,b) -> bool (value equality by content).

        Semantics:
        - If both args are OBJ_BYTES, compare length and payload bytes.
        - Otherwise return false.

        ABI:
          RCX = a (Value)
          RDX = b (Value)
          RAX = TAG_BOOL

Returns:
    Emits or overwrites the `fn_bytes_eq` helper.
"""
        a = self.asm
        a.mark('fn_bytes_eq')

        # Keep Win64 ABI stack alignment even though we don't call out.
        a.sub_rsp_imm8(0x28)

        lid = self.new_label_id()
        l_fail = f"beq_fail_{lid}"
        l_ok = f"beq_ok_{lid}"

        # ---- type checks: both must be TAG_PTR to OBJ_BYTES ----
        # a in r8, b in r9
        a.mov_r64_r64('r8', 'rcx')
        a.mov_r64_r64('r9', 'rdx')
        a.cmp_r64_r64('r8', 'r9')
        a.jcc('e', l_ok)

        # tag check a
        a.mov_r64_r64('rax', 'r8')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)
        # tag check b
        a.mov_r64_r64('rax', 'r9')
        a.and_r64_imm('rax', 7)
        a.cmp_r64_imm('rax', TAG_PTR)
        a.jcc('ne', l_fail)

        # type check a
        a.mov_r32_membase_disp('eax', 'r8', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)
        # type check b
        a.mov_r32_membase_disp('eax', 'r9', 0)
        a.cmp_r32_imm('eax', OBJ_BYTES)
        a.jcc('ne', l_fail)

        # len1 in r10d, len2 in r11d
        a.mov_r32_membase_disp('r10d', 'r8', 4)
        a.mov_r32_membase_disp('r11d', 'r9', 4)
        a.cmp_r32_r32('r10d', 'r11d')
        a.jcc('ne', l_fail)

        a.test_r32_r32('r10d', 'r10d')
        a.jcc('e', l_ok)
        a.lea_r64_membase_disp('rcx', 'r8', 8)
        a.lea_r64_membase_disp('rdx', 'r9', 8)
        a.mov_r32_r32('r8d', 'r10d')
        a.call('fn_mem_eq_bytes')
        a.cmp_rax_imm32(enc_bool(True))
        a.jcc('ne', l_fail)

        # equal
        a.mark(l_ok)
        a.xor_r32_r32('eax', 'eax')
        a.inc_r32('eax')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_BOOL)
        a.add_rsp_imm8(0x28)
        a.ret()

        # not equal / unsupported
        a.mark(l_fail)
        a.xor_r32_r32('eax', 'eax')
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_BOOL)
        a.add_rsp_imm8(0x28)
        a.ret()

    def emit_slice_function(self) -> None:
        """Emit the copying bytes slice builtin."""
        self._emit_slice_function(False)

    def emit_decode_slice_function(self) -> None:
        """Fuse decode(slice(...)), preserving strict slice validation and roots."""
        self._emit_slice_function(True)

    def _emit_slice_function(self, decode_result: bool) -> None:
        """Emit a checked bytes-range copy, optionally as a decoded string.

        Semantics (strict):
        - Only supports bytes for now.
        - off may be negative (like indexing): off < 0 => off += len(bytes)
        - Requires: 0 <= off <= srcLen and 0 <= len and off+len <= srcLen
        - Returns VOID on any type/bounds error.

        ABI:
          RCX = src value
          RDX = off (Value)
          R8  = len (Value)
          RAX = OBJ_BYTES* or OBJ_STRING* (TAG_PTR), or VOID

Returns:
    Emits `fn_slice` or the internal fused `fn_decode_slice` helper.
"""
        self.ensure_gc_data()
        a = self.asm
        a.mark('fn_decode_slice' if decode_result else 'fn_slice')

        # Preserve nonvolatile regs we use (Win64 ABI)
        a.push_reg('rsi')
        a.push_reg('rdi')

        # 32B shadow + 40B locals (alignment)
        a.sub_rsp_imm8(0x48)

        lid = self.new_label_id()
        l_fail = f"slice_fail_{lid}"
        l_done = f"slice_done_{lid}"
        l_off_nonneg = f"slice_off_nonneg_{lid}"

        # --- type check src: must be TAG_PTR to OBJ_BYTES ---
        a.mov_r64_r64('rax', 'rcx')

        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', l_fail)

        # IMPORTANT: do NOT clobber RDX here (it holds the 2nd argument: off Value).
        # Using EDX would zero-extend into RDX and destroy the argument, causing slice()
        # to always fail its tag checks and return void.
        a.mov_r32_membase_disp('r11d', 'rax', 0)
        a.cmp_r32_imm('r11d', OBJ_BYTES)
        a.jcc('ne', l_fail)

        # Root src for GC safety
        a.mov_rip_qword_rax('gc_tmp2')

        # spill src
        a.mov_membase_disp_r64('rsp', 0x20, 'rax')

        # srcLen -> r9d/r9
        a.mov_r32_membase_disp('r9d', 'rax', 4)

        # --- decode off (RDX) ---
        a.mov_r64_r64('rax', 'rdx')
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_INT)
        a.jcc('ne', l_fail)
        a.sar_r64_imm8('rax', 3)  # off (signed)
        a.mov_membase_disp_r64('rsp', 0x28, 'rax')

        # --- decode len (R8) ---
        a.mov_r64_r64('rax', 'r8')
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_INT)
        a.jcc('ne', l_fail)
        a.sar_r64_imm8('rax', 3)  # len (signed)
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_fail)
        a.cmp_r64_imm('rax', 0x7FFFFFFF)
        a.jcc('g', l_fail)
        a.mov_membase_disp_r32('rsp', 0x30, 'eax')  # store len as u32

        # --- normalize off (allow negative) ---
        a.mov_r64_membase_disp('rax', 'rsp', 0x28)  # off
        a.cmp_r64_imm('rax', 0)
        a.jcc('ge', l_off_nonneg)
        # off += srcLen
        a.add_r64_r64('rax', 'r9')
        a.mark(l_off_nonneg)

        # bounds: 0 <= off <= srcLen
        a.cmp_r64_imm('rax', 0)
        a.jcc('l', l_fail)
        a.cmp_r64_r64('rax', 'r9')
        a.jcc('g', l_fail)

        # ensure off + len <= srcLen
        a.mov_r64_r64('r11', 'rax')  # off
        a.mov_r32_membase_disp('r10d', 'rsp', 0x30)  # len (u32) -> r10
        a.add_r64_r64('r11', 'r10')  # off+len
        a.cmp_r64_r64('r11', 'r9')
        a.jcc('g', l_fail)

        # spill normalized off back
        a.mov_membase_disp_r64('rsp', 0x28, 'rax')

        # Allocate only the final result: a bytes buffer or a decoded string.
        a.mov_r32_membase_disp('ecx', 'rsp', 0x30)  # len u32
        if decode_result:
            a.test_r32_r32('ecx', 'ecx')
            a.jcc('ne', l_done + '_allocate')
            a.lea_r11_rip('obj_empty_string')
            a.jmp(l_done + '_return')
            a.mark(l_done + '_allocate')
            a.add_r32_imm('ecx', 9)
            a.call('fn_alloc')
            a.mov_r32_membase_disp('r9d', 'rsp', 0x30)
            a.mov_membase_disp_imm32('rax', 0, OBJ_STRING, qword=False)
            a.mov_membase_disp_r32('rax', 4, 'r9d')
        else:
            a.xor_r32_r32('edx', 'edx')  # fill = 0
            a.call('fn_bytes_alloc')

        # dest in r11
        a.mov_r11_rax()

        # if len == 0 -> return dest
        a.mov_r32_membase_disp('ecx', 'rsp', 0x30)
        a.test_r32_r32('ecx', 'ecx')
        a.jcc('e', l_done)

        # reload src + off
        a.mov_r64_membase_disp('r10', 'rsp', 0x20)  # src
        a.mov_r64_membase_disp('r9', 'rsp', 0x28)  # off

        a.mov_membase_disp_r64('rsp', 0x38, 'r11')
        a.lea_r64_membase_disp('rcx', 'r11', 8)
        a.lea_r64_mem_bis('rdx', 'r10', 'r9', 1, 8)
        a.mov_r32_membase_disp('r8d', 'rsp', 0x30)
        a.call('fn_copy_bytes')
        a.mov_r64_membase_disp('r11', 'rsp', 0x38)

        a.mark(l_done)
        if decode_result:
            a.mov_r32_membase_disp('r9d', 'rsp', 0x30)
            a.lea_r64_mem_bis('rax', 'r11', 'r9', 1, 8)
            a.mov_membase_disp_imm8('rax', 0, 0)
            a.mark(l_done + '_return')
            a.mov_rax_imm64(enc_void())
            a.mov_rip_qword_rax('gc_tmp2')
        a.mov_rax_r11()
        a.add_rsp_imm8(0x48)
        a.pop_reg('rdi')
        a.pop_reg('rsi')
        a.ret()

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        if decode_result:
            a.mov_rip_qword_rax('gc_tmp2')
        a.add_rsp_imm8(0x48)
        a.pop_reg('rdi')
        a.pop_reg('rsi')
        a.ret()
