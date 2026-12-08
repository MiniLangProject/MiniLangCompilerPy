"""Complete-write service for the shared runtime's console/file wrappers.

Source-level extern declarations still call the real C ``write`` ABI.  This
private service retries interruptions and short writes so MiniLang's print
helpers, which issue one WriteFile operation, do not lose output.
"""


def emit_write_all(cg):
    a = cg.asm
    a.mark("__darwin_write")
    a.emit(b"\x9c")
    for register in ("rsi", "rdx", "r12", "r13"):
        a.push_reg(register)
    a.mov_r64_r64("r12", "rdx")
    a.xor_r32_r32("r13d", "r13d")
    a.mark("__darwin_write_loop")
    a.test_r64_r64("r12", "r12")
    a.je("__darwin_write_complete")
    a.mov_r64_r64("rdx", "r12")
    a.call("__darwin_write_once")
    a.cmp_r64_imm("rax", -4)  # EINTR: no progress, retry unchanged arguments.
    a.je("__darwin_write_loop")
    a.test_r64_r64("rax", "rax")
    a.jl("__darwin_write_failed")
    a.je("__darwin_write_no_progress")
    a.cmp_r64_r64("rax", "r12")
    a.ja("__darwin_write_no_progress")
    a.add_r64_r64("r13", "rax")
    a.add_r64_r64("rsi", "rax")
    a.sub_r64_r64("r12", "rax")
    a.jmp("__darwin_write_loop")
    a.mark("__darwin_write_no_progress")
    a.mov_r64_imm64("rax", -5)  # EIO; do not loop forever on a zero write.
    a.mark("__darwin_write_failed")
    a.test_r64_r64("r13", "r13")
    a.je("__darwin_write_epilogue")
    a.mark("__darwin_write_complete")
    a.mov_r64_r64("rax", "r13")
    a.mark("__darwin_write_epilogue")
    for register in ("r13", "r12", "rdx", "rsi"):
        a.pop_reg(register)
    a.emit(b"\x9d")
    a.ret()
