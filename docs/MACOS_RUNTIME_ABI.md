# macOS managed runtime implementation contract

This document records the implementation contract for the managed macOS port.
It is an implemented contract, not a claim that the port has passed native
macOS validation. The command-line target uses the shared managed code generator;
the older scalar modules remain only for their isolated regression probes.

## Shared language runtime

Use the established tagged Value, object layouts, shadow roots, allocator,
collector, language lowering and runtime algorithms. Lower the existing macro
assembler operations directly to A64 instructions. There is no runtime x64
interpreter, translated x64 executable, external assembler or external compiler.
The register names in this internal emitter interface are logical registers.

## Register and stack contract

Logical registers use their existing x64 encoding number as the A64 register:
rax=x0, rcx=x1, rdx=x2, rbx=x3, rsp=x4, rbp=x5, rsi=x6, rdi=x7,
r8..r15=x8..x15. Logical RSP is a separate register because internal call frames
contain eight-byte return addresses and existing Win64-like shadow space.
Architectural SP tracks logical RSP rounded down to sixteen-byte alignment.
Every logical RSP mutation must synchronize architectural SP without changing
flags. Internal calls push an A64 continuation address onto the logical stack;
internal returns pop and branch to it. Native C entry/callback bridges initialize
the logical register frame and provide a continuation back to the native ABI.

x16/x17 and x19..x23/x25/x26/x28 are adapter scratch; x18 is reserved and never
used. x24 holds the source of the x86 parity flag (its low byte has the desired
parity), while NZCV carries N=SF, Z=ZF, C=CF, V=OF. Subtractions normalize ARM's
no-borrow carry into x86 carry/borrow. Conditions, flag pushes/restores, shifts
and floating comparisons must preserve the established emitter semantics.
x27 is the per-thread virtual GS base: logical gs:[0x28] accesses [x27+40].
x29 must reference a valid native frame; native bridges preserve the Darwin
callee-saved registers and full vector state required by the internal ABI.

XMM0..15 use V0..15. Optional YMM upper halves use V16..31. SIMD availability
reported to existing runtime dispatch must only include implemented families.
Raw emission is accepted only for explicitly recognized compiler-owned sequences
(flags, pause, trap, supported atomics and runtime syscall bridge). Other raw
machine bytes require a diagnostic.

Memory operations must account for ARM ordering. Atomic compare/exchange uses
acquire/release exclusives with a retry loop; existing publication and polling
sites must not accidentally rely on x86 TSO. Preserve unaligned accesses where
the established memory API permits them.

## Emitter interfaces

Python module `mlc.arm64_compat` exports `Arm64Compat`, with the existing Asm
surface and call hooks. Its native encoder is exposed as `.native`. `.buf`,
`.pos` and `.labels` describe A64 bytes. `finish(text_va, symbols)` resolves A64
fixups. Native helper calls use named labels through the ordinary internal
continuation convention. A raw syscall emits a call to `__darwin_syscall`.

MiniLang module `mlc.arm64_compat` provides the equivalent lowering behind
`mlc.asm` target dispatch. Existing Linux/Windows/MinUX assembler behavior stays
on its existing path. The root integration consumes the native stream and native
fixups rather than applying x64 rel32 patches to ARM instructions.

Runtime loader-slot calls (`elfiat_runtime_*`) must use an agreed native bridge
label instead of interpreting a C function pointer as an internal function.
General extern thunks marshal their declared signatures directly to Darwin's
separate integer/vector register banks and packed stack layout. Variadic calls
need explicit fixed-argument metadata; do not silently use the ordinary ABI.

## Images and runtime services

The initial managed image places relocatable runtime constants, globals and BSS
in writable non-executable data. Every absolute pointer patch from both original
RData and Data builders is included in Mach-O rebase metadata. Code remains RX.
The writer's scalar path does not change. Native OS imports come from libSystem
and Apple system frameworks; source externs resolve their exact library identity.

Startup is a Darwin C main bridge, with argc/argv in x0/x1. Worker entry bridges
are real pthread callbacks. GC and thread-root registration use the established
managed thread-context fields. Direct Linux syscall numbers are internal service
selectors only; the Darwin bridge calls macOS APIs and translates results.

The implementation must be tested with managed allocation, graph cycles,
closures, dynamic strings/arrays/bytes, floating point, FFI and thread scenarios.
CPU emulation does not prove macOS loader, kernel, framework or real-thread
behavior. Native macOS validation remains a separate required gate.

## Full-width native values and floating boundaries

Object type 15 is `OBJ_NATIVE_PTR`: a 16-byte object with a native u64 payload
at +8. It is a collector leaf, not a managed pointer edge. Use an ordinary
tagged integer only when `(native << 3) >> 3` (signed) round-trips exactly.
`fn_box_native_pointer` keeps its raw payload in an unscanned private spill
while allocation may collect. `typeof`/`typeName` report `pointer` for boxes;
equality compares their native payload. Pointer arguments remain tagged roots
until the last argument-marshalling step, so no high bits pass through an i61
temporary. Pointer reads/writes must also preserve the whole native word.

The private ABI transports both `double` and C `f32` as doubles. A fixed f32
argument converts to a C S-register/4-byte stack slot at the Darwin boundary.
For a variadic argument, first round to f32, then promote that value to double
and use an 8-byte stack slot. C f32 returns and callback inputs widen to the
private double representation. Callback f32 results narrow on native return.
Integer arguments and results narrower than 64 bits have explicit width and
signedness handling; normalize a narrow C return before checking -1/errno.

The shared integer value range remains signed 61-bit. C wchar_t is 32-bit on
Darwin; the historical wstr conversion remains explicitly UTF-16 compatibility
data. Neither convention may be silently conflated with a wider native type.

## Large images and reproducible common runtime

Logical global jumps and internal calls reserve a fixed three-word native slot.
The finalizer emits B/NOP/NOP for a target within B26 reach, or ADRP/ADD/BR with
x16 scratch for a farther target within ADRP reach. Conditional logical branches
skip this slot when false. Offsets never change during finalization, preserving
return continuations, Mach-O data rebases and signature layout. Primitive native
B/BL keep their ordinary no-scratch semantics and strict range validation.

The MiniLang `darwin_common.ml` is generated as readable macro-assembler calls
from the Python common runtime. To regenerate or check it, run the companion
Python checkout's `tools/generate_darwin_common.py` with `--ml-root` and optionally
`--check`. Source externs and Darwin-specific services remain separately typed.
Whole opcode macros must be emitted together; bytewise emission is invalid on
the ARM adapter even when those bytes happen to form a recognized x64 macro.

## Additional native boundary contracts

The by-value C aggregate classifier is target-specific: Darwin bool is one
byte, ordinary fields use natural alignment, homogeneous floating aggregates
have one to four equal FP leaves, and non-HFA results larger than 16 bytes use
`x8` caller storage. Native copies and partially reconstructed results are
rooted across allocation and native reentry. See MACOS_FFI.md before extending
these layouts or adding a new aggregate category.

`nativeCall` keeps its indirect address in a per-invocation frame. A context
callback receives an explicitly positioned C userdata pointer and removes that
slot before calling its managed closure. The returned managed owner contains
the closure edge; C alone never keeps it alive. There is no executable heap
trampoline or global mutable callback slot.

Network Blocks use native reference-counted contexts with copy/dispose helpers,
not unrooted managed captures. Dispatch callbacks may enter on foreign pthreads.
Native operation ownership must survive a waiting MiniLang call returning on
timeout; cancellation does not prove that the completion block has been disposed.

The optional SATB worker uses Darwin pthread events and a monotonic counter.
It retains the existing shared deletion-barrier and snapshot protocol. Its
process-lifetime thread must not be left running when code is unloaded. The
current runtime-free dylib output therefore does not embed the managed runtime.

Native function-cache records preserve the A64 label serial, instruction words
and typed fixups. Replaying a record must never pass ARM relocations through the
x64 rel32 writer. DWARF frame records use x30 for the native return register and
the private x4 logical stack where appropriate; native LLDB behavior remains an
independent acceptance boundary.
