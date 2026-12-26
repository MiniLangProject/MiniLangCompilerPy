"""Execute generated ARM64 code with a small, independent test-only loader.

Optional dependency: Unicorn, used only by tests. This is not macOS, dyld,
Gatekeeper or a code-signing validator. It verifies instruction/runtime behavior,
the declared segment permissions, eager dyld bindings and ASLR-sensitive data
rebases, using deliberately ABI-clobbering libSystem test doubles.

No production writer/encoder module is imported: layout and bindings are read
from the emitted Mach-O bytes. ``run_macho`` returns (stdout, process status).
"""

from __future__ import annotations

from dataclasses import dataclass
from collections import deque
import math
import random
import struct
import time
from typing import Callable


class EmulationFailure(AssertionError):
    """The image or executed program violates the independent test contract."""


class NativeResult(int):
    """Exact additional C result registers after the usual volatile poisoning.

    Aggregate-return tests specify x1 or v0..v3 independently of the compiler's
    ABI planner. FP register entries are raw low 64-bit patterns, including f32.
    """
    def __new__(cls, value=0, *, gpr=None, fp_bits=None):
        result = int.__new__(cls, value)
        result.gpr = dict(gpr or {})
        result.fp_bits = dict(fp_bits or {})
        return result


@dataclass(frozen=True)
class Segment:
    name: str
    va: int
    vm_size: int
    file_offset: int
    file_size: int
    maximum_protection: int
    protection: int


@dataclass(frozen=True)
class NativeCallback:
    """A test C function requests a real A64 callback, without emulator reentry.

    ``continuation(integer_result, floating_result)`` may return a native result
    or another request. ``foreign`` gives this callback a separate thread-local
    store and opaque x27 value; it does not simulate parallel CPU execution.
    """
    address: int
    args: tuple[int, ...] = ()
    fp_args: tuple[float, ...] = ()
    continuation: Callable | None = None
    foreign: bool = False
    stack: bytes = b""


@dataclass(frozen=True)
class _ThreadWait:
    thread: object


def _read_uleb(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, offset
        shift += 7
        if shift >= 64:
            break
    raise EmulationFailure("truncated/oversized ULEB128 in dyld stream")


def _read_sleb(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        shift += 7
        if not byte & 128:
            if byte & 64:
                value -= 1 << shift
            return value, offset
        if shift >= 64:
            break
    raise EmulationFailure("truncated/oversized SLEB128 in dyld stream")


def _slice(image: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(image):
        raise EmulationFailure("Mach-O file range is outside the emitted image")
    return image[offset:offset + size]


def _cstring(data: bytes, offset: int) -> tuple[str, int]:
    if offset < 0 or offset >= len(data):
        raise EmulationFailure("invalid Mach-O string offset")
    end = data.find(b"\0", offset)
    if end < 0:
        raise EmulationFailure("unterminated Mach-O string")
    return data[offset:end].decode("ascii"), end + 1


def _load_commands(image: bytes):
    if len(image) < 32:
        raise EmulationFailure("truncated Mach-O header")
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack_from("<8I", image)
    if (magic, cpu, kind) != (0xFEEDFACF, 0x0100000C, 2):
        raise EmulationFailure("expected a little-endian ARM64 Mach-O executable")
    if not flags & 0x200000:
        raise EmulationFailure("native macOS test image must advertise PIE")
    _slice(image, 32, size)
    offset = 32
    for _ in range(count):
        if offset + 8 > 32 + size:
            raise EmulationFailure("load command header exceeds sizeofcmds")
        command, length = struct.unpack_from("<II", image, offset)
        if length < 8 or length % 8 or offset + length > 32 + size:
            raise EmulationFailure("invalid load command length")
        yield command, _slice(image, offset, length)
        offset += length
    if offset != 32 + size:
        raise EmulationFailure("load command total differs from sizeofcmds")


def run_macho(image: bytes, *, slide: int | None = None,
              instruction_limit: int = 2_000_000,
              write_chunk: int | None = None,
              clobber_volatile: bool = True,
              input_data: bytes = b"",
              argv: tuple[str, ...] = ("minilang-test",),
              native_trace: list | None = None,
              native_libraries: dict[str, dict[str, Callable]] | None = None,
              native_functions: dict[str, Callable] | None = None,
              write_plan: tuple[int, ...] = (),
              threads_enabled: bool = True,
              thread_quantum: int = 2048) -> tuple[bytes, int]:
    """Load and run an ARM64 image, returning stdout and its Unix exit status.

    The default slide is random and nonzero. ``write_chunk`` can force short
    writes. Imported calls must have a 16-byte-aligned SP; x18 must retain its
    reserved canary. Callee-saved registers are preserved by the doubles, while
    caller-saved registers/flags are deliberately overwritten after each call.
    """
    try:
        import unicorn as u
        from unicorn import arm64_const as r
    except ImportError as exc:
        raise RuntimeError("ARM64 emulation tests require optional test-only 'unicorn'") from exc

    if slide is None:
        slide = random.SystemRandom().randrange(1, 0x8000) * 0x4000
    if slide < 0 or slide % 0x4000:
        raise ValueError("test ASLR slide must be a nonnegative multiple of 16 KiB")
    if write_chunk is not None and write_chunk <= 0:
        raise ValueError("write_chunk must be positive")
    if instruction_limit <= 0:
        raise ValueError("instruction_limit must be positive")
    if thread_quantum <= 0:
        raise ValueError("thread_quantum must be positive")

    segments: list[Segment] = []
    libraries: list[str] = []
    binding = b""
    rebasing = b""
    entry_offset = None
    for command, data in _load_commands(image):
        if command == 0x19:
            if len(data) < 72:
                raise EmulationFailure("truncated LC_SEGMENT_64")
            _, _, name, va, vm_size, fileoff, filesize, maxp, prot, nsect, _ = struct.unpack_from("<II16sQQQQIIII", data)
            if len(data) != 72 + 80 * nsect:
                raise EmulationFailure("segment section count is inconsistent")
            name = name.rstrip(b"\0").decode("ascii")
            if filesize > vm_size or va % 0x4000 or vm_size % 0x4000:
                raise EmulationFailure("invalid 16-KiB ARM64 segment geometry")
            if (maxp & 6) == 6 or (prot & 6) == 6:
                raise EmulationFailure("Mach-O segment violates W^X")
            if prot & ~maxp or maxp & ~7:
                raise EmulationFailure("invalid Mach-O VM protections")
            _slice(image, fileoff, filesize)
            segments.append(Segment(name, va, vm_size, fileoff, filesize, maxp, prot))
        elif command == 0x80000022:
            if len(data) != 48:
                raise EmulationFailure("invalid LC_DYLD_INFO_ONLY")
            fields = struct.unpack("<12I", data)
            rebasing = _slice(image, fields[2], fields[3])
            binding = _slice(image, fields[4], fields[5])
            if fields[7] or fields[9]:
                raise EmulationFailure("test loader does not implement weak/lazy bindings")
        elif command == 0x80000028:
            if len(data) != 24 or entry_offset is not None:
                raise EmulationFailure("invalid or duplicate LC_MAIN")
            entry_offset, _ = struct.unpack_from("<QQ", data, 8)
        elif command == 0x0C:
            name_offset = struct.unpack_from("<I", data, 8)[0]
            name, _ = _cstring(data, name_offset)
            libraries.append(name)
    if libraries != ["/usr/lib/libSystem.B.dylib"]:
        raise EmulationFailure(f"unexpected runtime dependencies: {libraries!r}")
    if entry_offset is None:
        raise EmulationFailure("missing LC_MAIN")

    machine = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    mapped: list[tuple[int, int]] = []
    entry = None
    for segment in segments:
        if segment.name == "__PAGEZERO":
            if segment.protection or segment.file_size:
                raise EmulationFailure("PAGEZERO is not an unmapped guard")
            continue
        address = segment.va + slide
        if not segment.vm_size:
            continue
        if any(address < end and start < address + segment.vm_size for start, end in mapped):
            raise EmulationFailure("overlapping Mach-O segments")
        machine.mem_map(address, segment.vm_size, u.UC_PROT_ALL)
        machine.mem_write(address, _slice(image, segment.file_offset, segment.file_size))
        mapped.append((address, address + segment.vm_size))
        if segment.file_offset <= entry_offset < segment.file_offset + segment.file_size:
            if not segment.protection & 4:
                raise EmulationFailure("entry point is not in an executable segment")
            entry = address + entry_offset - segment.file_offset
    if entry is None or entry % 4:
        raise EmulationFailure("LC_MAIN does not name an aligned mapped instruction")

    stub_base = 0x700000000
    stack_base = 0x710000000
    stack_size = 0x200000
    machine.mem_map(stub_base, 0x4000, u.UC_PROT_ALL)
    machine.mem_map(stack_base, stack_size, u.UC_PROT_READ | u.UC_PROT_WRITE)
    stubs: dict[int, str] = {}
    symbols: dict[str, int] = {}
    custom_stubs: dict[int, Callable] = {}
    native_libraries = native_libraries or {}
    native_functions = native_functions or {}
    native_names = {
        "write", "read", "exit", "_exit", "abort", "memcmp", "memcpy",
        "memmove", "memset", "strlen", "strcmp", "strncmp", "poll",
        "mmap", "mprotect", "munmap", "madvise", "sched_yield", "__error",
        "signal", "pthread_self", "pthread_mach_thread_np", "pthread_threadid_np",
        "pthread_key_create", "pthread_key_delete", "pthread_getspecific",
        "pthread_setspecific", "pthread_create", "pthread_join", "clock_gettime",
        "gmtime_r", "localtime_r",
        "pthread_mutexattr_init", "pthread_mutexattr_destroy", "pthread_mutexattr_settype",
        "pthread_mutex_init", "pthread_mutex_destroy", "pthread_mutex_lock",
        "pthread_mutex_trylock", "pthread_mutex_unlock", "pthread_cond_init",
        "pthread_cond_destroy", "pthread_cond_wait", "pthread_cond_timedwait",
        "pthread_cond_timedwait_relative_np", "pthread_condattr_init", "pthread_condattr_destroy",
        "pthread_cond_signal", "pthread_cond_broadcast",
        "nanosleep", "getpagesize", "malloc", "calloc", "realloc", "free",
        "dlopen", "dlsym", "dlclose", "fmod", "fma", "sqrt", "sin", "cos", "tan",
        "asin", "acos", "atan", "atan2", "exp", "log", "log10", "pow",
        "floor", "ceil", "trunc", "fabs", "getpid", "ml_test_call_i32", "snprintf",
    }
    native_names.update(native_functions)

    def stub(symbol: str, library: str | None = None) -> int:
        custom = native_libraries.get(library, {}).get(symbol[1:]) if library else native_functions.get(symbol[1:])
        if not symbol.startswith("_") or symbol[1:] not in native_names and custom is None:
            raise EmulationFailure(f"test loader has no system double for {symbol!r}")
        key = symbol if library is None else library + "\0" + symbol
        if key not in symbols:
            address = stub_base + len(symbols) * 16
            if address >= stub_base + 0x3000:
                raise EmulationFailure("too many test-only native stubs")
            symbols[key] = address
            stubs[address] = symbol
            if custom is not None:
                custom_stubs[address] = custom
            machine.mem_write(address, bytes.fromhex("c0035fd6"))  # RET X30
        return symbols[key]

    def pointer_address(index: int, offset: int) -> int:
        if not 0 <= index < len(segments):
            raise EmulationFailure("dyld segment index out of range")
        segment = segments[index]
        if not segment.protection & 2 or offset < 0 or offset + 8 > segment.vm_size or offset % 8:
            raise EmulationFailure("dyld fixup is not an aligned writable pointer")
        return segment.va + slide + offset

    # Interpret documented dyld rebase opcodes, independently of the writer.
    at = seg_index = offset = fixup_type = 0
    while at < len(rebasing):
        byte = rebasing[at]; at += 1
        op, immediate = byte & 0xF0, byte & 15
        if op == 0:
            break
        if op == 0x10:
            fixup_type = immediate
        elif op == 0x20:
            seg_index = immediate; offset, at = _read_uleb(rebasing, at)
        elif op == 0x30:
            step, at = _read_uleb(rebasing, at); offset += step
        elif op == 0x40:
            offset += immediate * 8
        else:
            count, skip = 1, 0
            if op == 0x50:
                count = immediate
            elif op == 0x60:
                count, at = _read_uleb(rebasing, at)
            elif op == 0x70:
                skip, at = _read_uleb(rebasing, at)
            elif op == 0x80:
                count, at = _read_uleb(rebasing, at); skip, at = _read_uleb(rebasing, at)
            else:
                raise EmulationFailure(f"unsupported dyld rebase opcode {op:#x}")
            if fixup_type != 1 or count > len(image) // 8:
                raise EmulationFailure("invalid dyld pointer rebase")
            for _ in range(count):
                address = pointer_address(seg_index, offset)
                previous = struct.unpack("<Q", machine.mem_read(address, 8))[0]
                machine.mem_write(address, struct.pack("<Q", previous + slide))
                offset += 8 + skip

    # Interpret eager dyld bindings and populate each requested GOT slot.
    at = seg_index = offset = fixup_type = ordinal = addend = 0
    symbol = None
    while at < len(binding):
        byte = binding[at]; at += 1
        op, immediate = byte & 0xF0, byte & 15
        if op == 0:
            break
        if op == 0x10:
            ordinal = immediate
        elif op == 0x20:
            ordinal, at = _read_uleb(binding, at)
        elif op == 0x30:
            ordinal = immediate if not immediate else immediate - 16
        elif op == 0x40:
            symbol, at = _cstring(binding, at)
        elif op == 0x50:
            fixup_type = immediate
        elif op == 0x60:
            addend, at = _read_sleb(binding, at)
        elif op == 0x70:
            seg_index = immediate; offset, at = _read_uleb(binding, at)
        elif op == 0x80:
            step, at = _read_uleb(binding, at); offset += step
        else:
            count, skip = 1, 0
            if op == 0x90:
                pass
            elif op == 0xA0:
                skip, at = _read_uleb(binding, at)
            elif op == 0xB0:
                skip = immediate * 8
            elif op == 0xC0:
                count, at = _read_uleb(binding, at); skip, at = _read_uleb(binding, at)
            else:
                raise EmulationFailure(f"unsupported dyld bind opcode {op:#x}")
            if ordinal != 1 or fixup_type != 1 or symbol is None or addend or count > len(image) // 8:
                raise EmulationFailure("invalid libSystem pointer binding")
            for _ in range(count):
                machine.mem_write(pointer_address(seg_index, offset), struct.pack("<Q", stub(symbol)))
                offset += 8 + skip

    for segment in segments:
        if segment.name != "__PAGEZERO" and segment.vm_size:
            machine.mem_protect(segment.va + slide, segment.vm_size, segment.protection)
    machine.mem_protect(stub_base, 0x4000, u.UC_PROT_READ | u.UC_PROT_EXEC)
    state_base = 0x730000000
    machine.mem_map(state_base, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    errno_address = state_base
    errno_extra_base = state_base + 0x10000
    machine.mem_map(errno_extra_base, 0x4000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    errno_slots = {1: errno_address}
    argv_address = state_base + 0x100
    string_address = state_base + 0x800
    for index, value in enumerate(argv):
        encoded = value.encode("utf-8") + b"\0"
        if string_address + len(encoded) > state_base + 0x4000:
            raise ValueError("test arguments exceed the independent loader buffer")
        machine.mem_write(argv_address + index * 8, struct.pack("<Q", string_address))
        machine.mem_write(string_address, encoded)
        string_address += len(encoded)
    machine.mem_write(argv_address + len(argv) * 8, bytes(8))
    heap_next = 0x1000000000
    vm_areas: list[tuple[int, int]] = []
    materialized: list[tuple[int, int]] = []
    allocations: dict[int, int] = {}
    tls_values: dict[int, int] = {}
    tls_keys: set[int] = set()
    tls_destructors: dict[int, int] = {}
    tls_next = 1
    current_thread = 1
    foreign_serial = 0x10000
    signal_handlers: dict[int, int] = {}
    mutex_attributes: dict[int, int] = {}
    mutexes: dict[int, dict] = {}
    conditions: dict[int, list[int]] = {}
    library_handles: dict[int, str] = {}
    stdin_offset = 0
    write_step = 0
    clock_ticks = 0
    output = bytearray()
    status = None
    failure = None
    count = 0
    recent_instructions = deque(maxlen=12)
    instruction_words = {}
    reserved = 0x185A185A185A185A
    machine.reg_write(r.UC_ARM64_REG_X18, reserved)
    machine.reg_write(r.UC_ARM64_REG_SP, stack_base + stack_size - 0x100)
    machine.reg_write(r.UC_ARM64_REG_X0, len(argv))
    machine.reg_write(r.UC_ARM64_REG_X1, argv_address)
    machine.reg_write(r.UC_ARM64_REG_X2, argv_address + len(argv) * 8)
    machine.reg_write(r.UC_ARM64_REG_X3, argv_address + len(argv) * 8)
    # A C main that returns is allowed as well as an explicit exit() call.
    return_address = stub_base + 0x3FF0
    machine.reg_write(r.UC_ARM64_REG_LR, return_address)
    registers = [getattr(r, f"UC_ARM64_REG_X{i}") for i in range(31)]
    pending_callbacks: list[dict] = []
    active_task = 1
    thread_serial = 1
    yield_requested = False
    exclusive_open = False
    exclusive_finished = False
    quantum_end = thread_quantum
    worker_return = stub_base + 0x3FE0
    machine.mem_write(worker_return, bytes.fromhex("c0035fd6"))
    threads = {1: {"state": "ready", "context": None, "tls": tls_values,
                   "thread": 1, "callbacks": pending_callbacks, "blocked": None}}

    def cstring(address: int, maximum: int = 1024 * 1024) -> bytes:
        if not address:
            return b""
        value = bytearray()
        for offset in range(maximum):
            byte = bytes(machine.mem_read(address + offset, 1))
            if byte == b"\0":
                return bytes(value)
            value.extend(byte)
        raise EmulationFailure("unterminated native C string")

    def error(number: int, *, pointer=False) -> int:
        machine.mem_write(errno_pointer(), struct.pack("<i", number))
        return (1 << 64) - 1

    def errno_pointer():
        if current_thread not in errno_slots:
            if len(errno_slots) >= 1024:
                raise EmulationFailure("test errno slot limit exceeded")
            errno_slots[current_thread] = errno_extra_base + len(errno_slots) * 8
        return errno_slots[current_thread]

    def remove_mapping(start: int, size: int):
        nonlocal vm_areas, materialized
        end = start + size
        for ranges, unmap in ((materialized, True), (vm_areas, False)):
            remaining = []
            for lo, hi in ranges:
                first, last = max(start, lo), min(end, hi)
                if first < last:
                    if unmap:
                        machine.mem_unmap(first, last - first)
                    if lo < first:
                        remaining.append((lo, first))
                    if last < hi:
                        remaining.append((last, hi))
                else:
                    remaining.append((lo, hi))
            if unmap:
                materialized = remaining
            else:
                vm_areas = remaining

    def protect_mapping(start: int, size: int, protection: int) -> bool:
        # Reserving a multi-GiB heap must not allocate a multi-GiB test buffer.
        # Preserve committed backing through PROT_NONE/recommit transitions.
        end = start + size
        if not any(lo <= start and end <= hi for lo, hi in vm_areas):
            return False
        cursor = start
        new_ranges = []
        for lo, hi in sorted(materialized):
            if hi <= cursor or lo >= end:
                continue
            if cursor < lo:
                if protection:
                    machine.mem_map(cursor, lo - cursor, protection)
                    new_ranges.append((cursor, lo))
                cursor = lo
            stop = min(hi, end)
            machine.mem_protect(cursor, stop - cursor, protection)
            cursor = stop
        if cursor < end and protection:
            machine.mem_map(cursor, end - cursor, protection)
            new_ranges.append((cursor, end))
        materialized.extend(new_ranges)
        return True

    def allocate(size: int, protection=3, requested=0, fixed=False) -> int:
        nonlocal heap_next
        if not size or size > 1 << 40 or protection and size > 512 * 1024 * 1024:
            return error(12)
        size = (size + 0x3FFF) & ~0x3FFF
        if (protection & 6) == 6 or protection & ~7:
            raise EmulationFailure("runtime attempted an invalid/W+X native allocation")
        address = requested if fixed else heap_next
        if address % 0x4000:
            return error(22)
        if fixed:
            remove_mapping(address, size)
        else:
            heap_next += size + 0x4000
        if protection:
            machine.mem_map(address, size, protection)
            materialized.append((address, address + size))
        vm_areas.append((address, address + size))
        return address

    def native_call(name: str, args: list[int]):
        nonlocal stdin_offset, clock_ticks, tls_next, write_step, yield_requested
        x0, x1, x2, x3, x4, x5, x6, x7 = args
        floating = None
        if name == "write":
            if x0 not in (1, 2):
                return error(9), floating
            if x2 > 8 * 1024 * 1024:
                raise EmulationFailure("invalid write length")
            length = min(x2, write_chunk) if write_chunk else x2
            if write_step < len(write_plan):
                planned = write_plan[write_step]
                write_step += 1
                if planned < 0:
                    return error(-planned), floating
                length = min(length, planned)
            content = bytes(machine.mem_read(x1, length)) if length else b""
            if x0 == 1:
                output.extend(content)
            return length, floating
        if name == "read":
            if x0 != 0:
                return error(9), floating
            length = min(x2, len(input_data) - stdin_offset)
            if length:
                machine.mem_write(x1, input_data[stdin_offset:stdin_offset + length])
            stdin_offset += length
            return length, floating
        if name == "poll":
            if x1 > 1024:
                return error(22), floating
            ready = 0
            for index in range(x1):
                fd, events, _ = struct.unpack("<ihh", machine.mem_read(x0 + index * 8, 8))
                revents = 0
                if fd == 0 and events & 1:
                    revents = 1 if stdin_offset < len(input_data) else 0x10
                elif fd in (1, 2) and events & 4:
                    revents = 4
                elif fd >= 0:
                    revents = 0x20
                ready += bool(revents)
                machine.mem_write(x0 + index * 8 + 6, struct.pack("<h", revents))
            yield_requested = True
            return ready, floating
        if name == "mmap":
            if not x3 & 0x1000:
                raise EmulationFailure("file-backed mmap is outside the runtime test double")
            return allocate(x1, x2, x0, bool(x3 & 0x10)), floating
        if name == "mprotect":
            size = (x1 + 0x3FFF) & ~0x3FFF
            if x0 % 0x4000 or not size or (x2 & 6) == 6 or x2 & ~7:
                return error(22), floating
            try:
                if not protect_mapping(x0, size, x2):
                    return error(12), floating
            except u.UcError:
                return error(12), floating
            return 0, floating
        if name == "munmap":
            if x0 % 0x4000 or not x1:
                return error(22), floating
            remove_mapping(x0, (x1 + 0x3FFF) & ~0x3FFF)
            return 0, floating
        if name == "madvise":
            if x0 % 0x4000:
                return error(22), floating
            # DONTNEED is advisory: do not promise zero-filled storage.
            return 0, floating
        if name in ("malloc", "calloc", "realloc"):
            size = x0 * x1 if name == "calloc" else x1 if name == "realloc" else x0
            if not size:
                size = 1
            address = allocate(size)
            if address == (1 << 64) - 1:
                return 0, floating
            allocations[address] = size
            if name == "realloc" and x0:
                if x0 not in allocations:
                    raise EmulationFailure("realloc received an unknown allocation")
                machine.mem_write(address, bytes(machine.mem_read(x0, min(size, allocations[x0]))))
                remove_mapping(x0, (allocations.pop(x0) + 0x3FFF) & ~0x3FFF)
            return address, floating
        if name == "free":
            if x0:
                if x0 not in allocations:
                    raise EmulationFailure("free received an unknown allocation")
                remove_mapping(x0, (allocations.pop(x0) + 0x3FFF) & ~0x3FFF)
            return 0, floating
        if name in ("memcpy", "memmove", "memset"):
            if x2 > 512 * 1024 * 1024:
                raise EmulationFailure("invalid native memory-operation length")
            if x2:
                content = bytes([x1 & 255]) * x2 if name == "memset" else bytes(machine.mem_read(x1, x2))
                machine.mem_write(x0, content)
            return x0, floating
        if name in ("memcmp", "strcmp", "strncmp"):
            if name == "memcmp":
                if x2 > 8 * 1024 * 1024:
                    raise EmulationFailure("invalid memcmp length")
                left, right = bytes(machine.mem_read(x0, x2)), bytes(machine.mem_read(x1, x2))
            else:
                left, right = cstring(x0) + b"\0", cstring(x1) + b"\0"
                if name == "strncmp":
                    left, right = left[:x2], right[:x2]
            result = next((a - b for a, b in zip(left, right) if a != b), 0)
            return result & 0xFFFFFFFF, floating
        if name == "strlen":
            return len(cstring(x0)), floating
        if name == "snprintf":
            fmt = cstring(x2)
            if fmt not in (b"%.15g", b"%.17g", b"%g", b"%.*e"):
                raise EmulationFailure(f"unsupported snprintf test format: {fmt!r}")
            # Apple C variadic arguments start on the stack, even while the
            # fixed argument register banks still have unused registers.
            stack = machine.reg_read(r.UC_ARM64_REG_SP)
            if fmt == b"%.*e":
                precision = struct.unpack("<i", machine.mem_read(stack, 4))[0]
                value = struct.unpack("<d", machine.mem_read(stack + 8, 8))[0]
            else:
                precision = 17 if fmt == b"%.17g" else 15 if fmt == b"%.15g" else 6
                value = struct.unpack("<d", machine.mem_read(stack, 8))[0]
            if precision > 32:
                raise EmulationFailure("snprintf test precision exceeds 32 digits")
            specifier = "e" if fmt == b"%.*e" else "g"
            rendered = format(value, f".{precision}{specifier}").encode("ascii")
            if x1:
                machine.mem_write(x0, rendered[:max(0, x1 - 1)] + b"\0")
            return len(rendered), floating
        if name == "__error":
            return errno_pointer(), floating
        if name == "clock_gettime":
            if x0 not in (0, 4, 6, 8, 12, 16):
                return error(22), floating
            clock_ticks += 1_000_000
            seconds, nanos = divmod(clock_ticks, 1_000_000_000)
            machine.mem_write(x1, struct.pack("<qq", (1_700_000_000 if x0 == 0 else 1000) + seconds, nanos))
            return 0, floating
        if name in ("gmtime_r", "localtime_r"):
            seconds = struct.unpack("<q", machine.mem_read(x0, 8))[0]
            value = time.gmtime(seconds)
            machine.mem_write(x1, struct.pack(
                "<9i", value.tm_sec, value.tm_min, value.tm_hour,
                value.tm_mday, value.tm_mon - 1, value.tm_year - 1900,
                (value.tm_wday + 1) % 7, value.tm_yday - 1, value.tm_isdst,
            ) + bytes(20))
            return x1, floating
        if name == "nanosleep":
            seconds, nanos = struct.unpack("<qq", machine.mem_read(x0, 16))
            if seconds < 0 or not 0 <= nanos < 1_000_000_000:
                return error(22), floating
            clock_ticks += seconds * 1_000_000_000 + nanos
            if x1:
                machine.mem_write(x1, bytes(16))
            yield_requested = True
            return 0, floating
        if name == "sched_yield":
            yield_requested = True
            return 0, floating
        if name == "signal":
            old = signal_handlers.get(x0 & 0xFFFFFFFF, 0)
            signal_handlers[x0 & 0xFFFFFFFF] = x1
            return old, floating
        if name == "getpagesize":
            return 0x4000, floating
        if name == "getpid":
            return 12345, floating
        if name == "pthread_self":
            return 0x1233 + current_thread, floating
        if name == "pthread_mach_thread_np":
            return current_thread, floating
        if name == "pthread_threadid_np":
            machine.mem_write(x1, struct.pack("<Q", current_thread))
            return 0, floating
        if name == "pthread_key_create":
            key = tls_next
            tls_next += 1
            machine.mem_write(x0, struct.pack("<Q", key))
            tls_keys.add(key)
            tls_destructors[key] = x1
            tls_values[key] = 0
            return 0, floating
        if name == "pthread_key_delete":
            tls_keys.discard(x0)
            tls_destructors.pop(x0, None)
            tls_values.pop(x0, None)
            return 0, floating
        if name == "pthread_getspecific":
            return tls_values.get(x0, 0), floating
        if name == "pthread_setspecific":
            if x0 not in tls_keys:
                return 22, floating
            tls_values[x0] = x1
            return 0, floating
        if name == "pthread_create":
            if not threads_enabled:
                return 45, floating  # ENOTSUP, useful for failure-path tests.
            result = create_thread(args)
            yield_requested = result == 0
            return result, floating
        if name == "pthread_join":
            task = x0 - 0x1233
            if task not in threads or task == 1:
                return 3, floating  # ESRCH
            if task == active_task:
                return 35, floating  # EDEADLK
            target = threads[task]
            if target.get("joined"):
                return 22, floating
            if target["state"] != "finished":
                return _ThreadWait(task), floating
            if x1:
                machine.mem_write(x1, struct.pack("<Q", target["result"]))
            target["joined"] = True
            return 0, floating
        if name == "pthread_mutexattr_init":
            mutex_attributes[x0] = 0
            return 0, floating
        if name == "pthread_mutexattr_destroy":
            mutex_attributes.pop(x0, None)
            return 0, floating
        if name == "pthread_mutexattr_settype":
            if x0 not in mutex_attributes or x1 not in (0, 1, 2):
                return 22, floating
            mutex_attributes[x0] = x1
            return 0, floating
        if name == "pthread_mutex_init":
            if x1 and x1 not in mutex_attributes:
                return 22, floating
            mutexes[x0] = {"owner": None, "depth": 0, "type": mutex_attributes.get(x1, 0)}
            return 0, floating
        if name == "pthread_mutex_destroy":
            if x0 not in mutexes:
                return 22, floating
            if mutexes[x0]["owner"] is not None:
                return 16, floating
            del mutexes[x0]
            return 0, floating
        if name in ("pthread_mutex_lock", "pthread_mutex_trylock"):
            return lock_mutex(x0, name.endswith("trylock")), floating
        if name == "pthread_mutex_unlock":
            return unlock_mutex(x0), floating
        if name == "pthread_cond_init":
            conditions[x0] = []
            return 0, floating
        if name in ("pthread_condattr_init", "pthread_condattr_destroy"):
            return 0, floating
        if name == "pthread_cond_destroy":
            if conditions.get(x0):
                return 16, floating
            conditions.pop(x0, None)
            return 0, floating
        if name in ("pthread_cond_wait", "pthread_cond_timedwait", "pthread_cond_timedwait_relative_np"):
            if x0 not in conditions or x1 not in mutexes:
                return 22, floating
            task = threads[active_task]
            resumed = task.get("condition_resume")
            if resumed:
                if not resumed["signaled"]:
                    return _ThreadWait(("condition", x0)), floating
                result = lock_mutex(x1)
                if isinstance(result, _ThreadWait):
                    return result, floating
                task.pop("condition_resume")
                task.pop("deadline", None)
                return resumed["result"] if result == 0 else result, floating
            mutex = mutexes[x1]
            if mutex["owner"] != current_thread or mutex["depth"] != 1:
                return 1, floating
            deadline = None
            if name != "pthread_cond_wait":
                seconds, nanos = struct.unpack("<qq", machine.mem_read(x2, 16))
                if not 0 <= nanos < 1_000_000_000:
                    return 22, floating
                deadline = (clock_ticks + seconds * 1_000_000_000 + nanos if name.endswith("relative_np")
                            else (seconds - 1_700_000_000) * 1_000_000_000 + nanos)
            unlock_mutex(x1)
            task["condition_resume"] = {"condition": x0, "mutex": x1, "signaled": False, "result": 0}
            task["deadline"] = deadline
            conditions[x0].append(active_task)
            return _ThreadWait(("condition", x0)), floating
        if name in ("pthread_cond_signal", "pthread_cond_broadcast"):
            if x0 not in conditions:
                return 22, floating
            candidates = list(conditions[x0])
            for task in candidates if name.endswith("broadcast") else candidates[:1]:
                wake_condition(task)
            yield_requested = True
            return 0, floating
        if name == "dlopen":
            library = cstring(x0).decode("utf-8") if x0 else "<process>"
            if library not in native_libraries and library != "<process>" and not (library.startswith("/usr/lib/") or library.startswith("/System/Library/Frameworks/")):
                return 0, floating
            for handle, path in library_handles.items():
                if path == library:
                    return handle, floating
            handle = 0xD1000000 + len(library_handles) * 16
            library_handles[handle] = library
            return handle, floating
        if name == "dlsym":
            requested = cstring(x1).decode("ascii")
            if x0 not in library_handles:
                return 0, floating
            library = library_handles[x0]
            if requested in native_libraries.get(library, {}):
                return stub("_" + requested, library), floating
            if requested not in native_names:
                return 0, floating
            return stub("_" + requested), floating
        if name == "dlclose":
            return 0 if x0 in library_handles else error(22), floating
        if name == "ml_test_call_i32":
            return NativeCallback(x0, (x1 & 0xFFFFFFFF,)), floating
        if name in {"fmod", "fma", "sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "exp", "log", "log10", "pow", "floor", "ceil", "trunc", "fabs"}:
            left = struct.unpack("<d", struct.pack("<Q", machine.reg_read(r.UC_ARM64_REG_D0)))[0]
            right = struct.unpack("<d", struct.pack("<Q", machine.reg_read(r.UC_ARM64_REG_D1)))[0]
            try:
                if name == "fma":
                    third = struct.unpack("<d", struct.pack("<Q", machine.reg_read(r.UC_ARM64_REG_D2)))[0]
                    floating = left * right + third
                else:
                    floating = getattr(math, name)(left, right) if name in ("fmod", "atan2", "pow") else getattr(math, name)(left)
            except ValueError:
                floating = float("nan")
            except OverflowError:
                floating = float("inf")
            return 0, float(floating)
        raise EmulationFailure(f"missing system double: {name}")

    def poison_volatile():
        if not clobber_volatile:
            return
        for index in range(18):
            machine.reg_write(registers[index], (0xBAD0000000000000 | index))
        machine.reg_write(r.UC_ARM64_REG_NZCV, 0xA0000000)
        for index in tuple(range(8)) + tuple(range(16, 32)):
            machine.reg_write(r.UC_ARM64_REG_Q0 + index, 0xBAD0000000000000BAD0000000000000 | index)
        for index in range(8, 16):
            low = machine.reg_read(r.UC_ARM64_REG_D0 + index)
            machine.reg_write(r.UC_ARM64_REG_Q0 + index, low | ((0xBAD0000000000000 | index) << 64))

    def complete_native(result, floating):
        poison_volatile()
        machine.reg_write(registers[0], int(result) & ((1 << 64) - 1))
        if isinstance(result, NativeResult):
            for index, value in result.gpr.items():
                if index not in (0, 1):
                    raise EmulationFailure('invalid C aggregate integer result register')
                machine.reg_write(registers[index], value & ((1 << 64) - 1))
            for index, value in result.fp_bits.items():
                if index not in range(4):
                    raise EmulationFailure('invalid C HFA result register')
                machine.reg_write(r.UC_ARM64_REG_D0 + index, value & ((1 << 64) - 1))
        if floating is not None:
            machine.reg_write(r.UC_ARM64_REG_D0, struct.unpack("<Q", struct.pack("<d", floating))[0])

    def lock_mutex(address, attempt=False):
        if address not in mutexes:
            return 22
        mutex = mutexes[address]
        if mutex["owner"] is None:
            mutex["owner"], mutex["depth"] = current_thread, 1
            return 0
        if mutex["owner"] == current_thread and mutex["type"] == 2:
            mutex["depth"] += 1
            return 0
        if attempt:
            return 16
        if mutex["owner"] == current_thread and mutex["type"] == 1:
            return 35
        return _ThreadWait(("mutex", address))

    def unlock_mutex(address):
        nonlocal yield_requested
        if address not in mutexes:
            return 22
        mutex = mutexes[address]
        if mutex["owner"] != current_thread:
            return 1
        mutex["depth"] -= 1
        if not mutex["depth"]:
            mutex["owner"] = None
            for task in threads.values():
                if task["state"] == "blocked" and task["blocked"] == ("mutex", address):
                    task["state"], task["blocked"] = "ready", None
            yield_requested = True
        return 0

    def wake_condition(task_id, timed_out=False):
        task = threads[task_id]
        resume = task.get("condition_resume")
        if not resume or resume["signaled"]:
            return
        resume["signaled"] = True
        resume["result"] = 60 if timed_out else 0  # Darwin ETIMEDOUT
        condition = resume["condition"]
        if task_id in conditions.get(condition, ()):
            conditions[condition].remove(task_id)
        task["state"], task["blocked"] = "ready", None

    def create_thread(args):
        nonlocal thread_serial
        thread_pointer, attributes, entry_pointer, parameter = args[:4]
        if not thread_pointer or not entry_pointer or entry_pointer % 4:
            return 22
        if thread_serial >= 128:
            return 35
        if attributes:
            raise EmulationFailure("nondefault pthread attributes require an explicit fixture implementation")
        thread_serial += 1
        task = thread_serial
        stack = 0x8000000000 + task * 0x400000
        size = 0x200000
        machine.mem_map(stack, size, u.UC_PROT_READ | u.UC_PROT_WRITE)
        context = machine.context_save()
        for index in range(31):
            context.reg_write(registers[index], reserved if index == 18 else 0)
        for index in range(32):
            context.reg_write(r.UC_ARM64_REG_Q0 + index, 0)
        context.reg_write(r.UC_ARM64_REG_NZCV, 0)
        context.reg_write(r.UC_ARM64_REG_SP, stack + size - 0x100)
        context.reg_write(registers[0], parameter)
        context.reg_write(registers[30], worker_return)
        context.reg_write(r.UC_ARM64_REG_PC, entry_pointer)
        threads[task] = {"state": "ready", "context": context, "tls": {},
                         "thread": task, "callbacks": [], "blocked": None,
                         "initial_sp": stack + size - 0x100,
                         "destructor_counts": {}}
        machine.mem_write(thread_pointer, struct.pack("<Q", 0x1233 + task))
        return 0

    def switch_thread():
        nonlocal active_task, current_thread, tls_values, pending_callbacks
        nonlocal yield_requested, quantum_end, exclusive_open, exclusive_finished, clock_ticks
        clock_ticks += 10 * thread_quantum
        for task_id, task in threads.items():
            if task["state"] == "blocked" and task.get("deadline") is not None and task["deadline"] <= clock_ticks:
                wake_condition(task_id, True)
        ready = [task for task in sorted(threads) if threads[task]["state"] == "ready"]
        if not ready:
            deadlines = [(task.get("deadline"), task_id) for task_id, task in threads.items()
                         if task["state"] == "blocked" and task.get("deadline") is not None]
            if deadlines:
                clock_ticks = max(clock_ticks, min(deadlines)[0])
                for deadline, task_id in deadlines:
                    if deadline <= clock_ticks:
                        wake_condition(task_id, True)
                ready = [task for task in sorted(threads) if threads[task]["state"] == "ready"]
        alternatives = [task for task in ready if task > active_task] + [task for task in ready if task < active_task]
        yield_requested = False
        quantum_end = count + thread_quantum
        if not alternatives:
            if threads[active_task]["state"] != "ready":
                raise EmulationFailure("cooperative pthread execution deadlocked (no runnable thread)")
            return False
        previous = threads[active_task]
        previous["context"] = machine.context_save()
        previous["tls"] = tls_values
        previous["thread"] = current_thread
        previous["callbacks"] = pending_callbacks
        active_task = alternatives[0]
        target = threads[active_task]
        machine.context_restore(target["context"])
        # A context restore updates register state; an explicit PC write also
        # invalidates Unicorn's in-flight translated block at a code hook.
        machine.reg_write(r.UC_ARM64_REG_PC, target["context"].reg_read(r.UC_ARM64_REG_PC))
        tls_values = target["tls"]
        current_thread = target["thread"]
        pending_callbacks = target["callbacks"]
        exclusive_open = exclusive_finished = False
        return True

    def finish_thread():
        task = threads[active_task]
        if active_task == 1:
            raise EmulationFailure("main thread reached a worker return stub")
        if "result" not in task:
            if machine.reg_read(r.UC_ARM64_REG_SP) != task["initial_sp"]:
                raise EmulationFailure("pthread entry did not restore native SP")
            if any(machine.reg_read(registers[i]) != 0 for i in range(19, 30)):
                raise EmulationFailure("pthread entry did not preserve native callee-saved registers")
            if any(machine.reg_read(r.UC_ARM64_REG_D0 + i) != 0 for i in range(8, 16)):
                raise EmulationFailure("pthread entry changed Darwin nonvolatile FP registers")
            task["result"] = machine.reg_read(registers[0])
        # pthread destructors run with the key cleared; a destructor may set
        # it again. Four passes model PTHREAD_DESTRUCTOR_ITERATIONS.
        for key in sorted(tls_keys):
            value = tls_values.get(key, 0)
            destructor = tls_destructors.get(key, 0)
            calls = task["destructor_counts"].get(key, 0)
            if value and destructor and calls < 4:
                tls_values[key] = 0
                task["destructor_counts"][key] = calls + 1
                machine.reg_write(registers[30], worker_return)
                start_callback(NativeCallback(destructor, (value,)), "_pthread_tls_destructor", [value])
                return
        task["state"] = "finished"
        for other in threads.values():
            if other["state"] == "blocked" and other["blocked"] == active_task:
                other["state"] = "ready"
                other["blocked"] = None
        if native_trace is not None:
            native_trace.append(("pthread:return", (active_task,), task["result"]))
        switch_thread()

    def start_callback(request: NativeCallback, symbol: str, original_args):
        nonlocal tls_values, current_thread, foreign_serial
        if not request.address or request.address % 4:
            raise EmulationFailure("native callback has an invalid code pointer")
        if len(request.fp_args) > 8:
            raise EmulationFailure("pass spilled callback FP arguments in the exact stack byte image")
        stack_arguments = request.stack
        if len(request.args) > 8:
            if stack_arguments:
                raise EmulationFailure("use either raw callback stack bytes or integer tail arguments")
            stack_arguments = b"".join(struct.pack("<Q", value & ((1 << 64) - 1)) for value in request.args[8:])
        if len(stack_arguments) > 4096:
            raise EmulationFailure("callback fixture stack arguments exceed 4096 bytes")
        if len(pending_callbacks) >= 128:
            raise EmulationFailure("test callback nesting limit exceeded")
        caller_sp = machine.reg_read(r.UC_ARM64_REG_SP)
        caller_fp = machine.reg_read(registers[29])
        caller_lr = machine.reg_read(registers[30])
        outgoing_size = (len(stack_arguments) + 15) & ~15
        callback_fp = caller_sp - 16
        callback_sp = callback_fp - outgoing_size
        continuation_address = stub_base + 0x3000 + len(pending_callbacks) * 16
        frame = {
            "request": request, "symbol": symbol, "args": original_args,
            "sp": caller_sp, "fp": caller_fp, "lr": caller_lr,
            "callback_sp": callback_sp, "callback_fp": callback_fp, "continuation": continuation_address,
            "old_tls": tls_values, "old_thread": current_thread,
            "old_x27": machine.reg_read(registers[27]),
        }
        if request.foreign:
            foreign_serial += 1
            current_thread = foreign_serial
            tls_values = {}
            # A foreign C caller is allowed to hold an arbitrary callee-saved
            # value in x27. A callback must obtain managed TLS through pthread.
            machine.reg_write(registers[27], 0x27BAD00000000000 | current_thread)
        frame["nonvolatile"] = tuple(machine.reg_read(registers[i]) for i in range(19, 29))
        frame["fp_nonvolatile"] = tuple(machine.reg_read(r.UC_ARM64_REG_D0 + i) for i in range(8, 16))
        machine.mem_write(callback_fp, struct.pack("<QQ", caller_fp, caller_lr))
        if stack_arguments:
            machine.mem_write(callback_sp, stack_arguments)
        machine.mem_write(continuation_address, bytes.fromhex("c0035fd6"))
        machine.reg_write(r.UC_ARM64_REG_SP, callback_sp)
        machine.reg_write(registers[29], callback_fp)
        machine.reg_write(registers[30], continuation_address)
        poison_volatile()
        for index, value in enumerate(request.args[:8]):
            machine.reg_write(registers[index], value & ((1 << 64) - 1))
        for index, value in enumerate(request.fp_args):
            machine.reg_write(r.UC_ARM64_REG_D0 + index, struct.unpack("<Q", struct.pack("<d", value))[0])
        pending_callbacks.append(frame)
        machine.reg_write(r.UC_ARM64_REG_PC, request.address)

    def finish_callback():
        nonlocal tls_values, current_thread
        frame = pending_callbacks.pop()
        request = frame["request"]
        if machine.reg_read(r.UC_ARM64_REG_SP) != frame["callback_sp"]:
            raise EmulationFailure("C callback did not restore native SP")
        if machine.reg_read(registers[29]) != frame["callback_fp"]:
            raise EmulationFailure("C callback did not restore native frame pointer")
        after = tuple(machine.reg_read(registers[i]) for i in range(19, 29))
        if after != frame["nonvolatile"]:
            changed = [f"x{i+19}" for i, (a, b) in enumerate(zip(after, frame["nonvolatile"])) if a != b]
            raise EmulationFailure("C callback changed callee-saved registers: " + ", ".join(changed))
        after_fp = tuple(machine.reg_read(r.UC_ARM64_REG_D0 + i) for i in range(8, 16))
        if after_fp != frame["fp_nonvolatile"]:
            raise EmulationFailure("C callback changed Darwin nonvolatile floating registers")
        integer = machine.reg_read(registers[0])
        floating = struct.unpack("<d", struct.pack("<Q", machine.reg_read(r.UC_ARM64_REG_D0)))[0]
        machine.reg_write(r.UC_ARM64_REG_SP, frame["sp"])
        machine.reg_write(registers[29], frame["fp"])
        machine.reg_write(registers[30], frame["lr"])
        if request.foreign:
            tls_values, current_thread = frame["old_tls"], frame["old_thread"]
            machine.reg_write(registers[27], frame["old_x27"])
        result = request.continuation(integer, floating) if request.continuation else integer
        if isinstance(result, NativeCallback):
            start_callback(result, frame["symbol"], frame["args"])
            return
        integer_result, fp_result = result if isinstance(result, tuple) else (result, None)
        complete_native(integer_result, fp_result)
        if native_trace is not None:
            native_trace.append((frame["symbol"] + ":callback-return", tuple(frame["args"]), integer_result))
        machine.reg_write(r.UC_ARM64_REG_PC, frame["lr"])

    def hook(uc, address, size, _):
        nonlocal status, failure, count, yield_requested, exclusive_open, exclusive_finished, quantum_end
        try:
            count += 1
            recent_instructions.append(address)
            if count > instruction_limit:
                snapshots = []
                for task_id, task in threads.items():
                    state = machine if task_id == active_task else task["context"]
                    pc = state.reg_read(r.UC_ARM64_REG_PC)
                    gs = state.reg_read(registers[27])
                    detail = {"thread": task_id, "state": task["state"],
                              "pc": hex(pc), "blocked": task["blocked"]}
                    if gs:
                        try:
                            context = struct.unpack("<Q", machine.mem_read(gs + 40, 8))[0]
                            detail["context"] = hex(context)
                            detail["gc_state"] = struct.unpack("<I", machine.mem_read(context + 128, 4))[0]
                        except u.UcError:
                            pass
                    snapshots.append(detail)
                raise EmulationFailure(f"ARM64 program exceeded the instruction limit: {snapshots!r}")
            if uc.reg_read(r.UC_ARM64_REG_X18) != reserved:
                raise EmulationFailure(f"ARM64 code modified reserved x18 near {address:#x}")
            if pending_callbacks and address == pending_callbacks[-1]["continuation"]:
                finish_callback()
                return
            if address == worker_return:
                finish_thread()
                return
            if address == return_address:
                status = uc.reg_read(registers[0]) & 255
                uc.emu_stop()
                return
            if address not in stubs:
                if exclusive_finished:
                    exclusive_open = exclusive_finished = False
                if not exclusive_open and len(threads) > 1 and (yield_requested or count >= quantum_end):
                    if switch_thread():
                        return
                word = instruction_words.get(address)
                if word is None:
                    word = struct.unpack("<I", uc.mem_read(address, 4))[0]
                    instruction_words[address] = word
                if word & 0xFFFFFC00 in (0xC85FFC00, 0x885FFC00):
                    exclusive_open = True
                elif word & 0xFFE0FC00 in (0xC800FC00, 0x8800FC00) or word == 0xD5033F5F:
                    exclusive_finished = True
                # Architectural YIELD is a CPU hint, not pthread scheduling.
                # The runtime's contended spin path already calls sched_yield;
                # forcing two context switches there creates a deterministic
                # lock convoy that an ordinary CPU hint does not require.
                return
            if uc.reg_read(r.UC_ARM64_REG_SP) % 16:
                raise EmulationFailure("system call arrived with a misaligned Apple ARM64 stack")
            symbol = stubs[address]
            args = [uc.reg_read(registers[i]) for i in range(8)]
            x0 = args[0]
            if symbol in ("_exit", "__exit", "_abort"):
                status = x0 & 255
                if symbol == "_abort":
                    status = 134
                if native_trace is not None:
                    native_trace.append((symbol, tuple(args), None))
                uc.emu_stop()
                return
            if address in custom_stubs:
                value = custom_stubs[address](uc, args)
                result, floating = value if isinstance(value, tuple) else (value, None)
            else:
                result, floating = native_call(symbol[1:], args)
            if native_trace is not None:
                native_trace.append((symbol, tuple(args), floating if floating is not None else result))
            if isinstance(result, NativeCallback):
                start_callback(result, symbol, args)
                return
            if isinstance(result, _ThreadWait):
                threads[active_task]["state"] = "blocked"
                threads[active_task]["blocked"] = result.thread
                switch_thread()
                return
            if symbol in ("_poll", "_mprotect", "_munmap", "_madvise", "_clock_gettime", "_nanosleep"):
                # C int return values are only defined in W0; an all-ones W0
                # must be sign-extended by a caller that consumes a signed int.
                result &= 0xFFFFFFFF
            complete_native(result, floating)
            # Execute the real RET instruction; LR and all callee-saved
            # registers remain intact, just as a conforming system function.
        except Exception as exc:
            failure = exc
            uc.emu_stop()

    machine.hook_add(u.UC_HOOK_CODE, hook)
    try:
        machine.emu_start(entry, return_address + 4, count=instruction_limit + 1)
    except u.UcError as exc:
        pc = machine.reg_read(r.UC_ARM64_REG_PC)
        register_detail = " ".join(f"x{i}={machine.reg_read(registers[i]):#x}" for i in (0, 1, 2, 4, 16, 25, 27))
        tail = [(hex(address), bytes(machine.mem_read(address, 4)).hex()) for address in recent_instructions]
        raise EmulationFailure(f"ARM64 execution failed at {pc:#x}: {exc}; {register_detail}; preceding A64={tail!r}") from exc
    if failure:
        raise failure
    if status is None:
        raise EmulationFailure("ARM64 program ended without returning or exiting")
    return bytes(output), status
