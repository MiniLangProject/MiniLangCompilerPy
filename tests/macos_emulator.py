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
import random
import struct
from typing import Callable


class EmulationFailure(AssertionError):
    """The image or executed program violates the independent test contract."""


@dataclass(frozen=True)
class Segment:
    name: str
    va: int
    vm_size: int
    file_offset: int
    file_size: int
    maximum_protection: int
    protection: int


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
              clobber_volatile: bool = True) -> tuple[bytes, int]:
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

    def stub(symbol: str) -> int:
        if symbol not in ("_write", "_exit", "__exit", "_memcmp"):
            raise EmulationFailure(f"test loader has no system double for {symbol!r}")
        if symbol not in symbols:
            address = stub_base + len(symbols) * 16
            symbols[symbol] = address
            stubs[address] = symbol
            machine.mem_write(address, bytes.fromhex("c0035fd6"))  # RET X30
        return symbols[symbol]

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
    output = bytearray()
    status = None
    failure = None
    count = 0
    reserved = 0x185A185A185A185A
    machine.reg_write(r.UC_ARM64_REG_X18, reserved)
    machine.reg_write(r.UC_ARM64_REG_SP, stack_base + stack_size - 0x100)
    machine.reg_write(r.UC_ARM64_REG_X0, 0)
    machine.reg_write(r.UC_ARM64_REG_X1, 0)
    # A C main that returns is allowed as well as an explicit exit() call.
    return_address = stub_base + 0x3FF0
    machine.reg_write(r.UC_ARM64_REG_LR, return_address)
    registers = [getattr(r, f"UC_ARM64_REG_X{i}") for i in range(31)]

    def hook(uc, address, size, _):
        nonlocal status, failure, count
        try:
            count += 1
            if count > instruction_limit:
                raise EmulationFailure("ARM64 program exceeded the instruction limit")
            if uc.reg_read(r.UC_ARM64_REG_X18) != reserved:
                raise EmulationFailure(f"ARM64 code modified reserved x18 near {address:#x}")
            if address == return_address:
                status = uc.reg_read(registers[0]) & 255
                uc.emu_stop()
                return
            if address not in stubs:
                return
            if uc.reg_read(r.UC_ARM64_REG_SP) % 16:
                raise EmulationFailure("system call arrived with a misaligned Apple ARM64 stack")
            symbol = stubs[address]
            x0, x1, x2 = [uc.reg_read(registers[i]) for i in range(3)]
            if symbol in ("_exit", "__exit"):
                status = x0 & 255
                uc.emu_stop()
                return
            if symbol == "_write":
                if x0 not in (1, 2) or x2 > 8 * 1024 * 1024:
                    raise EmulationFailure("invalid write arguments")
                length = min(x2, write_chunk) if write_chunk else x2
                content = bytes(uc.mem_read(x1, length)) if length else b""
                if x0 == 1:
                    output.extend(content)
                result = length
            elif symbol == "_memcmp":
                if x2 > 8 * 1024 * 1024:
                    raise EmulationFailure("invalid memcmp length")
                left = bytes(uc.mem_read(x0, x2)) if x2 else b""
                right = bytes(uc.mem_read(x1, x2)) if x2 else b""
                result = next((a - b for a, b in zip(left, right) if a != b), 0) & 0xFFFFFFFF
            else:
                raise EmulationFailure(f"missing system double: {symbol}")
            if clobber_volatile:
                for index in range(1, 18):
                    uc.reg_write(registers[index], (0xBAD0000000000000 | index))
                uc.reg_write(r.UC_ARM64_REG_NZCV, 0xA0000000)
            uc.reg_write(registers[0], result)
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
        raise EmulationFailure(f"ARM64 execution failed at {pc:#x}: {exc}") from exc
    if failure:
        raise failure
    if status is None:
        raise EmulationFailure("ARM64 program ended without returning or exiting")
    return bytes(output), status
