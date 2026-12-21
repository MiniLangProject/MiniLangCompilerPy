"""Native library exports, ABI adapters and managed value ownership.

Windows/Linux use the ordinary language backend. The old runtime-free emitter
is retained for the MinUX target until its host-entrance contract is available.
"""

from __future__ import annotations

import re
import os
from pathlib import Path

from . import minilang_parser as ml
from .asm import Asm
from .elf import build_shared_elf64
from .errors import CompileError
from .frontend import parse_program
from .pe import build_dll
from .arm64 import Arm64
from .macho import build_macho_arm64
from .constants import TAG_INT, TAG_BOOL, TAG_PTR, OBJ_STRUCT, ERROR_STRUCT_ID
from .tools import enc_void, align_up, align_to_mod
from .library_support import SOURCE as SUPPORT_SOURCE


_WINDOWS_ARGS = ('rcx', 'rdx', 'r8', 'r9')
_SYSV_ARGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
_TEMPORARIES = ('rax', 'r10', 'r11')


def _emit_arm_expression(asm, expr, params, depth=0):
    if depth == 3:
        raise CompileError('library expression needs more than three temporary registers', pos=expr.pos)
    dest = 9 + depth  # x0..x5 remain intact until the final return move.
    if isinstance(expr, ml.Num) and type(expr.value) is int:
        asm.mov_imm(dest, expr.value)
        return
    if isinstance(expr, ml.Var) and expr.name in params:
        asm.mov_reg(dest, params.index(expr.name))
        return
    if isinstance(expr, ml.Unary) and expr.op == '-':
        _emit_arm_expression(asm, expr.right, params, depth)
        asm.neg(dest, dest)
        return
    if isinstance(expr, ml.Bin) and expr.op in ('+', '-', '*'):
        _emit_arm_expression(asm, expr.left, params, depth)
        _emit_arm_expression(asm, expr.right, params, depth + 1)
        {'+': asm.add_reg, '-': asm.sub_reg, '*': asm.mul}[expr.op](dest, dest, dest + 1)
        return
    raise CompileError('library expressions support only i64 parameters, integer literals and +, -, *', pos=expr.pos)


def _emit_expression(asm: Asm, expr: ml.Expr, params: list[str], arg_regs: tuple[str, ...],
                     depth: int = 0) -> None:
    if depth == len(_TEMPORARIES):
        raise CompileError('library expression needs more than three temporary registers', pos=expr.pos)
    dest = _TEMPORARIES[depth]
    if isinstance(expr, ml.Num) and type(expr.value) is int:
        asm.mov_r64_imm64(dest, expr.value)
        return
    if isinstance(expr, ml.Var) and expr.name in params:
        index = params.index(expr.name)
        if index < len(arg_regs):
            asm.mov_r64_r64(dest, arg_regs[index])
        else:
            # Windows x64 places arguments after the return address and 32-byte home space.
            asm.mov_r64_membase_disp(dest, 'rsp', 8 * (index + 1))
        return
    if isinstance(expr, ml.Unary) and expr.op == '-':
        _emit_expression(asm, expr.right, params, arg_regs, depth)
        asm.neg_r64(dest)
        return
    if isinstance(expr, ml.Bin) and expr.op in ('+', '-', '*'):
        _emit_expression(asm, expr.left, params, arg_regs, depth)
        _emit_expression(asm, expr.right, params, arg_regs, depth + 1)
        op = {'+': asm.add_r64_r64, '-': asm.sub_r64_r64, '*': asm.imul_r64_r64}
        op[expr.op](dest, _TEMPORARIES[depth + 1])
        return
    raise CompileError('library expressions support only i64 parameters, integer literals and +, -, *',
                       pos=expr.pos)


def compile_library(input_path: str, output_path: str, target: str,
                    defines: dict[str, bool | int | str], *, syntax: str = "auto") -> None:
    """Emit each top-level function as an unqualified native export."""
    output = Path(output_path)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', output.name):
        raise CompileError('library output requires an ASCII filename using letters, digits, _, . or -')

    ml.set_compile_target(target)
    ml.set_compile_defines(defines)
    _, statements = parse_program(ml, input_path, apply_function_contracts=False, syntax=syntax)
    asm = Arm64() if target == 'macos-arm64' else Asm()
    exports: list[tuple[str, int, int]] = []
    names: set[str] = set()
    arg_regs = _WINDOWS_ARGS if target == 'windows-x64' else _SYSV_ARGS
    for fn in statements:
        if isinstance(fn, ml.NamespaceDecl):
            continue
        if not isinstance(fn, ml.FunctionDef) or fn.name == 'main':
            raise CompileError('library source must contain only top-level functions other than main',
                               pos=fn.pos)
        if fn.name in names:
            raise CompileError(f'duplicate library export {fn.name}', pos=fn.pos)
        if len(exports) == 65536:
            raise CompileError('library supports at most 65536 exports', pos=fn.pos)
        if (fn.return_type != 'i64' or fn.return_optional or len(fn.params) > len(_SYSV_ARGS)
                or any(ty != 'i64' for ty in fn.param_types) or any(fn.param_optional)
                or any(default is not None for default in fn.param_defaults)
                or fn.variadic_index >= 0 or fn.is_async or fn.is_iterator or fn.is_synchronized):
            raise CompileError(f'library function {fn.name} must take up to six required i64 parameters and return i64',
                               pos=fn.pos)
        if len(fn.body) != 1 or not isinstance(fn.body[0], ml.Return):
            raise CompileError(f'library function {fn.name} requires one return expression', pos=fn.pos)
        expr = fn.body[0].expr
        if expr is None:
            raise CompileError(f'library function {fn.name} requires one return expression', pos=fn.pos)
        start = asm.pos
        if target == 'macos-arm64':
            _emit_arm_expression(asm, expr, fn.params)
            asm.mov_reg(0, 9)
        else:
            _emit_expression(asm, expr, fn.params, arg_regs)
        asm.ret()
        exports.append((fn.name, start, asm.pos - start))
        names.add(fn.name)

    if not exports:
        raise CompileError('library requires at least one exported function')
    text = bytes(asm.buf)
    if target == 'macos-arm64':
        output.write_bytes(build_macho_arm64(text, b'', b'', 0, [],
                                            dylib_name='@rpath/' + output.name, native_exports=exports))
        return
    build = build_dll if target == 'windows-x64' else build_shared_elf64
    output.write_bytes(build(text, output.name, exports))


# [public symbol, managed function, ABI parameters, ABI result, parameter names]
# 'handle' is a generation-checked library-owned value. 'raw' is the handle ID
# itself (retain/release). 'thread' is injected and absent from the C prototype.
API_SPECS = [
    ['ml_value_i64', '__ml_lib_integer', ['i64'], 'handle', ['value']],
    ['ml_value_get_i64', '__ml_lib_integer', ['handle'], 'i64', ['value']],
    ['ml_value_f64', '__ml_lib_float', ['double'], 'handle', ['value']],
    ['ml_value_get_f64', '__ml_lib_float', ['handle'], 'double', ['value']],
    ['ml_value_bool', '__ml_lib_bool', ['bool'], 'handle', ['value']],
    ['ml_value_get_bool', '__ml_lib_bool', ['handle'], 'bool', ['value']],
    ['ml_value_retain', '__ml_lib_retain', ['raw'], 'raw', ['value']],
    ['ml_value_release', '__ml_lib_release', ['raw'], 'status', ['value']],
    ['ml_value_string', '__ml_lib_string', ['ptr', 'i64'], 'handle', ['data', 'length']],
    ['ml_value_bytes', '__ml_lib_bytes', ['ptr', 'i64'], 'handle', ['data', 'length']],
    ['ml_value_size', '__ml_lib_size', ['handle'], 'status', ['value']],
    ['ml_value_type', '__ml_lib_type', ['handle'], 'handle', ['value']],
    ['ml_value_is_error', '__ml_lib_is_error', ['handle'], 'bool', ['value']],
    ['ml_value_error_code', '__ml_lib_error_code', ['handle'], 'i64', ['value']],
    ['ml_value_error_message', '__ml_lib_error_message', ['handle'], 'handle', ['value']],
    ['ml_value_copy_utf8', '__ml_lib_copy_utf8', ['handle', 'ptr', 'i64'], 'status', ['value', 'buffer', 'capacity']],
    ['ml_value_copy_bytes', '__ml_lib_copy_bytes', ['handle', 'ptr', 'i64'], 'status', ['value', 'buffer', 'capacity']],
    ['ml_value_array', '__ml_lib_array', ['i64'], 'handle', ['length']],
    ['ml_value_array_get', '__ml_lib_array_get', ['handle', 'i64'], 'handle', ['value', 'index']],
    ['ml_value_array_set', '__ml_lib_array_set', ['handle', 'i64', 'handle'], 'status', ['value', 'index', 'item']],
    ['ml_invoke', '__ml_lib_invoke', ['ptr', 'i64', 'ptr'], 'handle', ['name', 'count', 'arguments']],
    ['ml_call', '__ml_lib_call', ['handle', 'i64', 'ptr'], 'handle', ['callable', 'count', 'arguments']],
    ['ml_last_error', '__ml_lib_last_error', ['thread'], 'handle', ['thread']],
    ['ml_clear_error', '__ml_lib_clear_error', ['thread'], 'void', ['thread']],
]

INTEGER_TYPES = {'int', 'i8', 'u8', 'i16', 'u16', 'i32', 'u32', 'i64', 'u64', 'ptr', 'pointer'}
FLOAT_TYPES = {'float', 'double', 'f32', 'f64'}


def _abi_type(name, optional=False, variadic=False):
    if optional or variadic:
        return 'handle'
    name = str(name or '')
    if name in INTEGER_TYPES or name in FLOAT_TYPES or name in ('bool', 'void'):
        return {'int': 'i64', 'float': 'double', 'f64': 'double', 'pointer': 'ptr'}.get(name, name)
    return 'handle'


def _managed_type(name):
    if name in INTEGER_TYPES:
        return 'int'
    if name in ('double', 'f32', 'f64'):
        return '__ml_native_number'
    if name == 'float':
        return 'float'
    return name


def _nodes(value):
    if isinstance(value, (list, tuple)):
        for item in value:
            yield from _nodes(item)
    elif hasattr(value, '__dict__'):
        yield value
        for key, child in list(vars(value).items()):
            if not key.startswith('_'):
                yield from _nodes(child)


def _support_program(frontend, source):
    filename = '<native-library-support>'
    parser = frontend.Parser(frontend.tokenize(source), source, filename)
    statements = parser.parse_program()
    for node in _nodes(statements):
        node._filename = filename
    return statements


def prepare_program(frontend, program, input_path, target):
    """Keep the normal AST and append ownership/dispatch support to the image."""
    entry = os.path.realpath(os.path.abspath(input_path))
    functions = []
    file_prefixes = {}
    def collect(statements, prefix='', current_file=None):
        for node in statements:
            filename = getattr(node, '_filename', None) or current_file or input_path
            if filename != current_file:
                current_file = filename
                prefix = file_prefixes.get(filename, '')
            if isinstance(node, frontend.NamespaceDecl):
                prefix = node.name + '.'
                file_prefixes[filename] = prefix
            elif isinstance(node, frontend.NamespaceDef):
                collect(node.body, prefix + node.name + '.', current_file)
            elif isinstance(node, frontend.FunctionDef) and os.path.realpath(os.path.abspath(filename)) == entry:
                functions.append((node, prefix + node.name))
    collect(program)
    reserved = {spec[0] for spec in API_SPECS} | {'ml_library_status', 'ml_library_shutdown'}
    specs = []
    names = set(reserved)
    for fn, qname in functions:
        public = qname.replace('.', '__')
        if public.startswith('__ml_lib_') or public in names:
            raise CompileError(f'conflicting or reserved library export {public}', fn.pos, input_path)
        names.add(public)
        types = list(fn.param_types or [])
        types += [None] * (len(fn.params) - len(types))
        optional = list(fn.param_optional or []) + [False] * len(fn.params)
        param_abi = [('handle' if ty == 'void' else _abi_type(ty, optional[i], i == fn.variadic_index)) for i, ty in enumerate(types)]
        result_abi = _abi_type(fn.return_type, fn.return_optional)
        if fn.is_async or fn.is_iterator:
            result_abi = 'handle'
        specs.append([public, qname, param_abi, result_abi, list(fn.params)])
    # A native MiniLang module may expose only types, interfaces or globals.
    # The ownership/lifecycle C API still supplies valid native exports.
    if len(specs) + len(API_SPECS) > 65536:
        raise CompileError('library supports at most 65536 exports', filename=input_path)

    # Keep ABI widths in the export metadata, but use the established managed
    # numeric contracts inside ordinary function bodies. Binary layouts and
    # extern declarations keep their fixed-width types.
    for node in _nodes(program):
        if isinstance(node, (frontend.FunctionDef, getattr(frontend, 'Lambda', frontend.FunctionDef))):
            node.param_types = [_managed_type(ty) for ty in node.param_types]
            node.return_type = _managed_type(node.return_type)
        if isinstance(node, (frontend.IsType, frontend.TypeGuard)):
            node.type_name = _managed_type(node.type_name)
        if isinstance(node, (frontend.Assign, frontend.ConstDecl)) and hasattr(node, 'declared_type'):
            node.declared_type = _managed_type(node.declared_type)

    dispatch = ['function __ml_lib_dispatch(name, args)']
    for (fn, _qname), spec in zip(functions, specs):
        public, qname = spec[:2]
        dispatch.append(f'  if name == "{public}" or name == "{qname}" then')
        fixed = fn.variadic_index if fn.variadic_index >= 0 else len(fn.params)
        defaults = list(fn.param_defaults or []) + [None] * len(fn.params)
        minimum = max([i + 1 for i in range(fixed) if defaults[i] is None] or [0])
        for count in range(minimum, fixed + (0 if fn.variadic_index >= 0 else 1)):
            supplied = ', '.join(f'args[{i}]' for i in range(count))
            dispatch.append(f'    if len(args) == {count} then return try({qname}({supplied})) end if')
        if fn.variadic_index >= 0:
            dispatch.extend([f'    if len(args) >= {fixed} then',
                             f'      tail = array(len(args) - {fixed}, void)',
                             f'      i = {fixed}', '      while i < len(args)',
                             f'        tail[i - {fixed}] = try(args[i])', '        i = i + 1',
                             '      end while', f'      callable = {qname}'])
            supplied = ', '.join([f'args[{i}]' for i in range(fixed)] + ['tail'])
            dispatch.extend([f'      return try(callable({supplied}))', '    end if'])
        dispatch.extend(['    return error(1606, "Wrong number of native arguments")', '  end if'])
    dispatch.extend(['  return error(1607, "Unknown native library export")', 'end function'])
    # Every closure arity present in the compilation gets a normal indirect
    # call site. This keeps closure environments and argument checking in the
    # existing compiler rather than maintaining a second call implementation.
    max_arity = max([max(len(getattr(node, 'params', []) or []) + 1,
                        len(getattr(node, 'fields', []) or [])) for node in _nodes(program)] + [32])
    dispatch.append('function __ml_lib_dispatch_callable(callable, args)')
    for count in range(max_arity + 1):
        supplied = ', '.join(f'args[{i}]' for i in range(count))
        dispatch.append(f'  if len(args) == {count} then return try(callable({supplied})) end if')
    dispatch.extend(['  return error(1606, "Wrong number of callable arguments")', 'end function'])
    native_lib = 'msvcrt.dll' if target == 'windows-x64' else 'libc.so.6'
    native_copy_lib = 'kernel32.dll' if target == 'windows-x64' else native_lib
    native_copy = 'RtlMoveMemory' if target == 'windows-x64' else 'memmove'
    native_copy_result = 'void' if target == 'windows-x64' else 'ptr'
    prefix = (f'extern function __ml_lib_memmove(destination as ptr, source as ptr, count as u64) '
              f'from "{native_copy_lib}" symbol "{native_copy}" returns {native_copy_result}\n'
              f'extern function __ml_lib_strlen(value as ptr) from "{native_lib}" symbol "strlen" returns u64\n')
    support = _support_program(frontend, prefix + SUPPORT_SOURCE + '\n' + '\n'.join(dispatch))
    # Ownership globals must exist before user module initializers can call
    # code that returns objects. User initialization order is otherwise intact.
    return support + program, specs + [list(spec) for spec in API_SPECS]


def write_header(specs, output_path):
    """Write the exact native prototypes alongside the generated image."""
    mapping = {'handle': 'ml_value', 'raw': 'ml_value', 'status': 'int64_t', 'ptr': 'void *',
               'i64': 'int64_t', 'u64': 'uint64_t', 'i32': 'int32_t', 'u32': 'uint32_t',
               'i16': 'int16_t', 'u16': 'uint16_t', 'i8': 'int8_t', 'u8': 'uint8_t',
               'bool': 'uint8_t', 'double': 'double', 'f32': 'float', 'void': 'void'}
    guard = 'MINILANG_' + re.sub('[^A-Za-z0-9]', '_', Path(output_path).name).upper() + '_H'
    lines = [f'#ifndef {guard}', f'#define {guard}', '#include <stdint.h>',
             '#ifdef __cplusplus', 'extern "C" {', '#endif', '',
             'typedef uint64_t ml_value;',
             '/* 0 is void. Handles belong to this library; release each owned handle.',
             ' * Managed integers range from -(1LL<<60) through (1LL<<60)-1.',
             ' * ml_value_retain returns a NEW independently owned handle.',
             ' * UTF-8/bytes copies exclude a NUL terminator. Status 0 means success.',
             ' * A failing status/size/copy returns -1; other scalar failures return 0.',
             ' * ml_last_error returns an owned error handle for the calling thread.',
             ' * Stop workers and release values before unloading the library. */', '']
    for public, _qname, params, result, names in specs:
        args = [f'{mapping[ty]} arg{i}' for i, ty in enumerate(params) if ty != 'thread']
        lines.append(f'{mapping[result]} {public}({", ".join(args) or "void"});')
    lines.extend(['', '/* Status: 0 uninitialized, 1 initializing, 2 ready, 3 failed, 4 closed.',
                  ' * Shutdown: 0 success/already closed, 1 busy, 2 failure.',
                  ' * Shutdown is nonblocking and requires no live handles or workers. */',
                  'int64_t ml_library_status(void);', 'int64_t ml_library_shutdown(void);',
                  '', '#ifdef __cplusplus', '}', '#endif', f'#endif /* {guard} */', ''])
    Path(str(output_path) + '.h').write_text('\n'.join(lines), encoding='utf-8')


def _error_branch(cg, label):
    a = cg.asm
    good = f'library_not_error_{cg.new_label_id()}'
    a.mov_r64_r64('r11', 'rax')
    a.and_r64_imm('r11', 7)
    a.cmp_r64_imm('r11', TAG_PTR)
    a.jcc('ne', good)
    a.test_r64_r64('rax', 'rax')
    a.jcc('e', good)
    a.mov_r32_membase_disp('r11d', 'rax', 0)
    a.cmp_r32_imm('r11d', OBJ_STRUCT)
    a.jcc('ne', good)
    a.mov_r32_membase_disp('r11d', 'rax', 4)
    a.cmp_r32_imm('r11d', ERROR_STRUCT_ID)
    a.jcc('e', label)
    a.mark(good)


def _integer_from_native(a, kind, fail):
    """Normalize narrow C registers and reject unrepresentable signed61 input."""
    widths = {'i8': 8, 'u8': 8, 'i16': 16, 'u16': 16, 'i32': 32, 'u32': 32}
    if kind in widths:
        shift = 64 - widths[kind]
        a.shl_rax_imm8(shift)
        if kind.startswith('i'):
            a.sar_r64_imm8('rax', shift)
        else:
            a.shr_r64_imm8('rax', shift)
    if kind in ('u64', 'ptr', 'raw'):
        a.test_r64_r64('rax', 'rax')
        a.jcc('s', fail)
    a.mov_r64_r64('r11', 'rax')
    a.shl_rax_imm8(3)
    a.sar_r64_imm8('rax', 3)
    a.cmp_r64_r64('rax', 'r11')
    a.jcc('ne', fail)
    a.shl_rax_imm8(3)
    a.or_rax_imm8(TAG_INT)


def _integer_to_native(cg, kind, fail):
    a = cg.asm
    cg._emit_extern_arg_to_native('i64', fail, 0)
    limits = {'i8': (-128, 127), 'u8': (0, 255), 'i16': (-32768, 32767),
              'u16': (0, 65535), 'i32': (-2147483648, 2147483647),
              'u32': (0, 4294967295), 'u64': (0, (1 << 60) - 1),
              'ptr': (0, (1 << 60) - 1), 'raw': (0, (1 << 60) - 1)}
    if kind in limits:
        low, high = limits[kind]
        a.mov_r64_imm64('r11', low)
        a.cmp_r64_r64('rax', 'r11')
        a.jcc('l', fail)
        a.mov_r64_imm64('r11', high)
        a.cmp_r64_r64('rax', 'r11')
        a.jcc('g', fail)


def _emit_export(cg, spec, index):
    public, qname, params, result, _names = spec
    a = cg.asm
    label = f'ml_export_{index}'
    invalid = label + '_invalid'
    invalid_handle = label + '_invalid_handle'
    failed = label + '_error'
    converted = label + '_converted'
    leave = label + '_leave'
    no_context = label + '_no_context'
    restore = label + '_restore'
    n = len(params)
    shadow = align_up(32 + max(0, n - 4) * 8, 16)
    raw_base = shadow
    roots = align_up(raw_base + n * 8, 8)
    result_root = roots + n * 8
    root_top = result_root + 16
    boundary = root_top
    record = boundary + 64
    raw_result = record + 32
    xmm_save = align_up(raw_result + 8, 16)
    frame = align_to_mod(xmm_save + 160, 16, 8)
    start = a.pos
    a.mark(label)
    saves = ('rbx', 'rbp', 'rsi', 'rdi', 'r12', 'r13', 'r14', 'r15')
    for reg in saves:
        a.push_reg(reg)
    a.sub_rsp_imm32(frame)
    for reg in range(6, 16):
        a.movdqu_membase_disp_xmm('rsp', xmm_save + (reg - 6) * 16, f'xmm{reg}')

    # Save native arguments before touching the host/managed TLS or calling
    # allocators. System V counts integer and SIMD argument registers separately.
    integer_index = floating_index = stack_index = physical_index = 0
    for i, kind in enumerate(params):
        if kind == 'thread':
            continue
        floating = kind in ('double', 'f32')
        if cg.target == 'windows-x64':
            if physical_index < 4:
                location = ('float', f'xmm{physical_index}') if floating else ('reg', _WINDOWS_ARGS[physical_index])
            else:
                location = ('stack', frame + 64 + 40 + (physical_index - 4) * 8)
        elif floating and floating_index < 8:
            location = ('float', f'xmm{floating_index}')
            floating_index += 1
        elif not floating and integer_index < 6:
            location = ('reg', _SYSV_ARGS[integer_index])
            integer_index += 1
        else:
            location = ('stack', frame + 64 + 8 + stack_index * 8)
            stack_index += 1
        physical_index += 1
        source_kind, source = location
        if source_kind == 'float':
            a.movsd_membase_disp_xmm('rsp', raw_base + i * 8, str(source))
        else:
            if source_kind == 'reg':
                a.mov_r64_r64('rax', str(source))
            else:
                a.mov_r64_membase_disp('rax', 'rsp', int(source))
            a.mov_membase_disp_r64('rsp', raw_base + i * 8, 'rax')

    a.lea_r64_membase_disp('rcx', 'rsp', boundary)
    a.call('ml_library_enter')
    a.test_r64_r64('rax', 'rax')
    a.jcc('ne', no_context)
    cg.emit_gc_clear_root_slots(roots, root_top)
    cg.emit_gc_push_root_frame(record, roots, root_top)

    if not qname.startswith('__ml_lib_'):
        a.mov_r64_membase_disp('rcx', 'rsp', boundary + 32)
        a.shl_r64_imm8('rcx', 3)
        a.or_r64_imm8('rcx', TAG_INT)
        a.mov_r64_imm64('r10', enc_void())
        a.call('fn_user___ml_lib_clear_error')

    for i, kind in enumerate(params):
        if kind == 'thread':
            a.mov_r64_membase_disp('rax', 'rsp', boundary + 32)
            _integer_from_native(a, 'i64', invalid)
        elif kind in ('double', 'f32'):
            if kind == 'f32':
                a.movss_xmm_membase_disp('xmm0', 'rsp', raw_base + i * 8)
                a.cvtss2sd_xmm_xmm('xmm0', 'xmm0')
            else:
                a.movsd_xmm_membase_disp('xmm0', 'rsp', raw_base + i * 8)
            cg.emit_force_xmm0_to_float_value()
        elif kind == 'handle':
            a.mov_r64_membase_disp('rax', 'rsp', raw_base + i * 8)
            _integer_from_native(a, 'raw', invalid_handle)
            a.mov_r64_r64('rcx', 'rax')
            a.mov_r64_imm64('r10', enc_void())
            a.call('fn_user___ml_lib_valid')
            a.cmp_r64_imm('rax', 10)  # encoded true
            a.jcc('ne', invalid_handle)
            a.mov_r64_membase_disp('rcx', 'rsp', raw_base + i * 8)
            a.shl_r64_imm8('rcx', 3)
            a.or_r64_imm8('rcx', TAG_INT)
            a.mov_r64_imm64('r10', enc_void())
            a.call('fn_user___ml_lib_get')
        else:
            a.mov_r64_membase_disp('rax', 'rsp', raw_base + i * 8)
            if kind == 'bool':
                a.and_r64_imm('rax', 255)
                a.test_r64_r64('rax', 'rax')
                a.setcc_al('ne')
                a.movzx_r32_r8('eax', 'al')
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_BOOL)
            else:
                _integer_from_native(a, kind, invalid)
        a.mov_membase_disp_r64('rsp', roots + i * 8, 'rax')

    for i in range(n):
        if i < 4:
            a.mov_r64_membase_disp(_WINDOWS_ARGS[i], 'rsp', roots + i * 8)
        else:
            a.mov_r64_membase_disp('rax', 'rsp', roots + i * 8)
            a.mov_membase_disp_r64('rsp', 32 + (i - 4) * 8, 'rax')
    a.mov_r64_imm64('r10', enc_void())
    a.call('fn_user_' + qname)
    a.mov_membase_disp_r64('rsp', result_root, 'rax')
    # Error values returned deliberately remain usable handles. Scalar exports
    # report errors out of band without terminating the host process.
    if public not in ('ml_last_error', 'ml_value_retain', 'ml_value_is_error',
                       'ml_value_error_code', 'ml_value_error_message'):
        _error_branch(cg, failed)
    a.jmp(converted)

    a.mark(invalid_handle)
    cg._emit_make_error_const(1601, 'Invalid or released library handle')
    a.jmp(failed)
    a.mark(invalid)
    cg._emit_make_error_const(1605, 'Native value is outside its MiniLang ABI range or type')
    a.mark(failed)
    a.mov_membase_disp_r64('rsp', result_root, 'rax')
    a.mov_r64_r64('rdx', 'rax')
    a.mov_r64_membase_disp('rcx', 'rsp', boundary + 32)
    a.shl_r64_imm8('rcx', 3)
    a.or_r64_imm8('rcx', TAG_INT)
    a.mov_r64_imm64('r10', enc_void())
    a.call('fn_user___ml_lib_set_error')
    if result != 'handle':
        a.mov_r64_imm64('rax', -1 if result == 'status' else 0)
        a.mov_membase_disp_r64('rsp', raw_result, 'rax')
        a.jmp(leave)
    a.mov_r64_membase_disp('rax', 'rsp', result_root)
    a.mark(converted)
    if result == 'handle':
        a.mov_r64_r64('rcx', 'rax')
        a.mov_r64_imm64('r10', enc_void())
        a.call('fn_user___ml_lib_pin')
        _integer_to_native(cg, 'raw', invalid)
    elif result == 'void':
        a.xor_r32_r32('eax', 'eax')
    elif result in ('double', 'f32'):
        cg.emit_to_double_xmm(0, invalid)
        if result == 'f32':
            a.cvtsd2ss_xmm_xmm('xmm0', 'xmm0')
        a.movq_r64_xmm('rax', 'xmm0')
    elif result == 'bool':
        cg._emit_extern_arg_to_native('bool', invalid, 0)
    else:
        _integer_to_native(cg, 'i64' if result == 'status' else result, invalid)
    a.mov_membase_disp_r64('rsp', raw_result, 'rax')
    a.mark(leave)
    cg.emit_gc_pop_root_frame(record)
    a.lea_r64_membase_disp('rcx', 'rsp', boundary)
    a.call('ml_library_leave')
    a.mov_r64_membase_disp('rax', 'rsp', raw_result)
    a.jmp(restore)
    a.mark(no_context)
    a.mov_r64_imm64('rax', -1 if result == 'status' else 0)
    a.mark(restore)
    if result in ('double', 'f32'):
        a.movq_xmm_r64('xmm0', 'rax')
    for reg in range(6, 16):
        a.movdqu_xmm_membase_disp(f'xmm{reg}', 'rsp', xmm_save + (reg - 6) * 16)
    a.add_rsp_imm32(frame)
    for reg in reversed(saves):
        a.pop_reg(reg)
    a.ret()
    cg.library_exports.append((public, label, a.pos - start))


def emit_runtime_exports(cg):
    """Append native ABI adapters before emitting ordinary function bodies."""
    from . import library_boundary
    for index, spec in enumerate(cg.library_specs):
        _emit_export(cg, spec, index)
    library_boundary.emit_helpers(cg)
    library_boundary.emit_lifecycle(cg, cg.resolve_binding('__ml_lib_live').label)
