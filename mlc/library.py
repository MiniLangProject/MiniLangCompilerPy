"""Compile runtime-free i64 functions to native shared libraries."""

from __future__ import annotations

import re
from pathlib import Path

from . import minilang_parser as ml
from .asm import Asm
from .elf import build_shared_elf64
from .errors import CompileError
from .frontend import parse_program
from .pe import build_dll
from .arm64 import Arm64
from .macho import build_macho_arm64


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
