"""Expression, call, constant-folding and native-interop lowering to x86-64."""

from __future__ import annotations
from . import codegen_opt
from .. import native_semantics, shared_runtime

import os
import copy
import re
import struct
from typing import Any, List, Optional

from ..constants import (TAG_PTR, TAG_INT, TAG_BOOL, TAG_VOID, TAG_ENUM, TAG_FLOAT, OBJ_STRING, OBJ_ARRAY, OBJ_ARRAY_IMM, OBJ_BYTES, OBJ_FUNCTION, OBJ_THREAD,
                         OBJ_FLOAT, OBJ_STRUCT, OBJ_CLOSURE, OBJ_NATIVE_PTR, ERROR_STRUCT_ID, ERR_EXTERN_CONVERSION, ERR_EXTERN_RET_WSTR_CONVERSION,
                         ERR_CALL_NOT_CALLABLE, ERR_METHOD_NOT_FOUND, ERR_VOID_OP, ERR_INDEX_OOB, ERR_INDEX_TYPE, ERR_INDEX_TARGET_TYPE, ERR_MEMBER_TARGET_TYPE, ERR_MEMBER_NOT_FOUND, ERR_ARRAY_INIT_SIZE, ERR_TYPE_GUARD, OBJ_STRUCTTYPE, OBJ_BUILTIN, WIDEBUF_SIZE, )
from ..errors import CompileError
from ..tools import (align_up, enc_int, enc_bool, enc_void, enc_enum,
                     align_to_mod, normalize_numeric_constant, try_enc_float_immediate, wrap_i61,
                     extern_library_label_token)

_F64_POS_HALF_BITS = int.from_bytes(struct.pack('<d', 0.5), 'little')


class DeclaredDefault:
    """Compiler-only expression evaluated in a declaration's lexical context."""

    kind = 'DeclaredDefault'

    def __init__(self, expr: Any, qname: str, filename: str) -> None:
        self.expr = expr
        self.name = qname
        self._filename = filename
        self._pos = getattr(expr, '_pos', None)


class CodegenExpr:
    """Lower MiniLang expressions, calls, constants and native interop to x64."""

    # ------------------------------------------------------------
    # Optimizer Step 4: constant folding (safe subset)
    # ------------------------------------------------------------
    # We fold *pure* expressions to reduce runtime work and enable
    # statement-level simplifications (if/while with constant conditions).
    #
    # Conservative rules:
    # - Only literals, const bindings with known compile-time values,
    #   and unary/binops are considered.
    # - No calls, indexing, member loads on runtime values, allocations, etc.
    # - We match runtime "truthiness" used by emit_jmp_if_false_rax.

    _OPT_NO = object()

    def _emit_native_semantic_call(self, key: str, arguments: list[Any], node: Any) -> None:
        """Call a managed bridge with left-to-right, GC-rooted arguments."""
        name = native_semantics.function_name(key)
        if name not in (getattr(self, 'user_functions', {}) or {}):
            raise self.error(f"Missing native semantic bridge '{key}'", node)
        label = native_semantics.request(self, key)
        count = len(arguments)
        a = self.asm
        base = self.alloc_expr_temps(count * 8)
        for i, argument in enumerate(arguments):
            self.emit_expr(argument)
            a.mov_rsp_disp32_rax(base + i * 8)
        for i, register in enumerate(('rcx', 'rdx', 'r8', 'r9')[:count]):
            a.mov_r64_membase_disp(register, 'rsp', base + i * 8)
        for i in range(4, count):
            a.mov_r64_membase_disp('r11', 'rsp', base + i * 8)
            a.mov_membase_disp_r64('rsp', 0x20 + (i - 4) * 8, 'r11')
        a.mov_r64_imm64('r10', enc_void())
        a.call(label)
        self._emit_auto_errprop()
        self.free_expr_temps(count * 8)
        for i in range(4, count):
            a.mov_membase_disp_imm32('rsp', 0x20 + (i - 4) * 8, enc_void(), qword=True)

    def _declared_default_expr(self, expr: Any, qname: str, filename=None) -> Any:
        """Keep inserted defaults independent of the caller's local bindings."""
        value = copy.deepcopy(expr)
        if isinstance(value, (self.ml.Num, self.ml.Bool, self.ml.Str, self.ml.VoidLit)):
            return value
        return DeclaredDefault(value, str(qname), str(filename or getattr(expr, '_filename', '') or ''))

    def _emit_declared_default(self, default: DeclaredDefault) -> None:
        """Borrow the caller's frame and error boundary, but not its name scope."""
        replacements = {
            '_scope_stack': [(getattr(self, '_scope_stack', []) or [{}])[0], {}],
            '_scope_declared': [[], []],
            '_func_globals': set(), '_func_global_map': {},
            '_known_value_types': {}, '_known_numeric_value_types': {},
            '_known_int_names': set(), '_loop_index_fast_stack': [],
            '_inline_param_stack': [], 'func_param_offsets': {}, '_scalar_structs': [],
            '_current_fn_qname': default.name, '_current_fn_file': default._filename,
            'current_qname_prefix': default.name.rpartition('.')[0] + '.' if '.' in default.name else '',
            'current_file_prefix': (getattr(self, '_file_prefix_map', {}) or {}).get(default._filename, ''),
        }
        missing = object()
        saved = {name: getattr(self, name, missing) for name in replacements}
        try:
            for name, value in replacements.items():
                setattr(self, name, value)
            self.emit_expr(default.expr)
        finally:
            for name, value in saved.items():
                if value is missing:
                    delattr(self, name)
                else:
                    setattr(self, name, value)

    def _normalize_declared_call_args(self, call: Any, fn: Any, *, implicit: int = 0) -> List[Any]:
        """Map positional/named/default/variadic arguments to the function ABI."""
        ml = self.ml
        supplied = list(getattr(call, "args", []) or [])
        names = list(getattr(call, "arg_names", []) or [])
        if len(names) < len(supplied):
            names.extend([None] * (len(supplied) - len(names)))
        params = list(getattr(fn, "params", []) or [])[implicit:]
        defaults = list(getattr(fn, "param_defaults", []) or [])[implicit:]
        if len(defaults) < len(params):
            defaults.extend([None] * (len(params) - len(defaults)))
        raw_variadic_value = getattr(fn, "variadic_index", -1)
        raw_variadic = int(raw_variadic_value) if raw_variadic_value is not None else -1
        variadic = raw_variadic - implicit if raw_variadic >= implicit else -1
        fixed_count = variadic if variadic >= 0 else len(params)
        slots: List[Any] = [None] * fixed_count
        extras: List[Any] = []
        next_pos = 0
        used_names: set[str] = set()

        for value, arg_name in zip(supplied, names):
            if arg_name is None:
                while next_pos < fixed_count and slots[next_pos] is not None:
                    next_pos += 1
                if next_pos < fixed_count:
                    slots[next_pos] = value
                    next_pos += 1
                elif variadic >= 0:
                    extras.append(value)
                else:
                    raise self.error(f"Function {getattr(fn, 'name', '<function>')} expects {len(params)} args, got {len(supplied)}", call)
                continue

            name = str(arg_name)
            if name in used_names:
                raise self.error(f"Argument '{name}' was supplied more than once", call)
            used_names.add(name)
            if name not in params:
                raise self.error(f"Unknown named argument '{name}' for {getattr(fn, 'name', '<function>')}", call)
            index = params.index(name)
            if index == variadic:
                raise self.error(f"Variadic parameter '{name}' cannot be supplied by name", call)
            if index >= fixed_count or slots[index] is not None:
                raise self.error(f"Argument '{name}' was supplied more than once", call)
            slots[index] = value

        for i in range(fixed_count):
            if slots[i] is None:
                default = defaults[i] if i < len(defaults) else None
                if default is None:
                    raise self.error(f"Missing required argument '{params[i]}' for {getattr(fn, 'name', '<function>')}", call)
                slots[i] = self._declared_default_expr(default, getattr(fn, 'name', ''), getattr(fn, '_filename', None))
        if variadic >= 0:
            tail = ml.ArrayLit(extras)
            if implicit == 0 and self._variadic_param_stack_safe(fn):
                tail.stack_variadic = True
            slots.append(tail)
        return slots

    def _variadic_param_stack_safe(self, fn: Any) -> bool:
        """Prove that a variadic array cannot escape the direct callee.

        Safe callees may inspect length, index elements, or iterate the tail.
        Mutation, returning/passing the array, and closure capture retain the
        ordinary heap array. This keeps the stack view strictly call-scoped.
        """
        if getattr(fn, '_ml_native_key', None):
            return False
        cached = getattr(fn, '_ml_stack_variadic_safe', None)
        if isinstance(cached, bool):
            return cached
        ml = self.ml
        raw_index = getattr(fn, 'variadic_index', -1)
        index = int(raw_index) if raw_index is not None else -1
        params = list(getattr(fn, 'params', []) or [])
        if index < 0 or index >= len(params):
            setattr(fn, '_ml_stack_variadic_safe', False)
            return False
        name = str(params[index])

        def direct_var(expr: Any) -> bool:
            return isinstance(expr, getattr(ml, 'Var', ())) and str(getattr(expr, 'name', '')) == name

        def safe_expr(expr: Any) -> bool:
            if expr is None:
                return True
            if direct_var(expr):
                return False
            if isinstance(expr, getattr(ml, 'Index', ())):
                target = getattr(expr, 'target', None)
                return ((direct_var(target) or safe_expr(target))
                        and safe_expr(getattr(expr, 'index', None)))
            if isinstance(expr, getattr(ml, 'Call', ())):
                callee = getattr(expr, 'callee', None)
                args = list(getattr(expr, 'args', []) or [])
                allowed = (isinstance(callee, getattr(ml, 'Var', ()))
                           and str(getattr(callee, 'name', '')) in ('len', 'typeof', 'typeName')
                           and len(args) == 1 and direct_var(args[0]))
                if allowed:
                    return True
                return safe_expr(callee) and all(safe_expr(arg) for arg in args)
            for attr in ('left', 'right', 'expr', 'target', 'index', 'callee', 'obj'):
                if not safe_expr(getattr(expr, attr, None)):
                    return False
            for attr in ('items', 'args', 'values'):
                values = getattr(expr, attr, None)
                if isinstance(values, dict):
                    values = list(values.values())
                for value in list(values or []):
                    if isinstance(value, (list, tuple)) and len(value) >= 2:
                        value = value[1]
                    if not safe_expr(value):
                        return False
            return True

        def safe_stmts(body: List[Any]) -> bool:
            for st in body or []:
                if isinstance(st, getattr(ml, 'FunctionDef', ())):
                    if not safe_stmts(list(getattr(st, 'body', []) or [])):
                        return False
                    continue
                if isinstance(st, (getattr(ml, 'Assign', ()), getattr(ml, 'ConstDecl', ()))):
                    if str(getattr(st, 'name', '')) == name or not safe_expr(getattr(st, 'expr', None)):
                        return False
                elif isinstance(st, getattr(ml, 'SetIndex', ())):
                    if direct_var(getattr(st, 'target', None)):
                        return False
                    if not (safe_expr(getattr(st, 'target', None))
                            and safe_expr(getattr(st, 'index', None))
                            and safe_expr(getattr(st, 'expr', None))):
                        return False
                elif self._is_foreach_stmt(st):
                    iterable = getattr(st, 'iterable', None)
                    if not (direct_var(iterable) or safe_expr(iterable)):
                        return False
                    if not safe_stmts(list(getattr(st, 'body', []) or [])):
                        return False
                    continue
                else:
                    for attr in ('expr', 'cond', 'target', 'index', 'start', 'end', 'iterable', 'obj', 'lock'):
                        if not safe_expr(getattr(st, attr, None)):
                            return False
                if isinstance(st, getattr(ml, 'If', ())):
                    if not safe_stmts(list(getattr(st, 'then_body', []) or [])):
                        return False
                    for cond, branch in list(getattr(st, 'elifs', []) or []):
                        if not safe_expr(cond) or not safe_stmts(list(branch or [])):
                            return False
                    if not safe_stmts(list(getattr(st, 'else_body', []) or [])):
                        return False
                elif isinstance(st, getattr(ml, 'Switch', ())):
                    for case in list(getattr(st, 'cases', []) or []):
                        if not safe_stmts(list(getattr(case, 'body', []) or [])):
                            return False
                    if not safe_stmts(list(getattr(st, 'default_body', []) or [])):
                        return False
                elif not safe_stmts(list(getattr(st, 'body', []) or [])):
                    return False
            return True

        result = safe_stmts(list(getattr(fn, 'body', []) or []))
        setattr(fn, '_ml_stack_variadic_safe', bool(result))
        return bool(result)

    def _is_declared_instance_method(self, function_name: str) -> bool:
        """Return whether a hoisted function belongs to an instance method."""
        for methods in (getattr(self, 'struct_methods', {}) or {}).values():
            if function_name in (methods or {}).values():
                return True
        return False

    @staticmethod
    def _opt_truthy(v: Any) -> bool:
        if v is None:
            return False
        if isinstance(v, bool):
            return bool(v)
        if isinstance(v, (int, float)):
            return v != 0
        if isinstance(v, str):
            return v != ""
        return bool(v)

    def _opt_try_const_value(self, e: Any) -> Any:
        """Try to evaluate `e` to a Python value (safe subset).

        Returns:
            A Python value (int/float/bool/str) if `e` is foldable, else _OPT_NO.
        """
        ml = self.ml

        if e is None:
            return self._OPT_NO

        # literals
        if isinstance(e, ml.Num):
            value = e.value
            return wrap_i61(value) if isinstance(value, int) and not isinstance(value, bool) else value
        if hasattr(ml, 'Bool') and isinstance(e, ml.Bool):
            return bool(getattr(e, 'value', False))
        if hasattr(ml, 'Str') and isinstance(e, ml.Str):
            return str(getattr(e, 'value', ''))

        # const binding reads (incl. package/namespace resolution)
        if hasattr(ml, 'Var') and isinstance(e, ml.Var):
            nm = self._qualify_identifier(str(getattr(e, 'name', '')), e)
            b = None
            try:
                b = self.resolve_binding(nm) if hasattr(self, 'resolve_binding') else None
            except Exception:
                b = None
            if b is None:
                return self._OPT_NO
            if not getattr(b, 'is_const', False):
                return self._OPT_NO
            pyv = getattr(b, 'const_value_py', None)
            if pyv is None:
                return self._OPT_NO
            if isinstance(pyv, (bool, int, float, str)):
                return wrap_i61(pyv) if isinstance(pyv, int) and not isinstance(pyv, bool) else pyv
            return self._OPT_NO

        # Member chains used as qualified names (best-effort const lookup)
        if hasattr(ml, 'Member') and isinstance(e, ml.Member):
            def _qname_parts(expr: Any) -> Optional[List[str]]:
                if hasattr(ml, 'Var') and isinstance(expr, ml.Var):
                    nm0 = str(getattr(expr, 'name', ''))
                    return nm0.split('.') if '.' in nm0 else [nm0]
                if hasattr(ml, 'Member') and isinstance(expr, ml.Member):
                    tgt = getattr(expr, 'target', None)
                    if tgt is None:
                        tgt = getattr(expr, 'obj', None)
                    base = _qname_parts(tgt)
                    if base is None:
                        return None
                    nm1 = getattr(expr, 'name', None)
                    if nm1 is None:
                        nm1 = getattr(expr, 'field', None)
                    if nm1 is None:
                        return None
                    return base + [str(nm1)]
                return None

            parts = _qname_parts(e)
            if parts is None:
                return self._OPT_NO
            full = self._apply_import_alias('.'.join(parts))

            cands: list[str] = [full]
            qpref = getattr(self, 'current_qname_prefix', '') or ''
            fpref = getattr(self, 'current_file_prefix', '') or ''
            if isinstance(qpref, str) and qpref and not qpref.endswith('.'):
                qpref += '.'
            if isinstance(fpref, str) and fpref and not fpref.endswith('.'):
                fpref += '.'
            if qpref and not full.startswith(qpref):
                cands.append(qpref + full)
            if fpref and not full.startswith(fpref):
                cands.append(fpref + full)

            for cand in cands:
                try:
                    b = self.resolve_binding(cand) if hasattr(self, 'resolve_binding') else None
                except Exception:
                    b = None
                if b is None:
                    continue
                if not getattr(b, 'is_const', False):
                    continue
                pyv = getattr(b, 'const_value_py', None)
                if pyv is None:
                    continue
                if isinstance(pyv, (bool, int, float, str)):
                    return wrap_i61(pyv) if isinstance(pyv, int) and not isinstance(pyv, bool) else pyv

            return self._OPT_NO

        # unary
        if hasattr(ml, 'Unary') and isinstance(e, ml.Unary):
            op = getattr(e, 'op', None)
            rv = self._opt_try_const_value(getattr(e, 'right', None))
            if rv is self._OPT_NO:
                return self._OPT_NO
            if op == 'not':
                return (not self._opt_truthy(rv))
            if op == '-':
                if isinstance(rv, bool):
                    return self._OPT_NO
                if isinstance(rv, (int, float)):
                    r = -rv
                    return normalize_numeric_constant(r)
                return self._OPT_NO
            if op == '~':
                if isinstance(rv, int) and not isinstance(rv, bool):
                    return wrap_i61(~rv)
                return self._OPT_NO
            return self._OPT_NO

        # binary
        if hasattr(ml, 'Bin') and isinstance(e, ml.Bin):
            op = getattr(e, 'op', None)
            lv = self._opt_try_const_value(getattr(e, 'left', None))

            # short-circuit opportunities without evaluating RHS
            if op == 'and' and lv is not self._OPT_NO and not self._opt_truthy(lv):
                return False
            if op == 'or' and lv is not self._OPT_NO and self._opt_truthy(lv):
                return True

            rv = self._opt_try_const_value(getattr(e, 'right', None))
            if lv is self._OPT_NO or rv is self._OPT_NO:
                return self._OPT_NO

            # boolean ops
            if op == 'and':
                return self._opt_truthy(lv) and self._opt_truthy(rv)
            if op == 'or':
                return self._opt_truthy(lv) or self._opt_truthy(rv)

            # equality
            if op == '==':
                return lv == rv
            if op == '!=':
                return lv != rv

            # comparisons (numeric only)
            if op in ('<', '>', '<=', '>='):
                if isinstance(lv, bool) or isinstance(rv, bool):
                    return self._OPT_NO
                if isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
                    if op == '<':
                        return lv < rv
                    if op == '>':
                        return lv > rv
                    if op == '<=':
                        return lv <= rv
                    return lv >= rv
                return self._OPT_NO

            # arithmetic / concat
            if op == '+':
                if isinstance(lv, (int, float)) and isinstance(rv, (int, float)) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    return normalize_numeric_constant(lv + rv)
                if isinstance(lv, str) and isinstance(rv, str):
                    return lv + rv
                return self._OPT_NO
            if op == '-':
                if isinstance(lv, (int, float)) and isinstance(rv, (int, float)) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    return normalize_numeric_constant(lv - rv)
                return self._OPT_NO
            if op == '*':
                if isinstance(lv, (int, float)) and isinstance(rv, (int, float)) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    return normalize_numeric_constant(lv * rv)
                return self._OPT_NO
            if op == '/':
                # Runtime division normalizes exact ints; but also returns void on div-by-0.
                # We keep folding conservative: only fold when divisor is non-zero.
                if isinstance(lv, (int, float)) and isinstance(rv, (int, float)) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    if float(rv) == 0.0 or float(rv) != float(rv):
                        return self._OPT_NO
                    return normalize_numeric_constant(float(lv) / float(rv))
                return self._OPT_NO
            if op == 'div':
                if (isinstance(lv, int) and isinstance(rv, int)
                        and not isinstance(lv, bool) and not isinstance(rv, bool)):
                    if rv == 0:
                        return self._OPT_NO
                    return wrap_i61(lv // rv)
                return self._OPT_NO
            if op == '%':
                if isinstance(lv, int) and isinstance(rv, int) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    if rv == 0:
                        return self._OPT_NO
                    return wrap_i61(lv % rv)
                return self._OPT_NO

            # bitwise (ints)
            if op in ('&', '|', '^'):
                if isinstance(lv, int) and isinstance(rv, int) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    if op == '&':
                        return wrap_i61(lv & rv)
                    if op == '|':
                        return wrap_i61(lv | rv)
                    return wrap_i61(lv ^ rv)
                return self._OPT_NO
            if op in ('<<', '>>'):
                if isinstance(lv, int) and isinstance(rv, int) and not isinstance(lv, bool) and not isinstance(rv, bool):
                    if rv < 0:
                        return self._OPT_NO
                    shift = rv & 63
                    if op == '<<':
                        return wrap_i61(lv << shift)
                    return wrap_i61(lv >> shift)
                return self._OPT_NO

            return self._OPT_NO

        return self._OPT_NO

    def _opt_try_const_int(self, e: Any) -> Optional[int]:
        """Return a compile-time integer value for `e` when safely known."""
        v = self._opt_try_const_value(e)
        if isinstance(v, bool) or v is self._OPT_NO:
            return None
        if isinstance(v, int):
            return int(v)
        return None

    def _opt_const_nonzero_number(self, e: Any, ordered: bool = False) -> bool:
        """Return whether constant evaluation proves a non-zero numeric value."""
        value = self._opt_try_const_value(e)
        return (value is not self._OPT_NO and not isinstance(value, bool)
                and isinstance(value, (int, float)) and value != 0
                and (not ordered or value == value))

    def _opt_const_nonnegative_int(self, e: Any) -> bool:
        """Return whether constant evaluation proves a valid shift count."""
        value = self._opt_try_const_value(e)
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0

    def _opt_expr_known_int(self, e: Any) -> bool:
        """Return whether local type flow proves that `e` is a tagged int."""
        ml = self.ml
        if e is None:
            return False
        cv = self._opt_try_const_value(e)
        if isinstance(cv, int) and not isinstance(cv, bool):
            return True
        if isinstance(e, getattr(ml, 'Var', ())):
            name = str(getattr(e, 'name', '') or '')
            known_by_flow = name in (getattr(self, '_known_int_names', set()) or set())
            known_by_contract = self._opt_value_type_base(
                (getattr(self, '_known_value_types', {}) or {}).get(name)) == 'int'
            if not (known_by_flow or known_by_contract):
                return False
            try:
                b = self.resolve_binding(name)
            except Exception:
                b = None
            return (b is not None and getattr(b, 'kind', None) in ('local', 'param')
                    and not bool(getattr(b, 'boxed', False)))
        if isinstance(e, getattr(ml, 'Unary', ())):
            return str(getattr(e, 'op', '')) in ('-', '~') and self._opt_expr_known_int(
                getattr(e, 'right', None))
        if isinstance(e, getattr(ml, 'Bin', ())):
            op = str(getattr(e, 'op', ''))
            left = getattr(e, 'left', None)
            right = getattr(e, 'right', None)
            operands_are_int = self._opt_expr_known_int(left) and self._opt_expr_known_int(right)
            if op in ('+', '-', '*', '&', '|', '^'):
                return operands_are_int
            if op == '%':
                return operands_are_int and self._opt_const_nonzero_number(right)
            if op in ('<<', '>>'):
                return operands_are_int and self._opt_const_nonnegative_int(right)
        return False

    def _opt_project_temporary_struct(self, member: Any) -> Any:
        """Elide a nonescaping constructor used only for a primitive field read.

        Full positional arity, at most eight fields and total integer arguments
        make the discarded evaluations unobservable. Contracts must be absent
        or integer contracts; failed guards and unknown calls retain allocation.
        """
        ml = self.ml
        call = getattr(member, 'target', None)
        if not isinstance(call, ml.Call) or not isinstance(call.callee, ml.Var):
            return None
        raw = str(call.callee.name)
        name = self._qualify_identifier(raw, call, kind='struct')
        binding = self.resolve_binding(raw)
        if binding is not None and getattr(binding, 'kind', None) != 'global':
            return None
        fields = (getattr(self, 'struct_fields', {}) or {}).get(name)
        if name in (getattr(self, 'class_names', set()) or set()):
            return None
        args = list(call.args)
        if (name == 'error' or not fields or not 1 <= len(fields) <= 8
                or len(args) != len(fields)
                or any(n is not None for n in (getattr(call, 'arg_names', []) or []))):
            return None
        if member.name not in fields:
            return None
        contracts = (getattr(self, 'struct_field_types', {}) or {}).get(name, [])
        for i, arg in enumerate(args):
            if not self._opt_same_local_int_expr(arg, arg):
                return None
            if i < len(contracts) and contracts[i][0] not in (None, '', 'int'):
                return None
        return args[fields.index(member.name)]

    def _opt_same_local_int_expr(self, left: Any, right: Any, depth: int = 0) -> bool:
        """Bounded expression-local CSE; never cache calls, heap reads or captures.

        Only total primitive integer operations are admitted. Limiting depth
        keeps analysis linear with a small bound and needs no persistent maps.
        """
        if depth > 3 or type(left) is not type(right):
            return False
        ml = self.ml
        if isinstance(left, ml.Var):
            return left.name == right.name and self._opt_expr_known_int(left)
        if isinstance(left, ml.Num):
            return (type(left.value) is int and type(right.value) is int
                    and wrap_i61(left.value) == wrap_i61(right.value))
        if isinstance(left, ml.Bin) and left.op in ('+', '-', '*', '&', '|', '^'):
            return (left.op == right.op
                    and self._opt_same_local_int_expr(left.left, right.left, depth + 1)
                    and self._opt_same_local_int_expr(left.right, right.right, depth + 1))
        return False

    @staticmethod
    def _opt_value_type_base(type_name: Optional[str]) -> Optional[str]:
        if not isinstance(type_name, str) or not type_name:
            return None
        return type_name.split(':', 1)[0]

    @staticmethod
    def _opt_value_type_exact_length(type_name: Optional[str]) -> Optional[int]:
        if not isinstance(type_name, str) or ':' not in type_name:
            return None
        base, raw = type_name.split(':', 1)
        if base not in ('array', 'bytes'):
            return None
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return None
        return value if value >= 0 else None

    def _operator_declared_type_fact(self, raw_type: Any, owner_qname: str, node: Any) -> Optional[str]:
        """Canonicalize a signature type in its declaration's namespace."""
        if not isinstance(raw_type, str) or not raw_type:
            return None
        raw = raw_type.strip()
        lowered = raw.lower()
        aliases = {'integer': 'int', 'boolean': 'bool', 'str': 'string'}
        lowered = aliases.get(lowered, lowered)
        primitive = {'int', 'float', 'bool', 'string', 'array', 'bytes', 'function', 'thread', 'error', 'void'}
        if lowered in primitive and '.' not in raw:
            return lowered

        structs = getattr(self, 'struct_fields', {}) or {}
        try:
            aliased = self._apply_import_alias(raw)
        except Exception:
            aliased = raw
        candidates: list[str] = []
        if '.' not in aliased:
            if owner_qname and owner_qname.rsplit('.', 1)[-1] == aliased:
                candidates.append(owner_qname)
            if '.' in owner_qname:
                candidates.append(owner_qname.rsplit('.', 1)[0] + '.' + aliased)

            # Return contracts and inline parameter facts are often queried
            # while compiling a caller in another package. Never resolve the
            # callee's bare type name against the caller's declarations.
            fn_name = str(getattr(node, 'name', '') or '')
            if '.' in fn_name:
                prefix = fn_name.rsplit('.', 1)[0]
                if prefix.endswith('.__static__'):
                    prefix = prefix.rsplit('.', 1)[0]
                if prefix in structs:
                    prefix = prefix.rpartition('.')[0]
                if prefix:
                    candidates.append(prefix + '.' + aliased)
            fn_file = getattr(node, '_filename', None)
            file_prefix = (getattr(self, '_file_prefix_map', {}) or {}).get(fn_file, '')
            if file_prefix:
                candidates.append(str(file_prefix) + aliased)
            if not fn_name:
                try:
                    candidates.append(self._qualify_identifier(aliased, node, kind='struct'))
                except Exception:
                    pass
        candidates.append(aliased)
        for candidate in candidates:
            if candidate in structs:
                return 'struct:' + str(candidate)
        suffix = '.' + aliased
        matches = sorted(str(name) for name in structs if str(name).endswith(suffix))
        if len(matches) == 1:
            return 'struct:' + matches[0]
        return None

    def _resolve_operator_overload(self, symbol: str, operands: List[Any], node: Any,
                                   *, strict: bool = False) -> Optional[tuple[str, Any, Optional[str]]]:
        """Resolve a struct-owned operator to one statically known hoisted function."""
        if not bool(getattr(self, 'operator_overloads_present', False)):
            return None
        facts = [self._opt_expr_known_type(operand) for operand in operands]
        return self._resolve_operator_overload_facts(symbol, facts, node, strict=strict)

    def _resolve_operator_overload_facts(self, symbol: str, facts: List[Optional[str]], node: Any,
                                         *, strict: bool = False) -> Optional[tuple[str, Any, Optional[str]]]:
        """Resolve an overload from facts already computed by a flow analysis."""
        if not bool(getattr(self, 'operator_overloads_present', False)):
            return None
        method_name_fn = getattr(self.ml, 'operator_method_name', None)
        method_name = method_name_fn(symbol, len(facts)) if callable(method_name_fn) else None
        if not method_name or not facts:
            return None
        left_fact = facts[0]
        if not isinstance(left_fact, str) or not left_fact.startswith('struct:'):
            return None
        owner_qname = left_fact.split(':', 1)[1]
        method_map = ((getattr(self, 'struct_static_methods', {}) or {}).get(owner_qname, {}) or {})
        prefix = method_name + '__overload_'
        candidate_qfns = [qfn for name, qfn in method_map.items()
                          if name == method_name or str(name).startswith(prefix)]
        if not candidate_qfns:
            return None
        matches: list[tuple[str, Any, Optional[str]]] = []
        for qfn in candidate_qfns:
            fn = (getattr(self, 'user_functions', {}) or {}).get(qfn)
            if fn is None:
                continue
            expected_types = list(getattr(fn, 'param_types', []) or [])
            if len(expected_types) != len(facts):
                continue
            compatible = True
            for fact, raw_expected in zip(facts, expected_types):
                expected = self._operator_declared_type_fact(raw_expected, owner_qname, fn)
                if (fact is None or expected is None or
                        self._opt_value_type_base(fact) != self._opt_value_type_base(expected) or
                        (expected.startswith('struct:') and fact != expected)):
                    compatible = False
                    break
            if compatible:
                result_fact = self._operator_declared_type_fact(
                    getattr(fn, 'return_type', None), owner_qname, fn)
                matches.append((str(qfn), fn, result_fact))
        if len(matches) == 1:
            return matches[0]
        if strict:
            actual = ', '.join(str(fact or 'unknown') for fact in facts)
            if len(matches) > 1:
                raise self.error(f"Operator '{symbol}' is ambiguous for operand types ({actual})", node)
            raise self.error(f"No operator '{symbol}' overload matches operand types ({actual})", node)
        return None

    def _emit_operator_overload(self, symbol: str, operands: List[Any], node: Any) -> bool:
        """Emit a resolved overload through the normal direct-call/inlining path."""
        resolved = self._resolve_operator_overload(symbol, operands, node, strict=True)
        if resolved is None:
            return False
        qfn, _fn, _result = resolved
        call = self.ml.Call(self.ml.Var(qfn), list(operands))
        for attr in ('_pos', '_filename', '_line'):
            if hasattr(node, attr):
                setattr(call, attr, getattr(node, attr))
                setattr(call.callee, attr, getattr(node, attr))
        self.emit_expr(call)
        return True

    def _opt_builtin_name_is_direct(self, name: str, shadows=None) -> bool:
        """Conservatively identify a builtin without callable/name rebinding."""
        if shadows is not None and name in shadows:
            return False
        binding = self.resolve_binding(name)
        # Builtins themselves have ordinary global value slots. Direct calls
        # still use their special form unless a declaration changes resolution.
        if binding is not None and getattr(binding, 'kind', None) != 'global':
            return False
        if self._qname_of(self.ml.Var(name)) != name:
            return False
        for pool in ('user_functions', 'extern_sigs', 'struct_fields', 'enum_id'):
            if name in (getattr(self, pool, {}) or {}):
                return False
        return True

    def _opt_builtin_tofloat_arg(self, e: Any, shadows=None) -> Any:
        """Return a direct toFloat operand, retaining try/error uncertainty."""
        ml = self.ml
        if int(getattr(self, '_errprop_suppression', 0) or 0) != 0:
            return None
        if not isinstance(e, ml.Call) or not isinstance(e.callee, ml.Var):
            return None
        if e.callee.name != 'toFloat' or len(e.args) != 1:
            return None
        if any(name is not None for name in (getattr(e, 'arg_names', []) or [])):
            return None
        if not self._opt_builtin_name_is_direct('toFloat', shadows):
            return None
        return e.args[0]

    def _opt_numeric_arg_is_pure(self, e: Any, known=None) -> bool:
        """Limit new builtin facts to numeric leaves and primitive arithmetic."""
        ml = self.ml
        if isinstance(e, ml.Num):
            return type(e.value) in (int, float)
        if isinstance(e, ml.Var):
            fact = known.get(str(e.name)) if known is not None else self._opt_expr_known_type(e, True)
            return self._opt_value_type_base(fact) in ('int', 'float', 'number')
        if isinstance(e, ml.Unary) and e.op in ('-', '~'):
            return self._opt_numeric_arg_is_pure(e.right, known)
        # Fallible division/modulo needs a separate non-zero, ordered proof.
        # Keep this new builtin fact limited to total primitive arithmetic.
        if isinstance(e, ml.Bin) and e.op in ('+', '-', '*', '&', '|', '^', '<<', '>>'):
            return (self._opt_numeric_arg_is_pure(e.left, known)
                    and self._opt_numeric_arg_is_pure(e.right, known))
        return False

    def _opt_expr_known_type(self, e: Any, extended: bool = False) -> Optional[str]:
        """Return a conservative local representation fact for an expression."""
        ml = self.ml
        if e is None:
            return None
        if isinstance(e, getattr(ml, 'Num', ())):
            value = getattr(e, 'value', None)
            return 'int' if isinstance(value, int) and not isinstance(value, bool) else 'float'
        if isinstance(e, getattr(ml, 'Bool', ())):
            return 'bool'
        if isinstance(e, getattr(ml, 'Str', ())):
            return 'string'
        if isinstance(e, getattr(ml, 'ArrayLit', ())):
            return f"array:{len(list(getattr(e, 'items', []) or []))}"
        if isinstance(e, getattr(ml, 'Var', ())):
            name = str(getattr(e, 'name', '') or '')
            facts_name = '_known_numeric_value_types' if extended else '_known_value_types'
            fact = (getattr(self, facts_name, {}) or {}).get(name)
            if not isinstance(fact, str):
                return None
            try:
                binding = self.resolve_binding(name)
            except Exception:
                binding = None
            if binding is None or getattr(binding, 'kind', None) not in ('local', 'param'):
                return None
            if bool(getattr(binding, 'boxed', False)):
                return None
            return fact
        if isinstance(e, getattr(ml, 'IsType', ())):
            return 'bool'
        if isinstance(e, getattr(ml, 'Unary', ())):
            op = str(getattr(e, 'op', '') or '')
            # Reuse full operand facts for overload resolution and builtin
            # inference. Recursing through both paths doubles work at each
            # level whenever any imported module declares an operator.
            right_fact = self._opt_expr_known_type(getattr(e, 'right', None), extended)
            overload = self._resolve_operator_overload_facts(op, [right_fact], e)
            if overload is not None:
                if extended and self._opt_value_type_base(overload[2]) in ('int', 'float', 'number'):
                    return None
                return overload[2]
            rb = self._opt_value_type_base(right_fact)
            if op == 'not' and rb:
                return 'bool'
            if op == '~' and rb == 'int':
                return 'int'
            if op == '-' and rb == 'int':
                return 'int'
            if op == '-' and rb in ('float', 'number'):
                return 'number'
            return None
        if isinstance(e, getattr(ml, 'Bin', ())):
            op = str(getattr(e, 'op', '') or '')
            # Keep qualified struct facts intact until overload selection;
            # only builtin inference needs their representation base types.
            left_fact = self._opt_expr_known_type(getattr(e, 'left', None), extended)
            right_fact = self._opt_expr_known_type(getattr(e, 'right', None), extended)
            overload = self._resolve_operator_overload_facts(
                op, [left_fact, right_fact], e)
            if overload is not None:
                if extended and self._opt_value_type_base(overload[2]) in ('int', 'float', 'number'):
                    return None
                return overload[2]
            lb = self._opt_value_type_base(left_fact)
            rb = self._opt_value_type_base(right_fact)
            if op in ('==', '!='):
                return 'bool'
            if op in ('<', '<=', '>', '>=') and lb in ('int', 'float', 'number') and rb in ('int', 'float', 'number'):
                return 'bool'
            if op in ('and', 'or') and lb and rb:
                return 'bool'
            right = getattr(e, 'right', None)
            if op in ('&', '|', '^') and lb == rb == 'int':
                return 'int'
            if op in ('<<', '>>') and lb == rb == 'int' and self._opt_const_nonnegative_int(right):
                return 'int'
            if op in ('+', '-', '*') and lb == rb == 'int':
                return 'int'
            if op == '%' and lb == rb == 'int' and self._opt_const_nonzero_number(right, extended):
                return 'int'
            if op == 'div' and lb == rb == 'int' and self._opt_const_nonzero_number(right, extended):
                return 'int'
            if op in ('+', '-', '*') and lb in ('int', 'float', 'number') and rb in ('int', 'float', 'number'):
                return 'number'
            if (op in ('/', '%') and lb in ('int', 'float', 'number')
                    and rb in ('int', 'float', 'number') and self._opt_const_nonzero_number(right, extended)):
                return 'number'
            if extended:
                # Keep fallible numeric arithmetic as a candidate, not a type
                # guarantee. Only consumers with complete runtime tag guards
                # may use number?; direct numeric lowering must reject it.
                if op == '/' and lb in ('int', 'float', 'number') and rb in ('int', 'float', 'number'):
                    return 'number?'
                if (op in ('+', '-', '*') and 'number?' in (lb, rb)
                        and lb in ('int', 'float', 'number', 'number?')
                        and rb in ('int', 'float', 'number', 'number?')):
                    return 'number?'
            return None
        if isinstance(e, getattr(ml, 'Index', ())):
            target_type = self._opt_expr_known_type(getattr(e, 'target', None), extended)
            base = self._opt_value_type_base(target_type)
            exact_len = self._opt_value_type_exact_length(target_type)
            index = self._opt_try_const_int(getattr(e, 'index', None))
            if base == 'bytes' and exact_len is not None and index is not None and -exact_len <= index < exact_len:
                return 'int'
            index_base = self._opt_value_type_base(self._opt_expr_known_type(getattr(e, 'index', None), extended))
            # Specialized indexing propagates target and bounds errors. Its
            # normal continuation therefore has a stable result type even when
            # the bytes constructor itself still needs a runtime type guard.
            if base in ('bytes', 'bytes?') and index_base == 'int':
                return 'int'
            if base == 'string' and index_base == 'int':
                return 'string'
        if isinstance(e, getattr(ml, 'Call', ())):
            callee = getattr(e, 'callee', None)
            float_arg = self._opt_builtin_tofloat_arg(e) if extended else None
            if float_arg is not None and self._opt_numeric_arg_is_pure(float_arg):
                arg_type = self._opt_value_type_base(self._opt_expr_known_type(float_arg, extended))
                if arg_type in ('int', 'float', 'number'):
                    return 'float'
            try:
                fn_qname = self._opt_static_user_fn(callee)
            except Exception:
                fn_qname = ''
            declared = (getattr(self, 'user_functions', {}) or {}).get(fn_qname) if fn_qname else None
            if declared is not None and not bool(getattr(declared, 'return_optional', False)):
                result = self._operator_declared_type_fact(
                    getattr(declared, 'return_type', None), '', declared)
                if result:
                    # A return annotation does not guard implicit fallthrough,
                    # and a callee may resolve typeof in another namespace.
                    # Keep opaque numeric returns out of the extended facts.
                    if extended and self._opt_value_type_base(result) in ('int', 'float', 'number'):
                        return None
                    return result
            parts: list[str] = []
            current = callee
            while isinstance(current, getattr(ml, 'Member', ())):
                parts.append(str(getattr(current, 'name', '') or ''))
                current = getattr(current, 'target', None)
            if isinstance(current, getattr(ml, 'Var', ())):
                root_name = str(getattr(current, 'name', '') or '').split('.', 1)[0]
                binding = self.resolve_binding(root_name)
                if binding is not None and getattr(binding, 'kind', None) != 'global':
                    return None
                parts.append(str(getattr(current, 'name', '') or ''))
                raw = '.'.join(reversed(parts))
                try:
                    raw = self._apply_import_alias(raw)
                    qualified = self._qualify_identifier(raw, e, kind='struct')
                except Exception:
                    qualified = raw
                if qualified in (getattr(self, 'struct_fields', {}) or {}):
                    return 'struct:' + str(qualified)
        return None

    def _opt_type_query_can_elide_evaluation(self, e: Any) -> bool:
        """Return whether a static type query may omit evaluating its operand."""
        ml = self.ml
        return isinstance(e, tuple(cls for cls in (
            getattr(ml, 'Num', None), getattr(ml, 'Bool', None),
            getattr(ml, 'Str', None), getattr(ml, 'Var', None),
        ) if cls is not None))

    def _opt_known_index_plan(self, e: Any) -> Optional[dict[str, Any]]:
        """Plan a type-specialized index read and any proven loop hoist."""
        ml = self.ml
        target = getattr(e, 'target', None)
        index = getattr(e, 'index', None)
        if not isinstance(target, getattr(ml, 'Var', ())):
            return None
        fact = self._opt_expr_known_type(target)
        kind = self._opt_value_type_base(fact)
        if kind == 'bytes?':
            kind = 'bytes_checked'
        index_kind = self._opt_value_type_base(self._opt_expr_known_type(index))
        if kind not in ('array', 'bytes', 'bytes_checked', 'string') or index_kind != 'int':
            return None
        try:
            target_binding = self.resolve_binding(str(getattr(target, 'name', '') or ''))
        except Exception:
            target_binding = None
        if target_binding is None:
            return None

        plan: dict[str, Any] = {'kind': kind, 'base_slot': None, 'bounds_proven': False}
        if isinstance(index, getattr(ml, 'Var', ())):
            try:
                index_binding = self.resolve_binding(str(getattr(index, 'name', '') or ''))
            except Exception:
                index_binding = None
            if index_binding is not None:
                for loop in reversed(list(getattr(self, '_loop_index_fast_stack', []) or [])):
                    if int(loop.get('index_id', -1)) != int(getattr(index_binding, 'id', -2)):
                        continue
                    spec = (loop.get('targets', {}) or {}).get(int(getattr(target_binding, 'id', -1)))
                    if isinstance(spec, dict) and spec.get('kind') == kind:
                        plan['base_slot'] = spec.get('base_slot')
                        plan['bounds_proven'] = bool(spec.get('bounds_proven', False))
                        return plan

        exact_len = self._opt_value_type_exact_length(fact)
        const_index = self._opt_try_const_int(index)
        if isinstance(exact_len, int) and isinstance(const_index, int):
            # Negative indices need the runtime length-based normalization even
            # when their eventual slot is statically in range.
            plan['bounds_proven'] = 0 <= const_index < exact_len
        return plan

    def _validate_statically_known_index(self, e: Any) -> None:
        """Preserve index diagnostics proven by the legacy type/length facts.

        Unknown or flow-dependent values deliberately retain the existing
        catchable runtime checks; this diagnostic only fires when compilation
        can establish that execution would fail.
        """
        target = getattr(e, 'target', None)
        index = getattr(e, 'index', None)
        target_fact = self._opt_expr_known_type(target, False)
        target_kind = self._opt_value_type_base(target_fact)
        if target_kind not in ('array', 'bytes', 'bytes?', 'string'):
            return
        index_kind = self._opt_value_type_base(self._opt_expr_known_type(index, False))
        if index_kind is not None and index_kind != 'int':
            raise self.error(f"Index must be an int; statically known type is '{index_kind}'", index)
        exact_len = self._opt_value_type_exact_length(target_fact)
        const_index = self._opt_try_const_int(index)
        if isinstance(exact_len, int) and isinstance(const_index, int):
            if const_index < -exact_len or const_index >= exact_len:
                raise self.error(
                    f"Index {const_index} is out of bounds for statically known length {exact_len}", index)

    def _opt_emit_known_index(self, e: Any, plan: dict[str, Any]) -> None:
        """Emit an index read with statically selected container layout."""
        a = self.asm
        kind = str(plan.get('kind', ''))
        base_slot = plan.get('base_slot')
        bounds_proven = bool(plan.get('bounds_proven', False))
        lid = self.new_label_id()
        l_oob = f'idx_fast_oob_{lid}'
        l_bad_target = f'idx_fast_bad_target_{lid}'
        l_done = f'idx_fast_done_{lid}'
        a.mark(f'idx_fast_{kind}_{lid}')
        if bounds_proven:
            a.mark(f'idx_fast_bounds_elided_{lid}')

        spill = None
        if isinstance(base_slot, int):
            a.mov_r64_membase_disp('r11', 'rsp', base_slot)
        else:
            self.emit_expr(getattr(e, 'target', None))
            spill = self.alloc_expr_temps(8)
            a.mov_rsp_disp32_rax(spill)

        self.emit_expr(getattr(e, 'index', None))
        a.mov_r64_r64('rcx', 'rax')
        a.sar_r64_imm8('rcx', 3)

        if isinstance(spill, int):
            a.mov_r64_membase_disp('r11', 'rsp', spill)
            self.free_expr_temps(8)

        if kind == 'bytes_checked':
            # A fallible bytes(...) constructor is only known to produce bytes
            # on its normal continuation. Validate the tagged object before
            # selecting the compact byte-layout path.
            a.mov_r64_r64('r10', 'r11')
            a.and_r64_imm('r10', 7)
            a.cmp_r64_imm('r10', TAG_PTR)
            a.jcc('ne', l_bad_target)
            a.mov_r32_membase_disp('r10d', 'r11', 0)
            a.cmp_r32_imm('r10d', OBJ_BYTES)
            a.jcc('ne', l_bad_target)

        if not bounds_proven:
            a.mov_r32_membase_disp('edx', 'r11', 4)
            l_nonnegative = f'idx_fast_nonnegative_{lid}'
            a.cmp_r64_imm('rcx', 0)
            a.jcc('ge', l_nonnegative)
            a.add_r64_r64('rcx', 'rdx')
            a.mark(l_nonnegative)
            a.cmp_r64_r64('rcx', 'rdx')
            # The unsigned comparison rejects a still-negative index too.
            a.jcc('ae', l_oob)

        if kind == 'array':
            a.mov_r64_mem_bis('rax', 'r11', 'rcx', 8, 8)
        elif kind in ('bytes', 'bytes_checked'):
            a.lea_r64_mem_bis('rax', 'r11', 'rcx', 1, 8)
            a.movzx_r32_membase_disp('eax', 'rax', 0)
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
        else:
            a.lea_r64_mem_bis('rax', 'r11', 'rcx', 1, 8)
            a.movzx_r32_membase_disp('eax', 'rax', 0)
            a.lea_r11_rip('obj_char_table')
            a.shl_rax_imm8(4)
            a.add_r64_r64('rax', 'r11')

        if not bounds_proven or kind == 'bytes_checked':
            a.jmp(l_done)

        if kind == 'bytes_checked':
            a.mark(l_bad_target)
            if hasattr(self, 'emit_dbg_line'):
                self.emit_dbg_line(e)
            self._emit_make_error_const(ERR_INDEX_TARGET_TYPE, 'Indexing requires array, string, or bytes')
            self._emit_auto_errprop()

        if not bounds_proven:
            a.mark(l_oob)
            if hasattr(self, 'emit_dbg_line'):
                self.emit_dbg_line(e)
            self._emit_make_error_const(ERR_INDEX_OOB, 'Array index out of bounds')
            self._emit_auto_errprop()

        if not bounds_proven or kind == 'bytes_checked':
            a.mark(l_done)

    def _opt_emit_known_int_binop(self, op: str, lhs_const: Optional[int],
                                  rhs_const: Optional[int]) -> bool:
        """Emit a binary operation whose two operands in r10/r11 are proven ints.

        Constant specializations preserve the backend's 64-bit tagged wraparound,
        Python-style modulo and x64 six-bit shift-count behavior. Immediate forms
        are used only where the corresponding sign-extended encoding is exact.
        """
        a = self.asm
        if op == '+':
            if rhs_const is not None and -(1 << 28) <= rhs_const < (1 << 28):
                a.mov_rax_r10()
                tagged_delta = int(rhs_const) * 8
                if tagged_delta:
                    a.add_r64_imm('rax', tagged_delta)
            elif lhs_const is not None and -(1 << 28) <= lhs_const < (1 << 28):
                a.mov_rax_r11()
                tagged_delta = int(lhs_const) * 8
                if tagged_delta:
                    a.add_r64_imm('rax', tagged_delta)
            else:
                # Each encoded operand contains TAG_INT; remove one duplicate tag.
                a.mov_rax_r10()
                a.add_r64_r64('rax', 'r11')
                a.sub_rax_imm8(1)
            return True
        if op == '-':
            a.mov_rax_r10()
            if rhs_const is not None and -(1 << 28) <= rhs_const < (1 << 28):
                tagged_delta = int(rhs_const) * 8
                if tagged_delta:
                    a.sub_r64_imm('rax', tagged_delta)
            else:
                a.sub_rax_r11()
                a.add_rax_imm8(1)
            return True
        if op == '*':
            const_value = rhs_const if rhs_const is not None else lhs_const
            value_reg = 'r10' if rhs_const is not None else 'r11'
            if const_value == 0:
                a.mov_rax_imm64(enc_int(0))
                return True
            if const_value == 1:
                a.mov_r64_r64('rax', value_reg)
                return True
            a.mov_r64_r64('rax', value_reg)
            a.sar_rax_imm8(3)
            if const_value is not None and -(1 << 31) <= const_value < (1 << 31):
                factor = int(const_value)
                if factor == -1:
                    a.neg_r64('rax')
                elif factor > 0 and (factor & (factor - 1)) == 0:
                    a.shl_rax_imm8(factor.bit_length() - 1)
                else:
                    a.imul_r64_r64_imm('rax', 'rax', factor)
            else:
                other_reg = 'r11' if value_reg == 'r10' else 'r10'
                a.sar_r64_imm8(other_reg, 3)
                a.imul_r64_r64('rax', other_reg)
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            return True
        if (op == 'div' and rhs_const is not None and 0 < rhs_const < (1 << 60)
                and (rhs_const & (rhs_const - 1)) == 0):
            # Arithmetic shift is floor division, including negative dividends.
            # Remove the tag in the same shift; div 1 preserves the tagged value.
            a.mov_rax_r10()
            if rhs_const != 1:
                a.sar_rax_imm8(3 + rhs_const.bit_length() - 1)
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
            return True
        if op == 'div' and rhs_const is not None and 1 < rhs_const < (1 << 60):
            # Map negative n to ~n, divide the resulting unsigned 60-bit value,
            # then complement the quotient: floor(n/d) = ~floor((~n)/d).
            # ceil(2^60/d) overestimates by at most one; a single correction
            # makes the reciprocal exact, including the signed-61-bit limits.
            done = f'known_div_recip_{self.new_label_id()}'
            a.mov_rax_r10()
            a.sar_rax_imm8(3)
            a.mov_r64_r64('rcx', 'rax')
            a.sar_r64_imm8('rcx', 63)
            a.xor_r64_r64('rax', 'rcx')
            a.mov_r64_r64('r8', 'rax')
            a.mov_r64_imm64('r11', ((1 << 60) - 1) // rhs_const + 1)
            a.mul_r64('r11')
            a.shr_r64_imm8('rax', 60)
            a.shl_r64_imm8('rdx', 4)
            a.or_r64_r64('rax', 'rdx')
            a.mov_r64_imm64('r11', rhs_const)
            a.mov_r64_r64('rdx', 'rax')
            a.imul_r64_r64('rdx', 'r11')
            a.cmp_r64_r64('rdx', 'r8')
            a.jcc('be', done)
            a.dec_r64('rax')
            a.mark(done)
            a.xor_r64_r64('rax', 'rcx')
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            return True
        if op == '%':
            if rhs_const is not None:
                divisor = int(rhs_const)
                if divisor == 0:
                    a.mov_rax_imm64(enc_void())
                    return True
                if divisor in (-1, 1):
                    a.mov_rax_imm64(enc_int(0))
                    return True
                if divisor > 0 and divisor <= (1 << 31) and (divisor & (divisor - 1)) == 0:
                    # A low-bit mask implements Python modulo for negative
                    # dividends as long as the divisor is positive.
                    a.mov_rax_r10()
                    a.sar_rax_imm8(3)
                    a.and_r64_imm('rax', divisor - 1)
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_INT)
                    return True

            lid = self.new_label_id()
            l_ok = f'known_mod_ok_{lid}'
            dynamic_divisor = rhs_const is None
            l_fail = f'known_mod_fail_{lid}' if dynamic_divisor else None
            l_done = f'known_mod_done_{lid}' if dynamic_divisor else None
            l_divide = f'known_mod_divide_{lid}' if dynamic_divisor else None
            a.mov_rax_r10()
            a.sar_rax_imm8(3)
            if rhs_const is not None and -(1 << 31) <= rhs_const < (1 << 31):
                a.mov_r64_imm64('r11', int(rhs_const))
            else:
                a.sar_r64_imm8('r11', 3)
                if dynamic_divisor:
                    a.test_r64_r64('r11', 'r11')
                    a.jcc('e', l_fail)
                    # idiv overflows for the minimum signed value divided by
                    # -1, while MiniLang modulo must simply return zero.
                    a.cmp_r64_imm('r11', -1)
                    a.jcc('ne', l_divide)
                    a.xor_r32_r32('edx', 'edx')
                    a.jmp(l_ok)
                    a.mark(l_divide)
            a.cqo()
            a.idiv_r64('r11')
            a.test_r64_r64('rdx', 'rdx')
            a.jcc('e', l_ok)
            a.mov_r64_r64('rax', 'rdx')
            a.xor_r64_r64('rax', 'r11')
            a.test_r64_r64('rax', 'rax')
            a.jcc('ge', l_ok)
            a.add_r64_r64('rdx', 'r11')
            a.mark(l_ok)
            a.mov_r64_r64('rax', 'rdx')
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            if dynamic_divisor:
                a.jmp(l_done)
                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
            return True
        if op in ('&', '|', '^'):
            a.mov_rax_r10()
            if op == '&':
                a.and_r64_r64('rax', 'r11')
            elif op == '|':
                a.or_r64_r64('rax', 'r11')
            else:
                a.xor_r64_r64('rax', 'r11')
                a.or_rax_imm8(TAG_INT)
            return True
        if op in ('<<', '>>'):
            if rhs_const is not None:
                if rhs_const < 0:
                    a.mov_rax_imm64(enc_void())
                    return True
                a.mov_rax_r10()
                a.sar_rax_imm8(3)
                # Match the masking performed by x64 variable shifts.
                shift = int(rhs_const) & 63
                if shift:
                    if op == '<<':
                        a.shl_rax_imm8(shift)
                    else:
                        a.sar_rax_imm8(shift)
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
                return True

            lid = self.new_label_id()
            l_fail = f'known_shift_fail_{lid}'
            l_done = f'known_shift_done_{lid}'
            a.mov_rax_r10()
            a.sar_rax_imm8(3)
            a.mov_r64_r64('rcx', 'r11')
            a.sar_r64_imm8('rcx', 3)
            a.cmp_r64_imm('rcx', 0)
            a.jcc('l', l_fail)
            a.and_r64_imm('rcx', 63)
            if op == '<<':
                a.shl_r64_cl('rax')
            else:
                a.sar_r64_cl('rax')
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            a.jmp(l_done)
            a.mark(l_fail)
            a.mov_rax_imm64(enc_void())
            a.mark(l_done)
            return True
        if op in ('==', '!=', '<', '<=', '>', '>='):
            cc = {'==': 'e', '!=': 'ne', '<': 'l', '<=': 'le', '>': 'g', '>=': 'ge'}[op]
            a.cmp_r64_r64('r10', 'r11')
            a.setcc_al(cc)
            a.movzx_eax_al()
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_BOOL)
            return True
        return False

    def _opt_emit_known_float_binop(self, e: Any) -> bool:
        """Emit arithmetic/comparisons when type flow proves a float operand.

        An exact float fact guarantees that the generic string/bytes/array and
        non-numeric fallbacks are unreachable. The remaining conversion still
        accepts an int/number peer and both immediate and boxed float layouts.
        """
        op = str(getattr(e, 'op', '') or '')
        if op not in ('+', '-', '*', '/', '%', '==', '!=', '<', '<=', '>', '>='):
            return False
        lhs = self._opt_value_type_base(self._opt_expr_known_type(getattr(e, 'left', None)))
        rhs = self._opt_value_type_base(self._opt_expr_known_type(getattr(e, 'right', None)))
        numeric = {'int', 'float', 'number'}
        if lhs not in numeric or rhs not in numeric or 'float' not in (lhs, rhs):
            # Preserve every pre-existing path as a complete legacy pair.
            # New facts must not combine with an opaque legacy call return.
            if int(getattr(self, '_errprop_suppression', 0) or 0) != 0:
                return False
            lhs = self._opt_value_type_base(self._opt_expr_known_type(getattr(e, 'left', None), True))
            rhs = self._opt_value_type_base(self._opt_expr_known_type(getattr(e, 'right', None), True))
            if lhs not in numeric or rhs not in numeric or 'float' not in (lhs, rhs):
                return False

        a = self.asm
        lid = self.new_label_id()
        l_fail = f'numeric_float_fail_{lid}'
        l_done = f'numeric_float_done_{lid}'
        a.mark(f'numeric_float_fast_{lid}')
        a.mov_rax_r10()
        self.emit_to_double_xmm(0, l_fail)
        a.mov_rax_r11()
        self.emit_to_double_xmm(1, l_fail)

        if op in ('/', '%'):
            a.xorpd_xmm_xmm('xmm2', 'xmm2')
            a.ucomisd_xmm_xmm('xmm1', 'xmm2')
            a.jcc('e', l_fail)

        if op == '+':
            a.addsd_xmm_xmm('xmm0', 'xmm1')
        elif op == '-':
            a.subsd_xmm_xmm('xmm0', 'xmm1')
        elif op == '*':
            a.mulsd_xmm_xmm('xmm0', 'xmm1')
        elif op == '/':
            a.divsd_xmm_xmm('xmm0', 'xmm1')
        elif op == '%':
            a.movapd_xmm_xmm('xmm3', 'xmm0')
            a.divsd_xmm_xmm('xmm0', 'xmm1')
            a.roundsd_xmm_xmm_imm8('xmm2', 'xmm0', 1)
            a.mulsd_xmm_xmm('xmm2', 'xmm1')
            a.subsd_xmm_xmm('xmm3', 'xmm2')
            a.movapd_xmm_xmm('xmm0', 'xmm3')
        else:
            a.ucomisd_xmm_xmm('xmm0', 'xmm1')
            if op == '==':
                a.setcc_al('e')
                a.setcc_r8('dl', 'p')
                a.xor_r8_imm8('dl', 1)
                a.and_r8_r8('al', 'dl')
            elif op == '!=':
                a.setcc_al('ne')
                a.setcc_r8('dl', 'p')
                a.or_r8_r8('al', 'dl')
            else:
                cc = {'<': 'b', '<=': 'be', '>': 'a', '>=': 'ae'}[op]
                a.setcc_al(cc)
                a.setcc_r8('dl', 'p')
                a.xor_r8_imm8('dl', 1)
                a.and_r8_r8('al', 'dl')
            a.movzx_eax_al()
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_BOOL)
            a.jmp(l_done)

        if op in ('+', '-', '*', '/', '%'):
            self.emit_normalize_xmm0_to_value()
            a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.mark(l_done)
        return True

    def _opt_float_child_local_leaves(self, expr: Any, depth: int = 0) -> Optional[list[Any]]:
        """Collect bounded, call-free numeric candidates for runtime guards.

        A number? fact permits void, so it is not a numeric guarantee. Every
        collected local is checked before evaluating the guarded expression.
        """
        if depth > 2:
            return None
        if isinstance(expr, self.ml.Num):
            return [] if type(expr.value) in (int, float) else None
        if isinstance(expr, self.ml.Var):
            if not self.in_function:
                return None
            fact = self._opt_value_type_base(self._opt_expr_known_type(expr, True))
            binding = self.resolve_binding(expr.name)
            if (fact not in ('int', 'float', 'number', 'number?') or binding is None
                    or binding.kind not in ('local', 'param') or binding.boxed
                    or binding.capture_index is not None):
                return None
            return [expr]
        if isinstance(expr, self.ml.Bin) and expr.op in ('+', '-', '*'):
            left = self._opt_float_child_local_leaves(expr.left, depth + 1)
            if left is None:
                return None
            right = self._opt_float_child_local_leaves(expr.right, depth + 1)
            if right is None:
                return None
            names = {leaf.name for leaf in left}
            return left + [leaf for leaf in right if leaf.name not in names]
        return None

    def _opt_float_tree_plan(self, expr: Any, depth: int = 0) -> Optional[tuple[list[Any], int, int]]:
        """Plan a small pure tree whose runtime leaves can all be floats.

        The final two fields count arithmetic nodes and simultaneously saved
        left operands. Only XMM4/XMM5 may hold those operands: XMM0-XMM3 are
        scratch, and XMM6+ have preservation requirements on Windows.
        """
        ml = self.ml
        if isinstance(expr, ml.Num):
            return ([], 0, 0) if type(expr.value) is float else None
        if isinstance(expr, ml.Var):
            if not self.in_function:
                return None
            fact = self._opt_value_type_base(self._opt_expr_known_type(expr, True))
            binding = self.resolve_binding(expr.name)
            if (fact not in ('float', 'number', 'number?') or binding is None
                    or binding.kind not in ('local', 'param') or binding.boxed
                    or binding.capture_index is not None):
                return None
            return ([expr], 0, 0)
        if not isinstance(expr, ml.Bin) or expr.op not in ('+', '-', '*') or depth >= 3:
            return None
        # Preserve the compiler's encoded constant-fold result. Recomputing a
        # constant-only subtree as raw floating arithmetic can change its tag,
        # precision or intermediate signed61 normalization.
        try:
            if self._opt_try_const_value(expr) is not self._OPT_NO:
                return None
        except Exception:
            return None
        left = self._opt_float_tree_plan(expr.left, depth + 1)
        if left is None:
            return None
        right = self._opt_float_tree_plan(expr.right, depth + 1)
        if right is None:
            return None
        count = left[1] + right[1] + 1
        saved = max(left[2], right[2] + 1 if isinstance(expr.right, ml.Bin) else 0)
        if count > 7 or saved > 2:
            return None
        names = {leaf.name for leaf in left[0]}
        leaves = left[0] + [leaf for leaf in right[0] if leaf.name not in names]
        return (leaves, count, saved)

    def _opt_emit_float_tree_normalize(self, slow: str) -> None:
        """Keep only a result that the ordinary normalizer would keep float.

        Representable exact integers run the original tree or its integer
        continuation. Large results and NaN remain in floating-point form.
        """
        a = self.asm
        lid = self.new_label_id()
        l_float = f'float_tree_float_{lid}'
        a.mark(f'float_tree_normalize_{lid}')
        a.cvttsd2si_r64_xmm('rax', 'xmm0')
        a.cvtsi2sd_xmm_r64('xmm1', 'rax')
        a.ucomisd_xmm_xmm('xmm0', 'xmm1')
        a.jcc('p', l_float)
        a.jcc('ne', l_float)
        self._emit_float_integer_range_guard(l_float)
        a.jmp(slow)
        a.mark(l_float)
        # Both exact-f32 and boxed-f64 values unbox to the original double.
        # Retain both conversions for their floating-point status effects.
        a.cvtsd2ss_xmm_xmm('xmm2', 'xmm0')
        a.cvtss2sd_xmm_xmm('xmm3', 'xmm2')
        # The probe comparison's EFLAGS are dead at every raw-tree/loop caller.
        # The first comparison already reports unordered values and any denormal
        # XMM0; an f32 widened to f64 cannot be a double denormal. Consequently
        # this final UCOMISD could add no floating-point exception status either.

    def _opt_emit_float_tree_raw(self, expr: Any, saved: int, slow: str, normalize: bool) -> None:
        """Emit a prevalidated tree without calls, allocation or raw spills."""
        ml = self.ml
        a = self.asm
        if not isinstance(expr, ml.Bin):
            self.emit_expr(expr)
            self.emit_to_double_xmm(0, slow)
            return
        self._opt_emit_float_tree_raw(expr.left, saved, slow, True)
        if isinstance(expr.right, ml.Bin):
            left_reg = f'xmm{4 + saved}'
            a.movapd_xmm_xmm(left_reg, 'xmm0')
            self._opt_emit_float_tree_raw(expr.right, saved + 1, slow, True)
            a.movapd_xmm_xmm('xmm1', 'xmm0')
            a.movapd_xmm_xmm('xmm0', left_reg)
        else:
            # A primitive local or literal load cannot overwrite raw XMM0.
            self.emit_expr(expr.right)
            self.emit_to_double_xmm(1, slow)
        if expr.op == '+':
            a.addsd_xmm_xmm('xmm0', 'xmm1')
        elif expr.op == '-':
            a.subsd_xmm_xmm('xmm0', 'xmm1')
        elif expr.op == '*':
            a.mulsd_xmm_xmm('xmm0', 'xmm1')
        # A comparison is permitted only at the root. Leave its two operands
        # in XMM0/XMM1 for the caller's ordinary unordered-aware comparison.
        if normalize:
            self._opt_emit_float_tree_normalize(slow)

    def _opt_emit_float_tree(self, e: Any) -> bool:
        """Avoid intermediate float Values inside a guarded pure expression.

        Every variable must hold an actual float before work starts. Every
        non-root arithmetic result must retain a float representation under
        ordinary normalization. A miss replays only this effect-free tree on
        the preceding optimizer, preserving integer, void and Error behavior.
        """
        ml = self.ml
        op = str(getattr(e, 'op', '') or '')
        arithmetic = op in ('+', '-', '*')
        comparison = op in ('==', '!=', '<', '<=', '>', '>=')
        if not arithmetic and not comparison:
            return False
        if arithmetic:
            plan = self._opt_float_tree_plan(e)
            if plan is None or plan[1] < 2:
                return False
            leaves = plan[0]
        else:
            left = self._opt_float_tree_plan(e.left)
            if left is None:
                return False
            right = self._opt_float_tree_plan(e.right)
            if right is None:
                return False
            count = left[1] + right[1]
            saved = max(left[2], right[2] + 1 if isinstance(e.right, ml.Bin) else 0)
            if count < 1 or count > 7 or saved > 2:
                return False
            names = {leaf.name for leaf in left[0]}
            leaves = left[0] + [leaf for leaf in right[0] if leaf.name not in names]
        if not leaves:
            return False

        a = self.asm
        lid = self.new_label_id()
        slow = f'float_tree_slow_{lid}'
        done = f'float_tree_done_{lid}'
        a.mark(f'float_tree_guard_{lid}')
        for i, leaf in enumerate(leaves):
            accepted = f'float_tree_leaf_{lid}_{i}'
            self.emit_expr(leaf)
            a.mov_r64_r64('rdx', 'rax')
            a.and_r64_imm('rdx', 7)
            a.cmp_r64_imm('rdx', TAG_FLOAT)
            a.jcc('e', accepted)
            a.cmp_r64_imm('rdx', TAG_PTR)
            a.jcc('ne', slow)
            a.mov_r32_membase_disp('edx', 'rax', 0)
            a.cmp_r32_imm('edx', OBJ_FLOAT)
            a.jcc('ne', slow)
            a.mark(accepted)
        a.mark(f'float_tree_fast_{lid}')
        self._opt_emit_float_tree_raw(e, 0, slow, False)
        if arithmetic:
            # All other raw values are dead before the only permitted box.
            a.mark(f'float_tree_materialize_{lid}')
            self.emit_normalize_xmm0_to_value()
        else:
            a.mark(f'float_tree_compare_{lid}')
            a.ucomisd_xmm_xmm('xmm0', 'xmm1')
            if op == '==':
                a.setcc_al('e')
                a.setcc_r8('dl', 'p')
                a.xor_r8_imm8('dl', 1)
                a.and_r8_r8('al', 'dl')
            elif op == '!=':
                a.setcc_al('ne')
                a.setcc_r8('dl', 'p')
                a.or_r8_r8('al', 'dl')
            else:
                cc = {'<': 'b', '<=': 'be', '>': 'a', '>=': 'ae'}[op]
                a.setcc_al(cc)
                a.setcc_r8('dl', 'p')
                a.xor_r8_imm8('dl', 1)
                a.and_r8_r8('al', 'dl')
            a.movzx_eax_al()
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_BOOL)
        a.jmp(done)
        a.mark(slow)
        # Keep the preceding bounded-box optimization available on a miss.
        self.emit_expr(e, allow_float_tree_elision=False)
        a.mark(done)
        return True

    def _opt_emit_float_parent_without_child_box(self, e: Any) -> bool:
        """Elide one numeric child's box for an actual-float parent operand.

        Deeper operands retain ordinary rooted evaluation. After that boundary,
        the child's canonical numeric value lives only in XMM0 until the parent
        materializes its result. This never carries an unboxed value across a
        call, changes integer arithmetic, or reassociates floating operations.
        """
        ml = self.ml
        if (e.op not in ('+', '-', '*') or not isinstance(e.left, ml.Bin)
                or e.left.op not in ('+', '-', '*')):
            return False
        rhs_is_local = False
        if isinstance(e.right, ml.Num) and type(e.right.value) is float:
            pass
        elif isinstance(e.right, ml.Var):
            right_fact = self._opt_value_type_base(self._opt_expr_known_type(e.right, True))
            if (right_fact not in ('float', 'number', 'number?')
                    or not self._opt_float_child_local_leaves(e.right)):
                return False
            rhs_is_local = True
        else:
            return False
        child = e.left
        leaves = self._opt_float_child_local_leaves(child)
        if not leaves:
            return False
        lhs = self._opt_value_type_base(self._opt_expr_known_type(child.left, True))
        rhs = self._opt_value_type_base(self._opt_expr_known_type(child.right, True))
        numeric_candidates = ('int', 'float', 'number', 'number?')
        if lhs not in numeric_candidates or rhs not in numeric_candidates:
            return False
        # An integer-only or folded child has no runtime float box to remove.
        if lhs == rhs == 'int':
            return False
        try:
            if self._opt_try_const_value(child) is not self._OPT_NO:
                return False
        except Exception:
            return False
        a = self.asm
        lid = self.new_label_id()
        l_slow = f'float_parent_nobox_slow_{lid}'
        l_float = f'float_parent_nobox_float_{lid}'
        l_parent = f'float_parent_nobox_parent_{lid}'
        l_done = f'float_parent_nobox_done_{lid}'
        a.mark(f'float_parent_nobox_guard_{lid}')
        if rhs_is_local:
            a.mark(f'float_parent_nobox_rhs_guard_{lid}')
            l_rhs_ok = f'float_parent_nobox_rhs_ok_{lid}'
            self.emit_expr(e.right)
            a.mov_r64_r64('rdx', 'rax')
            a.and_r64_imm('rdx', 7)
            a.cmp_r64_imm('rdx', TAG_FLOAT)
            a.jcc('e', l_rhs_ok)
            a.cmp_r64_imm('rdx', TAG_PTR)
            a.jcc('ne', l_slow)
            a.mov_r32_membase_disp('edx', 'rax', 0)
            a.cmp_r32_imm('edx', OBJ_FLOAT)
            a.jcc('ne', l_slow)
            a.mark(l_rhs_ok)
            # An actual int RHS must retain the original int/int parent path.
            # Converting the child to double first could lose bits above 2^53.
        # Guard the leaf facts before evaluating either subtree. A miss reaches
        # the original expression exactly once, including its error behavior.
        # Locals cannot change here: calls, captures and globals are excluded.
        # This also holds under try: successful guards leave only total numeric
        # +,-,* operations; every miss retains the original suppression scope.
        for i, leaf in enumerate(leaves):
            fact = self._opt_value_type_base(self._opt_expr_known_type(leaf, True))
            l_ok = f'float_parent_nobox_leaf_{lid}_{i}'
            self.emit_expr(leaf)
            a.mov_r64_r64('rdx', 'rax')
            a.and_r64_imm('rdx', 7)
            if fact == 'int':
                a.cmp_r64_imm('rdx', TAG_INT)
                a.jcc('ne', l_slow)
            else:
                if fact in ('number', 'number?'):
                    a.cmp_r64_imm('rdx', TAG_INT)
                    a.jcc('e', l_ok)
                a.cmp_r64_imm('rdx', TAG_FLOAT)
                a.jcc('e', l_ok)
                a.cmp_r64_imm('rdx', TAG_PTR)
                a.jcc('ne', l_slow)
                a.mov_r32_membase_disp('edx', 'rax', 0)
                a.cmp_r32_imm('edx', OBJ_FLOAT)
                a.jcc('ne', l_slow)
            a.mark(l_ok)

        a.mark(f'float_parent_nobox_fast_{lid}')
        if rhs_is_local:
            a.mark(f'float_parent_nobox_rhs_fast_{lid}')
        left_tmp = self.alloc_expr_temps(8)
        self.emit_expr(child.left)
        a.mov_rsp_disp32_rax(left_tmp)
        self.emit_expr(child.right)
        a.mov_r64_r64('r11', 'rax')
        a.mov_r64_membase_disp('r10', 'rsp', left_tmp)
        self.free_expr_temps(8)
        a.mark(f'float_parent_nobox_child_{lid}')

        # A `number` fact admits actual int/int operands. Compute their exact
        # tagged result first; early conversion would lose precision above 2^53.
        a.mov_rax_r10()
        a.and_rax_imm8(7)
        a.cmp_rax_imm8(TAG_INT)
        a.jcc('ne', l_float)
        a.mov_rax_r11()
        a.and_rax_imm8(7)
        a.cmp_rax_imm8(TAG_INT)
        a.jcc('ne', l_float)
        self._opt_emit_known_int_binop(child.op, None, None)
        a.sar_rax_imm8(3)
        a.cvtsi2sd_xmm_r64('xmm0', 'rax')
        a.jmp(l_parent)

        a.mark(l_float)
        # The leaf guards and total primitive +,-,* operations prove that both
        # conversions succeed. Their defensive slow edges are unreachable after
        # operand evaluation, so the fallback never repeats a language effect.
        a.mov_rax_r10()
        self.emit_to_double_xmm(0, l_slow)
        a.mov_rax_r11()
        self.emit_to_double_xmm(1, l_slow)
        if child.op == '+':
            a.addsd_xmm_xmm('xmm0', 'xmm1')
        elif child.op == '-':
            a.subsd_xmm_xmm('xmm0', 'xmm1')
        else:
            a.mulsd_xmm_xmm('xmm0', 'xmm1')
        self.emit_normalize_xmm0_for_double_consumer()

        a.mark(l_parent)
        # The ordinary local remains rooted during deeper operand evaluation.
        # Reload it after possible collections; never keep an earlier raw value.
        # Either permitted RHS load cannot call or overwrite raw XMM0.
        if rhs_is_local:
            self.emit_expr(e.right)
        else:
            self._opt_emit_const_value(e.right.value)
        self.emit_to_double_xmm(1, l_slow)
        if e.op == '+':
            a.addsd_xmm_xmm('xmm0', 'xmm1')
        elif e.op == '-':
            a.subsd_xmm_xmm('xmm0', 'xmm1')
        else:
            a.mulsd_xmm_xmm('xmm0', 'xmm1')
        a.mark(f'float_parent_nobox_materialize_{lid}')
        self.emit_normalize_xmm0_to_value()
        a.jmp(l_done)

        a.mark(l_slow)
        self.emit_expr(e, allow_float_box_elision=False, allow_float_tree_elision=False)
        a.mark(l_done)
        return True

    def _opt_emit_const_value(self, v: Any) -> None:
        """Emit a folded constant into RAX."""
        a = self.asm
        if isinstance(v, bool):
            a.mov_rax_imm64(enc_bool(bool(v)))
            return
        if isinstance(v, int) and not isinstance(v, bool):
            a.mov_rax_imm64(enc_int(int(v)))
            return
        if isinstance(v, float):
            enc = try_enc_float_immediate(float(v))
            if isinstance(enc, int):
                a.mov_rax_imm64(enc)
            else:
                lbl = f"cflt_{len(self.rdata.labels)}"
                self.rdata.add_obj_float(lbl, float(v))
                a.lea_rax_rip(lbl)
            return
        if isinstance(v, str):
            lbl = f"cstr_{len(self.rdata.labels)}"
            self.rdata.add_obj_string(lbl, str(v))
            a.lea_rax_rip(lbl)
            return

        # Not supported -> don't fold
        raise CompileError(f"Internal error: cannot emit const value type {type(v).__name__}")

    def _opt_try_const_immediate_encoded(self, e: Any) -> Optional[int]:
        """Return the encoded tagged value for a non-pointer constant expression."""
        v = self._opt_try_const_value(e)
        if v is self._OPT_NO:
            return None
        if isinstance(v, bool):
            return int(enc_bool(bool(v)))
        if isinstance(v, int) and not isinstance(v, bool):
            return int(enc_int(int(v)))
        if isinstance(v, float):
            enc = try_enc_float_immediate(float(v))
            if isinstance(enc, int):
                return int(enc)
        return None

    def _opt_try_pure_const_array_len(self, e: Any) -> Optional[int]:
        """Return the length of a pure constant array literal when it can skip runtime construction."""
        ml = self.ml
        arr_cls = getattr(ml, 'ArrayLit', None)
        if arr_cls is None or not isinstance(e, arr_cls):
            return None
        items = list(getattr(e, 'items', []) or [])
        for item in items:
            if self._opt_try_const_value(item) is self._OPT_NO:
                return None
        return len(items)

    def _opt_try_known_type_label(self, e: Any, *, detailed: bool = False) -> Optional[str]:
        """Return a boxed type/typeName string label for obvious pure expressions."""
        ml = self.ml
        v = self._opt_try_const_value(e)
        if v is not self._OPT_NO:
            if isinstance(v, bool):
                return 'obj_type_bool'
            if isinstance(v, int) and not isinstance(v, bool):
                return 'obj_type_int'
            if isinstance(v, float):
                return 'obj_type_float'
            if isinstance(v, str):
                return 'obj_type_string'
        arr_len = self._opt_try_pure_const_array_len(e)
        if arr_len is not None:
            return 'obj_type_array'
        if hasattr(ml, 'VoidLit') and isinstance(e, ml.VoidLit):
            return 'obj_type_void'
        fact = self._opt_expr_known_type(e)
        base = self._opt_value_type_base(fact)
        primitive_labels = {
            'int': 'obj_type_int',
            'float': 'obj_type_float',
            'bool': 'obj_type_bool',
            'string': 'obj_type_string',
            'array': 'obj_type_array',
            'bytes': 'obj_type_bytes',
        }
        if base in primitive_labels:
            return primitive_labels[base]
        if base == 'struct' and isinstance(fact, str) and ':' in fact:
            qname = fact.split(':', 1)[1]
            if detailed:
                label = (getattr(self, 'typename_struct_by_qname', {}) or {}).get(qname)
                if isinstance(label, str) and label:
                    return label
            return 'obj_type_struct'
        return None

    def _native_signature(self, expr, callback=False):
        """Read the fixed, integer-register C signature of an indirect operation."""
        if not isinstance(expr, self.ml.Str):
            return None
        result, opening, tail = expr.value.partition("(")
        if not opening or not tail.endswith(")"):
            return None
        result = result.strip()
        body = tail[:-1].strip()
        params = [part.strip() for part in body.split(",")] if body else []
        scalars = {"ptr", "i32", "u32", "i64", "u64", "size_t"}
        allowed = scalars if callback else scalars | {"bytes", "cstr"}
        if result not in scalars | {"void"} or any(p not in allowed for p in params):
            return None
        return result, params

    def _emit_native_scalar_check(self, ty, invalid):
        a = self.asm
        if ty == "u32":
            a.mov_r32_r32("r11d", "eax")
        elif ty == "i32":
            a.mov_r64_r64("r11", "rax")
            a.shl_r64_imm8("r11", 32)
            a.sar_r64_imm8("r11", 32)
        else:
            if ty in ("u64", "size_t"):
                a.test_r64_r64("rax", "rax")
                a.jcc("s", invalid)
            a.mov_r64_r64("r11", "rax")
            a.shl_r64_imm8("r11", 3)
            a.sar_r64_imm8("r11", 3)
        a.cmp_r64_r64("r11", "rax")
        a.jcc("ne", invalid)

    def _emit_native_call(self, node):
        a = self.asm
        args = node.args
        sig = self._native_signature(args[1]) if len(args) >= 2 else None
        if not sig or self.target not in ("windows-x64", "linux-x64"):
            raise self.error("nativeCall requires a literal C signature on Windows or Linux x64", node)
        result, params = sig
        count = len(params)
        if len(args) != count + 2 or count > 32:
            raise self.error("nativeCall argument count must match the signature (maximum 32)", node)

        size = (1 + 2 * count) * 8
        root = self.alloc_expr_temps(size)
        lid = self.new_label_id()
        invalid = f"native_call_invalid_{lid}"
        done = f"native_call_done_{lid}"
        self.emit_expr(args[0])
        a.mov_r64_r64("r11", "rax")
        a.and_r64_imm("r11", 7)
        a.cmp_r64_imm("r11", TAG_INT)
        a.jcc("ne", invalid)
        a.cmp_r64_imm("rax", TAG_INT)
        a.jcc("le", invalid)
        a.mov_membase_disp_r64("rsp", root, "rax")
        for i, expr in enumerate(args[2:]):
            self.emit_expr(expr)
            a.mov_membase_disp_r64("rsp", root + (1 + i) * 8, "rax")
        slots = root + (1 + count) * 8
        for i, ty in enumerate(params):
            a.mov_r64_membase_disp("rax", "rsp", root + (1 + i) * 8)
            if ty == "ptr":
                a.mov_r64_r64("r11", "rax")
                a.and_r64_imm("r11", 7)
                integer_or_null = f"native_call_ptr_{lid}_{i}"
                a.cmp_r64_imm("r11", TAG_INT)
                a.jcc("e", integer_or_null)
                a.cmp_r64_imm("r11", TAG_VOID)
                a.jcc("ne", invalid)
                a.mark(integer_or_null)
            abi = "u64" if ty == "size_t" else ("i64" if ty == "u32" else ty)
            self._emit_extern_arg_to_native(abi, invalid, node.pos)
            if ty not in ("bytes", "cstr"):
                self._emit_native_scalar_check(ty, invalid)
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            a.mov_membase_disp_r64("rsp", slots + i * 8, "rax")

        threaded = self.native_threads_possible
        if threaded:
            self.used_helpers.update({"fn_gc_native_enter", "fn_gc_native_leave"})
            self.emit_gc_release_handoffs()
            a.call("fn_gc_native_enter")
        linux = self.is_elf_target
        regs = ("rdi", "rsi", "rdx", "rcx", "r8", "r9") if linux else ("rcx", "rdx", "r8", "r9")
        shadow = 0 if linux else 32
        save = align_up(shadow + max(0, count - len(regs)) * 8, 16)
        frame = save + (176 if linux else 0)
        if frame:
            a.sub_rsp_imm32(frame)
        if linux:
            for i, reg in enumerate(("rdi", "rsi")):
                a.mov_membase_disp_r64("rsp", save + i * 8, reg)
            for i in range(10):
                a.movdqu_membase_disp_xmm("rsp", save + 16 + i * 16, f"xmm{i + 6}")
        for i in range(count):
            reg = regs[i] if i < len(regs) else "rax"
            a.mov_r64_membase_disp(reg, "rsp", frame + slots + i * 8)
            a.sar_r64_imm8(reg, 3)
            if i >= len(regs):
                a.mov_membase_disp_r64("rsp", shadow + (i - len(regs)) * 8, reg)
        a.mov_r64_membase_disp("rax", "rsp", frame + root)
        a.sar_rax_imm8(3)
        a.call_rax()
        if linux:
            for i, reg in enumerate(("rdi", "rsi")):
                a.mov_r64_membase_disp(reg, "rsp", save + i * 8)
            for i in range(10):
                a.movdqu_xmm_membase_disp(f"xmm{i + 6}", "rsp", save + 16 + i * 16)
        if frame:
            a.add_rsp_imm32(frame)
        if threaded:
            a.call("fn_gc_native_leave")
        if result in ("i64", "u64", "size_t", "ptr"):
            self._emit_native_scalar_check(result, invalid)
        if result == "u32":
            a.mov_r32_r32("eax", "eax")
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
        else:
            self._emit_extern_ret_from_native("u64" if result == "size_t" else result, node.pos)
        a.jmp(done)
        a.mark(invalid)
        self._emit_make_error_const(ERR_EXTERN_CONVERSION, "Invalid nativeCall address, argument or result")
        a.mark(done)
        self.free_expr_temps(size)
        self._emit_auto_errprop()

    def _native_callback_qname_of(self, expr: Any) -> Optional[str]:
        """Resolve a compile-time function name for nativeCallback(fn, mode)."""
        ml = self.ml
        if expr is None:
            return None
        if isinstance(expr, ml.Var):
            return self._qualify_identifier(str(getattr(expr, 'name', '')), expr)
        if not (hasattr(ml, 'Member') and isinstance(expr, ml.Member)):
            return None

        def _parts(node: Any) -> Optional[List[str]]:
            if isinstance(node, ml.Var):
                nm = str(getattr(node, 'name', ''))
                return nm.split('.') if nm else None
            if hasattr(ml, 'Member') and isinstance(node, ml.Member):
                tgt = getattr(node, 'target', None)
                if tgt is None:
                    tgt = getattr(node, 'obj', None)
                base = _parts(tgt)
                if base is None:
                    return None
                nm2 = getattr(node, 'name', None)
                if nm2 is None:
                    nm2 = getattr(node, 'field', None)
                if nm2 is None:
                    return None
                return base + [str(nm2)]
            return None

        parts = _parts(expr)
        if not parts:
            return None
        return self._apply_import_alias(".".join(parts))

    def _qname_with_prefixes_for_native_callback(self, qn: str) -> List[str]:
        cands: List[str] = [qn]
        qpref = str(getattr(self, 'current_qname_prefix', '') or '')
        fpref = str(getattr(self, 'current_file_prefix', '') or '')
        if qpref and not qpref.endswith('.'):
            qpref += '.'
        if fpref and not fpref.endswith('.'):
            fpref += '.'
        if qpref and not qn.startswith(qpref):
            cands.append(qpref + qn)
        if fpref and not qn.startswith(fpref):
            cands.append(fpref + qn)
        return cands

    def _opt_static_user_fn(self, expr: Any, shadows=None) -> str:
        """Resolve return contracts only for an unshadowed, immutable callable.

        A declaration annotates the original function, not future values stored
        in its global slot. Direct-call fallback still permits those rebindings.
        """
        name = self._native_callback_qname_of(expr)
        root = name.split('.', 1)[0] if name else ''
        if shadows is not None:
            if root in shadows:
                return ''
        else:
            binding = self.resolve_binding(root) if root else None
            if binding is not None and getattr(binding, 'kind', None) != 'global':
                return ''
        qname = self._native_callback_resolve_user_fn(expr)
        return '' if qname in getattr(self, 'mutable_user_functions', set()) else qname

    def _native_callback_resolve_user_fn(self, expr: Any) -> str:
        qn = self._native_callback_qname_of(expr)
        if not qn:
            return ""
        qn = self._apply_import_alias(str(qn))
        functions = getattr(self, 'user_functions', {}) or {}
        static_methods = getattr(self, 'struct_static_methods', {}) or {}
        for cand in self._qname_with_prefixes_for_native_callback(qn):
            cand = str(cand)
            if cand in functions:
                return cand
            owner = cand.split('.__ml_hidden$', 1)[0] if '.__ml_hidden$' in cand else cand.rpartition('.')[0]
            if owner:
                static_qn = (static_methods.get(owner) or {}).get(cand[len(owner) + 1:])
                if static_qn in functions:
                    return str(static_qn)
        return ""

    def _emit_native_callback_ret_lresult(self, l_zero: str, l_done: str) -> None:
        """Convert a MiniLang callback return value in RAX to native LRESULT."""
        a = self.asm
        a.mov_r64_r64("r11", "rax")
        a.and_r64_imm("r11", 7)
        a.cmp_r64_imm("r11", TAG_INT)
        a.jcc("e", l_zero + "_int")
        a.cmp_r64_imm("r11", TAG_BOOL)
        a.jcc("e", l_zero + "_bool")
        a.xor_r32_r32("eax", "eax")
        a.jmp(l_done)

        a.mark(l_zero + "_int")
        a.sar_r64_imm8("rax", 3)
        a.jmp(l_done)

        a.mark(l_zero + "_bool")
        a.shr_r64_imm8("rax", 3)
        a.jmp(l_done)

    def _emit_typed_native_callback(self, fn_qn, signature, node):
        sig = self._native_signature(signature, callback=True)
        if not sig or self.target not in ("windows-x64", "linux-x64"):
            raise self.error("nativeCallback requires a literal C signature on Windows or Linux x64", node)
        result, params = sig
        fn = self.user_functions[fn_qn]
        if len(params) != len(fn.params) or len(params) > 6 or fn.variadic_index >= 0 or self._is_declared_instance_method(fn_qn):
            raise self.error("nativeCallback requires a fixed-arity function matching the signature (maximum 6)", node)
        a = self.asm
        lid = self.new_label_id()
        entry = f"native_typed_cb_{lid}"
        after = entry + "_after"
        failed = entry + "_failed"
        result_ready = entry + "_result"
        restore = entry + "_restore"
        running = entry + "_running"
        linux = self.is_elf_target
        library = bool(self.heap_config.get("library_mode"))
        threaded = self.native_threads_possible
        incoming = ("rdi", "rsi", "rdx", "rcx", "r8", "r9") if linux else ("rcx", "rdx", "r8", "r9")
        managed = ("rcx", "rdx", "r8", "r9")
        saved = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")
        # Six outgoing Win64 arguments, six saved incoming arguments, state
        # and result slots, library boundary record, Win64 nonvolatile XMMs.
        frame = 344
        a.lea_rax_rip(entry)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_INT)
        a.jmp(after)
        a.mark(entry)
        for reg in saved:
            a.push_reg(reg)
        a.sub_rsp_imm32(frame)
        for i in range(len(params)):
            reg = incoming[i] if i < len(incoming) else "rax"
            if i >= len(incoming):
                a.mov_r64_membase_disp(reg, "rsp", frame + 64 + 40 + (i - 4) * 8)
            a.mov_membase_disp_r64("rsp", 48 + i * 8, reg)
        if not linux:
            for i in range(10):
                a.movdqu_membase_disp_xmm("rsp", 176 + i * 16, f"xmm{i + 6}")
        if library:
            a.lea_r64_membase_disp("rcx", "rsp", 112)
            a.call("ml_library_enter")
            a.test_r64_r64("rax", "rax")
            a.jcc("ne", failed)
        elif self._uses_win_host_tls():
            self.emit_win_host_callback_enter(112, failed, running)
        elif threaded:
            self.used_helpers.update({"fn_gc_native_enter", "fn_gc_native_leave"})
            from .codegen_threads import THREAD_GC_STATE, GC_THREAD_NATIVE
            a.mov_membase_disp_imm32("rsp", 96, 0, qword=False)
            a.mov_r11_gs_qword_28()
            a.mov_r32_membase_disp("eax", "r11", THREAD_GC_STATE)
            a.cmp_r32_imm("eax", GC_THREAD_NATIVE)
            a.jcc("ne", running)
            a.mov_membase_disp_imm32("rsp", 96, 1, qword=False)
            a.call("fn_gc_native_leave")
            a.mark(running)
        for i, ty in enumerate(params):
            a.mov_r64_membase_disp("rax", "rsp", 48 + i * 8)
            if ty == "u32":
                a.mov_r32_r32("eax", "eax")
            elif ty == "i32":
                a.shl_rax_imm8(32)
                a.sar_rax_imm8(32)
            else:
                self._emit_native_scalar_check(ty, entry + "_zero")
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            if i < 4:
                a.mov_r64_r64(managed[i], "rax")
            else:
                a.mov_membase_disp_r64("rsp", 32 + (i - 4) * 8, "rax")
        a.mov_r64_imm64("r10", enc_void())
        a.call("fn_user_" + fn_qn)
        if result != "void":
            converted = entry + "_converted"
            self._emit_native_callback_ret_lresult(entry + "_tag", converted)
            a.mark(converted)
            self._emit_native_scalar_check(result, entry + "_zero")
            a.jmp(result_ready)
        a.mark(entry + "_zero")
        a.xor_r32_r32("eax", "eax")
        a.mark(result_ready)
        if library:
            a.lea_r64_membase_disp("rcx", "rsp", 112)
            a.call("ml_library_leave")
        elif self._uses_win_host_tls():
            self.emit_win_host_callback_leave(112, entry + "_resume")
        elif threaded:
            a.mov_membase_disp_r64("rsp", 104, "rax")
            a.mov_r32_membase_disp("eax", "rsp", 96)
            a.test_r64_r64("rax", "rax")
            a.jcc("e", entry + "_resume")
            a.call("fn_gc_native_enter")
            a.mark(entry + "_resume")
            a.mov_r64_membase_disp("rax", "rsp", 104)
        a.jmp(restore)
        a.mark(failed)
        a.xor_r32_r32("eax", "eax")
        a.mark(restore)
        if not linux:
            for i in range(10):
                a.movdqu_xmm_membase_disp(f"xmm{i + 6}", "rsp", 176 + i * 16)
        a.add_rsp_imm32(frame)
        for reg in reversed(saved):
            a.pop_reg(reg)
        a.ret()
        a.mark(after)

    def _emit_native_callback_wndproc(self, fn_qn: str, node: Any) -> None:
        """Emit a native Win64 WNDPROC callback thunk for a top-level MiniLang function."""
        fn = (getattr(self, 'user_functions', {}) or {}).get(str(fn_qn))
        if fn is None:
            raise self.error(f"nativeCallback: unknown function '{fn_qn}'", node)
        arity = len(getattr(fn, 'params', []) or [])
        if arity != 4:
            raise self.error(f"nativeCallback: wndproc callback '{fn_qn}' must accept exactly 4 parameters", node)

        a = self.asm
        lid = self.new_label_id()
        cb_lbl = f"native_cb_wndproc_{lid}"
        after_lbl = f"native_cb_after_{lid}"
        ret_zero_lbl = f"native_cb_ret_{lid}"
        ret_done_lbl = f"native_cb_ret_done_{lid}"

        a.lea_rax_rip(cb_lbl)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_INT)
        a.jmp(after_lbl)

        a.mark(cb_lbl)
        a.push_reg("rbx")
        a.push_reg("rbp")
        a.push_reg("rsi")
        a.push_reg("rdi")
        a.push_reg("r12")
        a.push_reg("r13")
        a.push_reg("r14")
        a.push_reg("r15")
        library_callback = bool(self.heap_config.get('library_mode'))
        host_callback = self._uses_win_host_tls()
        if library_callback or host_callback:
            a.sub_rsp_imm32(296)
            for index, register in enumerate(('rcx', 'rdx', 'r8', 'r9')):
                a.mov_membase_disp_r64('rsp', 32 + index * 8, register)
            for register in range(6, 16):
                a.movdqu_membase_disp_xmm('rsp', 128 + (register - 6) * 16, f'xmm{register}')
            if library_callback:
                a.lea_r64_membase_disp('rcx', 'rsp', 64)
                a.call('ml_library_enter')
                a.test_r64_r64('rax', 'rax')
                a.jcc('ne', ret_zero_lbl + '_boundary_failed')
            else:
                self.emit_win_host_callback_enter(64, ret_zero_lbl + '_boundary_failed', cb_lbl + '_running')
            for index, register in enumerate(('rcx', 'rdx', 'r8', 'r9')):
                a.mov_r64_membase_disp(register, 'rsp', 32 + index * 8)
        else:
            a.sub_rsp_imm8(40)

        # Convert WNDPROC(HWND, UINT, WPARAM, LPARAM) to MiniLang int values.
        a.shl_r64_imm8("rcx", 3)
        a.or_r64_imm8("rcx", TAG_INT)
        a.shl_r64_imm8("rdx", 3)
        a.or_r64_imm8("rdx", TAG_INT)
        a.shl_r64_imm8("r8", 3)
        a.or_r64_imm8("r8", TAG_INT)
        a.shl_r64_imm8("r9", 3)
        a.or_r64_imm8("r9", TAG_INT)
        a.mov_r64_imm64("r10", enc_void())
        a.call("fn_user_" + str(fn_qn))

        self._emit_native_callback_ret_lresult(ret_zero_lbl, ret_done_lbl)

        a.mark(ret_done_lbl)
        if library_callback or host_callback:
            if library_callback:
                a.lea_r64_membase_disp('rcx', 'rsp', 64)
                a.call('ml_library_leave')
            else:
                self.emit_win_host_callback_leave(64, cb_lbl + '_resume')
            a.jmp(ret_zero_lbl + '_boundary_restore')
            a.mark(ret_zero_lbl + '_boundary_failed')
            a.xor_r32_r32('eax', 'eax')
            a.mark(ret_zero_lbl + '_boundary_restore')
            for register in range(6, 16):
                a.movdqu_xmm_membase_disp(f'xmm{register}', 'rsp', 128 + (register - 6) * 16)
            a.add_rsp_imm32(296)
        else:
            a.add_rsp_imm8(40)
        a.pop_reg("r15")
        a.pop_reg("r14")
        a.pop_reg("r13")
        a.pop_reg("r12")
        a.pop_reg("rdi")
        a.pop_reg("rsi")
        a.pop_reg("rbp")
        a.pop_reg("rbx")
        a.ret()

        a.mark(after_lbl)

    def _emit_make_error_const(self, code: int, message: str) -> None:
        """Allocate and return an `error(code, message)` value in RAX.

        The built-in `error` struct carries additional optional fields (script,
        func, line). We auto-fill these from the current debug-loc globals so
        runtime-generated errors still point at the correct callsite.
        """
        a = self.asm

        # Message as a boxed string constant in .rdata.
        lbl = f"objstr_{len(self.rdata.labels)}"
        self.rdata.add_obj_string(lbl, str(message))

        # The message is immortal rdata, not an unrooted managed argument.
        a.mov_r64_imm64('rcx', enc_int(int(code)))
        a.lea_rdx_rip(lbl)
        a.call('fn_make_error_const')

    def _emit_concat_string_parts_one_alloc(self, parts: List[tuple[str, Any]]) -> None:
        """Emit a one-allocation concat for a small mix of string constants and tagged values.

        Supported part descriptors:
        - ``("label", <rdata string label>)``
        - ``("imm", <tagged immediate value>)``
        - ``("stack", <rsp displacement holding a tagged value>)``

        Result:
        - ``RAX`` = concatenated OBJ_STRING*
        - ``gc_tmp3`` roots the result for a following allocating path
        """
        self.ensure_gc_data()
        a = self.asm

        dyn_count = sum(1 for kind, _ in parts if kind != 'label')
        if dyn_count > 3:
            raise CompileError("internal concat helper supports at most 3 dynamic values", None)

        if not parts:
            a.lea_rax_rip('obj_empty_string')
            a.mov_rip_qword_rax('gc_tmp3')
            return

        tmp_off = self.alloc_expr_temps((len(parts) + 1) * 8)
        copied_off = tmp_off + len(parts) * 8
        lid = self.new_label_id()
        l_nonempty = f"concat_nonempty_{lid}"
        l_done = f"concat_done_{lid}"

        try:
            root_i = 0
            for i, (kind, value) in enumerate(parts):
                if kind == 'label':
                    a.lea_rax_rip(str(value))
                elif kind == 'imm':
                    a.mov_r64_imm64('rcx', int(value))
                    a.call('fn_value_to_string')
                    a.mov_rip_qword_rax(f'gc_tmp{root_i}')
                    root_i += 1
                elif kind == 'stack':
                    a.mov_r64_membase_disp('rcx', 'rsp', int(value))
                    a.call('fn_value_to_string')
                    a.mov_rip_qword_rax(f'gc_tmp{root_i}')
                    root_i += 1
                else:
                    raise CompileError(f"internal concat helper does not support part kind '{kind}'", None)

                a.mov_membase_disp_r64('rsp', tmp_off + i * 8, 'rax')

            a.xor_r32_r32('r10d', 'r10d')
            for i in range(len(parts)):
                a.mov_r64_membase_disp('r11', 'rsp', tmp_off + i * 8)
                a.mov_r32_membase_disp('eax', 'r11', 4)
                a.add_r32_r32('r10d', 'eax')

            a.cmp_r32_imm('r10d', 0)
            a.jcc('ne', l_nonempty)
            a.lea_rax_rip('obj_empty_string')
            a.mov_rip_qword_rax('gc_tmp3')
            a.jmp(l_done)

            a.mark(l_nonempty)
            a.mov_r32_r32('ecx', 'r10d')
            a.add_r32_imm('ecx', 9)
            a.call('fn_alloc')
            a.mov_r64_r64('r11', 'rax')
            a.mov_rip_qword_r11('gc_tmp3')
            a.mov_membase_disp_imm32('r11', 0, OBJ_STRING, qword=False)
            a.mov_membase_disp_r32('r11', 4, 'r10d')
            a.mov_membase_disp_imm32('rsp', copied_off, 0, qword=True)

            for i in range(len(parts)):
                a.mov_r64_membase_disp('r10', 'rsp', tmp_off + i * 8)
                a.mov_rax_rip_qword('gc_tmp3')
                a.add_rax_imm8(8)
                a.mov_r32_membase_disp('ecx', 'rsp', copied_off)
                a.add_r64_r64('rax', 'rcx')
                a.mov_r64_r64('rcx', 'rax')
                a.lea_r64_membase_disp('rdx', 'r10', 8)
                a.mov_r32_membase_disp('r8d', 'r10', 4)
                a.call('fn_copy_bytes')
                a.mov_r64_membase_disp('r10', 'rsp', tmp_off + i * 8)
                a.mov_r32_membase_disp('eax', 'r10', 4)
                a.mov_r32_membase_disp('r11d', 'rsp', copied_off)
                a.add_r32_r32('eax', 'r11d')
                a.mov_membase_disp_r32('rsp', copied_off, 'eax')

            a.mov_rax_rip_qword('gc_tmp3')
            a.mov_r64_r64('r11', 'rax')
            a.mov_r32_membase_disp('r10d', 'r11', 4)
            a.mov_r64_r64('rax', 'r11')
            a.add_r64_r64('rax', 'r10')
            a.add_rax_imm8(8)
            a.mov_membase_disp_imm8('rax', 0, 0)
            a.mov_rax_r11()

            a.mark(l_done)
            voidv = enc_void()
            a.mov_rax_imm64(voidv)
            a.mov_rip_qword_rax('gc_tmp0')
            a.mov_rip_qword_rax('gc_tmp1')
            a.mov_rip_qword_rax('gc_tmp2')
            a.mov_rax_rip_qword('gc_tmp3')
        finally:
            self.free_expr_temps((len(parts) + 1) * 8)

    def _concat_leaf_is_pure(self, expr: Any) -> bool:
        """Allow only immutable literals and ordinary stack reads in the fused path."""
        if isinstance(expr, self.ml.Str):
            return True
        if not isinstance(expr, self.ml.Var) or not self.in_function:
            return False
        binding = self.resolve_binding(getattr(expr, 'name', ''))
        return (binding is not None and binding.kind in ('local', 'param')
                and not binding.boxed and binding.capture_index is None)

    def _pgo_inline_budget(self, name: str) -> int:
        """Give hot callees more expansion room and avoid cold code growth."""
        counts = (getattr(self, 'heap_config', {}) or {}).get('pgo_calls')
        if counts is None:
            return 4096
        return 32768 if int(counts.get(name, 0)) >= 1000 else 1024

    def _emit_concat_strings(self, operands: List[Any]) -> None:
        """Fuse 3-8 pure string leaves, retaining sequential additions on a guard miss."""
        a = self.asm
        count = len(operands)
        temp_bytes = (count + 1) * 8
        base = self.alloc_expr_temps(temp_bytes)
        lid = self.new_label_id()
        slow = f'concat_three_slow_{lid}'
        done = f'concat_three_done_{lid}'
        try:
            for i, operand in enumerate(operands):
                self.emit_expr(operand)
                a.mov_rsp_disp32_rax(base + i * 8)

            a.xor_r32_r32('r10d', 'r10d')
            for i in range(count):
                a.mov_r64_membase_disp('r11', 'rsp', base + i * 8)
                a.mov_r64_r64('rax', 'r11')
                a.and_r64_imm('rax', 7)
                a.cmp_r64_imm('rax', TAG_PTR)
                a.jcc('ne', slow)
                a.mov_r32_membase_disp('eax', 'r11', 0)
                a.cmp_r32_imm('eax', OBJ_STRING)
                a.jcc('ne', slow)
                a.mov_r32_membase_disp('eax', 'r11', 4)
                a.test_r32_r32('eax', 'eax')
                a.jcc('e', slow)
                a.add_r32_r32('r10d', 'eax')
                a.cmp_r32_imm('r10d', 0x3fffffff)
                a.jcc('a', slow)

            a.mov_r32_r32('ecx', 'r10d')
            a.add_r32_imm('ecx', 9)
            a.call('fn_alloc')
            a.mov_rsp_disp32_rax(base + count * 8)
            a.mov_membase_disp_imm32('rax', 0, OBJ_STRING, qword=False)
            a.xor_r32_r32('r10d', 'r10d')
            for i in range(count):
                a.mov_r64_membase_disp('r11', 'rsp', base + i * 8)
                a.mov_r32_membase_disp('edx', 'r11', 4)
                a.add_r32_r32('r10d', 'edx')
            a.mov_r64_membase_disp('rax', 'rsp', base + count * 8)
            a.mov_membase_disp_r32('rax', 4, 'r10d')

            for i in range(count):
                a.mov_r64_membase_disp('r11', 'rsp', base + count * 8)
                a.lea_r64_membase_disp('rcx', 'r11', 8)
                for earlier in range(i):
                    a.mov_r64_membase_disp('r11', 'rsp', base + earlier * 8)
                    a.mov_r32_membase_disp('eax', 'r11', 4)
                    a.add_r64_r64('rcx', 'rax')
                a.mov_r64_membase_disp('r11', 'rsp', base + i * 8)
                a.lea_r64_membase_disp('rdx', 'r11', 8)
                a.mov_r32_membase_disp('r8d', 'r11', 4)
                a.call('fn_copy_bytes')

            a.mov_r64_membase_disp('r11', 'rsp', base + count * 8)
            a.mov_r32_membase_disp('r10d', 'r11', 4)
            a.lea_r64_membase_disp('rax', 'r11', 8)
            a.add_r64_r64('rax', 'r10')
            a.mov_membase_disp_imm8('rax', 0, 0)
            a.mov_rax_r11()
            a.jmp(done)

            a.mark(slow)
            for i in range(1, count):
                a.mov_r64_membase_disp('rcx', 'rsp', base if i == 1 else base + count * 8)
                a.mov_r64_membase_disp('rdx', 'rsp', base + i * 8)
                a.call('fn_add_string')
                self._emit_auto_errprop()
                if i < count - 1:
                    a.mov_rsp_disp32_rax(base + count * 8)
            a.mark(done)
        finally:
            self.free_expr_temps(temp_bytes)

    def _try_emit_left_string_concat_chain(self, expr: Any) -> bool:
        """Lower a left-associated string concat without recursive tree walk.

        Once the left-most operand is statically a string, every following
        ``+`` in the left spine is necessarily string concatenation. Emitting
        that spine iteratively preserves left-to-right behavior while avoiding
        deep compiler recursion and repeated dynamic add dispatch blocks.
        """
        ml = self.ml
        if not isinstance(expr, getattr(ml, 'Bin', ())) or getattr(expr, 'op', None) != '+':
            return False
        rights: List[Any] = []
        current = expr
        while isinstance(current, getattr(ml, 'Bin', ())) and getattr(current, 'op', None) == '+':
            rights.append(getattr(current, 'right', None))
            current = getattr(current, 'left', None)
        if len(rights) < 2 or self._opt_value_type_base(self._opt_expr_known_type(current)) != 'string':
            return False

        # Keep the common three-leaf case as cheap to analyze as before.
        if len(rights) == 2:
            operands = [current, rights[1], rights[0]]
            if all(self._concat_leaf_is_pure(part) for part in operands):
                self._emit_concat_strings(operands)
                return True
        elif len(rights) <= 7 and self._concat_leaf_is_pure(current):
            # Bound code growth; reject effects before assembling a new operand list.
            if all(self._concat_leaf_is_pure(part) for part in rights):
                self._emit_concat_strings([current, *reversed(rights)])
                return True

        a = self.asm
        accumulator = self.alloc_expr_temps(8)
        self.emit_expr(current)
        a.mov_rsp_disp32_rax(accumulator)
        for right in reversed(rights):
            self.emit_expr(right)
            a.mov_r64_r64('rdx', 'rax')
            a.mov_r64_membase_disp('rcx', 'rsp', accumulator)
            a.call('fn_add_string')
            self._emit_auto_errprop()
            a.mov_rsp_disp32_rax(accumulator)
        a.mov_rax_rsp_disp32(accumulator)
        self.free_expr_temps(8)
        return True


    def _emit_auto_errprop(self) -> None:
        """If RAX is an `error(...)` and we're not inside try(), propagate it."""
        a = self.asm
        if int(getattr(self, '_errprop_suppression', 0) or 0) != 0:
            return
    
        lidp = self.new_label_id()
        l_noerr = f"errprop_noerr_{lidp}"
        l_cold = f"errprop_cold_{lidp}"
        sync_cleanup_depth = int(getattr(self, '_errprop_sync_depth', 0) or 0)
    
        # Check: TAG_PTR + OBJ_STRUCT + struct_id == ERROR_STRUCT_ID
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", l_noerr)
        a.mov_r32_membase_disp("r10d", "rax", 0)
        a.cmp_r32_imm("r10d", OBJ_STRUCT)
        a.jcc("ne", l_noerr)
        a.mov_r32_membase_disp("r10d", "rax", 4)
        a.cmp_r32_imm("r10d", ERROR_STRUCT_ID)
        a.jcc("ne", l_noerr)
        if getattr(self, '_library_init_ret_label', None) and not self.in_function:
            for _ in range(sync_cleanup_depth):
                a.call('fn_sync_leave')
            a.jmp(self._library_init_ret_label)
            a.mark(l_noerr)
            return
        if sync_cleanup_depth > 0:
            # Synchronized assignments hold the recursive process monitor while
            # their RHS is evaluated. Any propagated error must unwind those
            # acquisitions before returning from the current function.
            for _ in range(sync_cleanup_depth):
                a.call('fn_sync_leave')
            if bool(getattr(self, 'in_function', False)) and getattr(self, 'func_ret_label', None):
                a.jmp(self.func_ret_label)
            else:
                a.mov_r64_r64("rcx", "rax")
                a.call('fn_unhandled_error_exit')
        elif hasattr(self, 'defer_cold_block') and self.defer_cold_block(
            l_cold,
            lambda: (
                a.jmp(self.func_ret_label)
                if bool(getattr(self, 'in_function', False)) and getattr(self, 'func_ret_label', None)
                else (a.mov_r64_r64("rcx", "rax"), a.call('fn_unhandled_error_exit'))
            ),
        ):
            a.jmp(l_cold)
        else:
            if bool(getattr(self, 'in_function', False)) and getattr(self, 'func_ret_label', None):
                a.jmp(self.func_ret_label)
            else:
                a.mov_r64_r64("rcx", "rax")
                a.call('fn_unhandled_error_exit')

        a.mark(l_noerr)
    
    
    def _extern_dll_base(self, dll: str) -> str:
        # Must match compiler._dll_base() used for IAT label generation.
        identity = str(dll) if self.is_elf_target else str(dll).strip().lower()
        return extern_library_label_token(identity)

    def _extern_iat_label(self, dll: str, symbol: str, signature=None) -> str:
        if self.target == "macos-arm64" and signature is not None:
            from ..darwin_abi import iat_label
            return iat_label(dll, symbol, signature)
        # Disambiguated label, e.g. iat_kernel32_ExitProcess
        return f"iat_{self._extern_dll_base(dll)}_{symbol}"

    def _abi_ty_to_str(self, abi_ty: Any) -> str:
        """Best-effort normalize extern ABI type declarations to a string.

        Frontend versions may store ABI types either as strings ("u32", "wstr", ...)
        or as small dicts (e.g. {"name": "path", "ty": "wstr"}). This helper
        extracts the actual type token so codegen can stay compatible.
        """
        if abi_ty is None:
            return ""

        if isinstance(abi_ty, str):
            return abi_ty

        # Common frontend shape: dict with one of these keys pointing to the type token.
        if isinstance(abi_ty, dict):
            # direct keys
            for k in ("abi_ty", "abi", "ty", "type", "ret", "name"):
                v = abi_ty.get(k)
                if isinstance(v, str) and v.strip():
                    # Heuristic: if key is "name" but looks like a type token, accept it.
                    return v
            # nested: walk values
            seen = set()
            stack = list(abi_ty.values())
            while stack:
                v = stack.pop()
                if id(v) in seen:
                    continue
                seen.add(id(v))
                if isinstance(v, str) and v.strip():
                    return v
                if isinstance(v, dict):
                    stack.extend(v.values())
                if isinstance(v, (list, tuple)):
                    stack.extend(list(v))
            return ""

        return str(abi_ty)

    def _emit_extern_arg_to_native(self, abi_ty: Any, fail_label: str, pos: Any, *,
                                   wstr_roots: Optional[tuple[int, int]] = None) -> None:
        """Convert MiniLang value in RAX to native Win64-ABI representation in RAX.

        On type mismatch, jumps to `fail_label`.
        """
        a = self.asm
        raw_t = self._abi_ty_to_str(abi_ty).strip()
        t = raw_t.lower()
        if raw_t in (getattr(self, 'extern_structs', {}) or {}):
            # Explicit struct out arguments use a caller-provided native pointer;
            # omitted struct outs are lowered to compiler-owned stack storage.
            t = 'ptr'

        # r10 = tag (low 3 bits)
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm8("r10", 7)

        # --- integers ---
        if t in ("int", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8"):
            a.cmp_r64_imm8("r10", TAG_INT)
            a.jne(fail_label)
            a.sar_r64_imm8("rax", 3)
            if t in ('i8', 'u8', 'i16', 'u16', 'i32', 'u32'):
                shift = 64 - int(t[1:])
                a.shl_rax_imm8(shift)
                (a.sar_r64_imm8 if t[0] == 'i' else a.shr_r64_imm8)('rax', shift)
            return

        # --- bool ---
        if t == "bool":
            lid = self.new_label_id()
            lbl_bool = f"L_extarg_bool_bool_{lid}"
            lbl_done = f"L_extarg_bool_done_{lid}"
            a.cmp_r64_imm8("r10", TAG_BOOL)
            a.je(lbl_bool)
            a.cmp_r64_imm8("r10", TAG_INT)
            a.jne(fail_label)
            a.sar_r64_imm8("rax", 3)
            a.jmp(lbl_done)
            a.mark(lbl_bool)
            a.shr_r64_imm8("rax", 3)
            a.mark(lbl_done)
            return

        # --- ptr/pointer (accept int, ptr-obj, void->NULL) ---
        if t in ("ptr", "pointer"):
            lid = self.new_label_id()
            lbl_int = f"L_extarg_ptr_int_{lid}"
            lbl_ptr = f"L_extarg_ptr_ptr_{lid}"
            lbl_void = f"L_extarg_ptr_void_{lid}"
            lbl_ok = f"L_extarg_ptr_ok_{lid}"

            a.cmp_r64_imm8("r10", TAG_INT)
            a.je(lbl_int)
            a.cmp_r64_imm8("r10", TAG_PTR)
            a.je(lbl_ptr)
            a.cmp_r64_imm8("r10", TAG_VOID)
            a.je(lbl_void)
            a.jmp(fail_label)

            a.mark(lbl_int)
            a.sar_r64_imm8("rax", 3)
            a.jmp(lbl_ok)

            a.mark(lbl_ptr)
            if self.target == 'macos-arm64':
                a.test_r64_r64('rax', 'rax')
                a.jcc('e', lbl_ok)
                a.mov_r32_membase_disp('r10d', 'rax', 0)
                a.cmp_r32_imm('r10d', OBJ_NATIVE_PTR)
                a.jcc('ne', lbl_ok)
                a.mov_r64_membase_disp('rax', 'rax', 8)
            # Other managed objects retain the historical raw-object address.
            a.jmp(lbl_ok)

            a.mark(lbl_void)
            a.xor_eax_eax()
            a.jmp(lbl_ok)

            a.mark(lbl_ok)
            return

        # --- bytes/buffer: TAG_PTR OBJ_BYTES -> native u8* (payload); void->NULL ---
        if t in ("bytes", "buffer", "bytebuffer"):
            lid = self.new_label_id()
            lbl_ptr = f"L_extarg_bytes_ptr_{lid}"
            lbl_void = f"L_extarg_bytes_void_{lid}"
            lbl_ok = f"L_extarg_bytes_ok_{lid}"

            a.cmp_r64_imm8("r10", TAG_PTR)
            a.je(lbl_ptr)
            a.cmp_r64_imm8("r10", TAG_VOID)
            a.je(lbl_void)
            a.jmp(fail_label)

            a.mark(lbl_void)
            a.xor_eax_eax()
            a.jmp(lbl_ok)

            a.mark(lbl_ptr)
            a.mov_r32_membase_disp("edx", "rax", 0)
            a.cmp_r32_imm("edx", OBJ_BYTES)
            a.jne(fail_label)
            a.lea_r64_membase_disp("rax", "rax", 8)
            a.jmp(lbl_ok)

            a.mark(lbl_ok)
            return

        # --- cstr: TAG_PTR OBJ_STRING -> native char* (payload); void->NULL ---
        if t in ("cstr", "cstring"):
            lid = self.new_label_id()
            lbl_ptr = f"L_extarg_cstr_ptr_{lid}"
            lbl_void = f"L_extarg_cstr_void_{lid}"
            lbl_ok = f"L_extarg_cstr_ok_{lid}"

            a.cmp_r64_imm8("r10", TAG_PTR)
            a.je(lbl_ptr)
            a.cmp_r64_imm8("r10", TAG_VOID)
            a.je(lbl_void)
            a.jmp(fail_label)

            a.mark(lbl_void)
            a.xor_eax_eax()
            a.jmp(lbl_ok)

            a.mark(lbl_ptr)
            a.mov_r32_membase_disp("edx", "rax", 0)
            a.cmp_r32_imm("edx", OBJ_STRING)
            a.jne(fail_label)
            a.lea_r64_membase_disp("rax", "rax", 8)  # payload (UTF-8, NUL-terminated)
            a.jmp(lbl_ok)

            a.mark(lbl_ok)
            return

        # --- wstr: TAG_PTR OBJ_STRING -> native wchar_t* (UTF-16 in temp buffer); void->NULL ---
        if t in ("wstr", "wstring"):
            assert wstr_roots is not None
            source_off, buffer_off = wstr_roots
            lid = self.new_label_id()
            lbl_ptr = f"L_extarg_wstr_ptr_{lid}"
            lbl_void = f"L_extarg_wstr_void_{lid}"
            lbl_ok = f"L_extarg_wstr_ok_{lid}"

            a.cmp_r64_imm8("r10", TAG_PTR)
            a.je(lbl_ptr)
            a.cmp_r64_imm8("r10", TAG_VOID)
            a.je(lbl_void)
            a.jmp(fail_label)

            a.mark(lbl_void)
            a.xor_eax_eax()
            a.jmp(lbl_ok)

            a.mark(lbl_ptr)
            a.mov_r32_membase_disp("edx", "rax", 0)
            a.cmp_r32_imm("edx", OBJ_STRING)
            a.jne(fail_label)

            # UTF-16 needs at most one unit per UTF-8 byte, plus the NUL.
            # Leave space for the managed bytes header in the 32-bit size.
            a.mov_r32_membase_disp("ecx", "rax", 4)
            a.cmp_r32_imm("ecx", 0x7FFFFFFA)
            a.jcc("a", fail_label)
            a.inc_r32("ecx")
            a.shl_r64_imm8("rcx", 1)
            a.xor_r32_r32("edx", "edx")
            a.call("fn_bytes_alloc")
            a.mov_membase_disp_r64("rsp", buffer_off, "rax")

            # The input and destination remain rooted through the native call.
            a.lea_r64_membase_disp("r10", "rax", 8)
            a.mov_r32_membase_disp("r11d", "rax", 4)
            a.shr_r64_imm8("r11", 1)
            a.mov_rcx_imm32(65001)
            a.xor_r32_r32("edx", "edx")
            a.mov_r64_membase_disp("r8", "rsp", source_off)
            a.add_r64_imm("r8", 8)
            a.mov_r32_imm32("r9d", 0xFFFFFFFF)
            # Reserve shadow space and both stack arguments independently.
            a.sub_rsp_imm8(0x30)
            a.mov_membase_disp_r64("rsp", 0x20, "r10")
            a.mov_membase_disp_r64("rsp", 0x28, "r11")
            a.call_rip_qword("iat_MultiByteToWideChar")
            a.add_rsp_imm8(0x30)
            a.test_r32_r32("eax", "eax")
            a.je(fail_label)
            a.mov_r64_membase_disp("rax", "rsp", buffer_off)
            a.add_rax_imm8(8)

            a.mark(lbl_ok)
            return

        raise CompileError(f"Unsupported extern ABI type '{self._abi_ty_to_str(abi_ty) or str(abi_ty)}'", pos)

    def _emit_extern_pointer_register(self, reg: str) -> None:
        """Unbox a previously validated ptr argument without clobbering ABI args.

        Direct calls keep the original tagged pointer rooted while subsequent
        arguments execute. Unboxing only at the final marshal avoids losing
        high pointer bits in the old raw-pointer -> i61 temporary conversion.
        """
        a = self.asm
        lid = self.new_label_id()
        integer, done = f'ptr_reg_int_{lid}', f'ptr_reg_done_{lid}'
        a.mov_r64_r64('r10', reg)
        a.and_r64_imm8('r10', 7)
        a.cmp_r64_imm8('r10', TAG_INT)
        a.jcc('e', integer)
        a.cmp_r64_imm8('r10', TAG_VOID)
        nonvoid = f'ptr_reg_nonvoid_{lid}'
        a.jcc('ne', nonvoid)
        a.mov_r64_imm64(reg, 0)
        a.jmp(done)
        a.mark(nonvoid)
        a.test_r64_r64(reg, reg)
        a.jcc('e', done)
        a.mov_r32_membase_disp('r10d', reg, 0)
        a.cmp_r32_imm('r10d', OBJ_NATIVE_PTR)
        a.jcc('ne', done)
        a.mov_r64_membase_disp(reg, reg, 8)
        a.jmp(done)
        a.mark(integer)
        a.sar_r64_imm8(reg, 3)
        a.mark(done)

    def _emit_native_pointer_value(self, fail: str) -> None:
        """Decode an opaque pointer/int/void for raw native pointer access."""
        a = self.asm
        lid = self.new_label_id()
        integer, done, null = (f'ptr_value_{part}_{lid}' for part in ('int', 'done', 'null'))
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm8('r10', 7)
        a.cmp_r64_imm8('r10', TAG_INT)
        a.jcc('e', integer)
        a.cmp_r64_imm8('r10', TAG_VOID)
        a.jcc('e', null)
        a.cmp_r64_imm8('r10', TAG_PTR)
        a.jcc('ne', fail)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', fail)
        a.mov_r32_membase_disp('r10d', 'rax', 0)
        a.cmp_r32_imm('r10d', OBJ_NATIVE_PTR)
        a.jcc('ne', fail)
        a.mov_r64_membase_disp('rax', 'rax', 8)
        a.jmp(done)
        a.mark(integer)
        a.sar_r64_imm8('rax', 3)
        a.jmp(done)
        a.mark(null)
        a.mov_r64_imm64('rax', 0)
        a.mark(done)

    def _emit_extern_ret_from_native(self, ret_ty: Any, pos: Any) -> None:
        """Convert a stable-native-ABI return value into a tagged MiniLang value."""
        a = self.asm
        t = self._abi_ty_to_str(ret_ty).strip().lower()

        if t in ("void", "none", ""):
            a.mov_rax_imm64(enc_void())
            return

        if t in ("double", "f32"):
            self.emit_force_xmm0_to_float_value()
            return

        if t == "bool":
            # rax = 0/!=0  => TAG_BOOL
            a.test_r64_r64("rax", "rax")
            a.setcc_al("ne")
            a.movzx_r32_r8("eax", "al")
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_BOOL)
            return

        if t in ('i8', 'u8', 'i16', 'u16', 'i32', 'u32'):
            shift = 64 - int(t[1:])
            a.shl_rax_imm8(shift)
            (a.sar_r64_imm8 if t[0] == 'i' else a.shr_r64_imm8)('rax', shift)
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            return

        if t in ('ptr', 'pointer') and self.target == 'macos-arm64':
            a.call('fn_box_native_pointer')
            return

        if t in ("int", "i64", "u64", "ptr", "pointer"):
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            return

        if t in ("cstr", "cstring"):
            # native char* (UTF-8, NUL-terminated) -> OBJ_STRING*
            self.ensure_gc_data()

            lid = self.new_label_id()
            l_null = f"L_extret_cstr_null_{lid}"
            l_after = f"L_extret_cstr_after_{lid}"

            # gc_tmp0 = src (TAG_INT encoded pointer)
            # gc_tmp1 = len (TAG_INT)
            # gc_tmp2 = result (TAG_PTR)
            a.mov_r64_r64("r10", "rax")
            a.shl_r64_imm8("r10", 3)
            a.or_r64_imm8("r10", TAG_INT)
            a.mov_r64_r64("r11", "r10")
            a.mov_rip_qword_r11("gc_tmp0")

            a.test_r64_r64("rax", "rax")
            a.je(l_null)

            # r10 = src (native)
            a.mov_rax_rip_qword("gc_tmp0")
            a.mov_r64_r64("r10", "rax")
            a.sar_r64_imm8("r10", 3)

            a.mov_r64_r64("rcx", "r10")
            a.call("fn_strlen")
            a.mov_r32_r32("r9d", "edx")
            a.mov_r64_r64("r11", "r9")
            a.shl_r64_imm8("r11", 3)
            a.or_r64_imm8("r11", TAG_INT)
            a.mov_rip_qword_r11("gc_tmp1")

            # alloc size = 9 + len
            a.mov_r32_r32("ecx", "r9d")
            a.add_r32_imm("ecx", 9)
            a.call("fn_alloc")

            a.mov_r11_rax()
            a.mov_rip_qword_r11("gc_tmp2")

            # header: type + len
            a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
            a.mov_rax_rip_qword("gc_tmp1")
            a.mov_r64_r64("r9", "rax")
            a.sar_r64_imm8("r9", 3)
            a.mov_r32_r32("r9d", "r9d")
            a.mov_membase_disp_r32("r11", 4, "r9d")

            # reload src -> r10
            a.mov_rax_rip_qword("gc_tmp0")
            a.mov_r64_r64("r10", "rax")
            a.sar_r64_imm8("r10", 3)

            a.lea_r64_membase_disp("rcx", "r11", 8)
            a.mov_r64_r64("rdx", "r10")
            a.mov_r32_r32("r8d", "r9d")
            a.call("fn_copy_bytes")
            a.mov_rax_rip_qword("gc_tmp2")
            a.mov_r64_r64("r11", "rax")

            # ensure NUL at [base+8+len]
            # fn_copy_bytes may clobber volatile r9 (notably in ELF builds).
            # The string header is authoritative after allocation/copy.
            a.mov_r32_membase_disp("r9d", "r11", 4)
            a.mov_r64_r64("rax", "r11")
            a.add_r64_r64("rax", "r9")
            a.add_rax_imm8(8)
            a.mov_membase_disp_imm8("rax", 0, 0)

            a.mov_rax_r11()
            a.jmp(l_after)

            a.mark(l_null)
            a.mov_rax_imm64(enc_void())

            a.mark(l_after)
            # clear temp roots
            a.mov_r64_r64("r10", "rax")
            a.mov_rax_imm64(enc_void())
            a.mov_rip_qword_rax("gc_tmp0")
            a.mov_rip_qword_rax("gc_tmp1")
            a.mov_rip_qword_rax("gc_tmp2")
            a.mov_r64_r64("rax", "r10")
            return

        if t in ("wstr", "wstring"):
            # native wchar_t* (UTF-16, NUL-terminated) -> OBJ_STRING* (UTF-8)
            self.ensure_gc_data()

            lid = self.new_label_id()
            l_null = f"L_extret_wstr_null_{lid}"
            l_fail = f"L_extret_wstr_fail_{lid}"
            l_after = f"L_extret_wstr_after_{lid}"

            # gc_tmp0 = src (TAG_INT pointer)
            # gc_tmp1 = out_len (TAG_INT)
            # gc_tmp2 = result (TAG_PTR)
            a.mov_r64_r64("r10", "rax")
            a.shl_r64_imm8("r10", 3)
            a.or_r64_imm8("r10", TAG_INT)
            a.mov_r64_r64("r11", "r10")
            a.mov_rip_qword_r11("gc_tmp0")

            a.test_r64_r64("rax", "rax")
            a.je(l_null)

            # WideCharToMultiByte(CP_UTF8,0,src,-1,NULL,0,NULL,NULL)
            a.mov_rcx_imm32(65001)
            a.xor_r32_r32("edx", "edx")
            a.mov_rax_rip_qword("gc_tmp0")
            a.mov_r64_r64("r8", "rax")
            a.sar_r64_imm8("r8", 3)
            a.mov_r32_imm32("r9d", 0xFFFFFFFF)
            a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
            a.mov_membase_disp_imm32("rsp", 0x28, 0, qword=True)
            a.mov_membase_disp_imm32("rsp", 0x30, 0, qword=True)
            a.mov_membase_disp_imm32("rsp", 0x38, 0, qword=True)
            a.call_rip_qword("iat_WideCharToMultiByte")

            a.cmp_rax_imm8(0)
            a.je(l_fail)

            # out_len(bytes) = bytes_with_nul - 1
            a.dec_r32("eax")
            a.mov_r64_r64("r11", "rax")
            a.shl_r64_imm8("r11", 3)
            a.or_r64_imm8("r11", TAG_INT)
            a.mov_rip_qword_r11("gc_tmp1")

            # alloc size = 9 + out_len
            a.mov_r32_r32("ecx", "eax")
            a.add_r32_imm("ecx", 9)
            a.call("fn_alloc")

            a.mov_r11_rax()
            a.mov_rip_qword_r11("gc_tmp2")

            a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)
            a.mov_rax_rip_qword("gc_tmp1")
            a.mov_r64_r64("r10", "rax")
            a.sar_r64_imm8("r10", 3)
            a.mov_r32_r32("r10d", "r10d")
            a.mov_membase_disp_r32("r11", 4, "r10d")

            # WideCharToMultiByte(CP_UTF8,0,src,-1,dst,out_len+1,NULL,NULL)
            a.mov_rcx_imm32(65001)
            a.xor_r32_r32("edx", "edx")
            a.mov_rax_rip_qword("gc_tmp0")
            a.mov_r64_r64("r8", "rax")
            a.sar_r64_imm8("r8", 3)
            a.mov_r32_imm32("r9d", 0xFFFFFFFF)

            # dst = base+8
            a.mov_rax_rip_qword("gc_tmp2")
            a.mov_r64_r64("r11", "rax")
            a.lea_r64_membase_disp("rax", "r11", 8)
            a.mov_membase_disp_r64("rsp", 0x20, "rax")

            # cbMultiByte = out_len + 1
            a.mov_rax_rip_qword("gc_tmp1")
            a.sar_r64_imm8("rax", 3)
            a.inc_r32("eax")
            a.mov_membase_disp_r64("rsp", 0x28, "rax")

            a.mov_membase_disp_imm32("rsp", 0x30, 0, qword=True)
            a.mov_membase_disp_imm32("rsp", 0x38, 0, qword=True)
            a.call_rip_qword("iat_WideCharToMultiByte")

            a.cmp_rax_imm8(0)
            a.je(l_fail)

            # ensure NUL at [base+8+out_len]
            a.mov_rax_rip_qword("gc_tmp2")
            a.mov_r64_r64("r11", "rax")
            a.mov_rax_rip_qword("gc_tmp1")
            a.mov_r64_r64("r10", "rax")
            a.sar_r64_imm8("r10", 3)
            a.mov_r64_r64("rax", "r11")
            a.add_r64_r64("rax", "r10")
            a.add_rax_imm8(8)
            a.mov_membase_disp_imm8("rax", 0, 0)

            a.mov_rax_r11()
            a.jmp(l_after)

            a.mark(l_fail)
            self._emit_make_error_const(ERR_EXTERN_RET_WSTR_CONVERSION,
                                        "Extern return conversion failed: wstr (WideCharToMultiByte returned 0)", )
            a.jmp(l_after)

            a.mark(l_null)
            a.mov_rax_imm64(enc_void())

            a.mark(l_after)
            # clear temp roots
            a.mov_r64_r64("r10", "rax")
            a.mov_rax_imm64(enc_void())
            a.mov_rip_qword_rax("gc_tmp0")
            a.mov_rip_qword_rax("gc_tmp1")
            a.mov_rip_qword_rax("gc_tmp2")
            a.mov_r64_r64("rax", "r10")
            return

        raise CompileError(f"Unsupported extern return type '{self._abi_ty_to_str(ret_ty) or str(ret_ty)}'", pos)

    def _emit_extern_out_from_stack(self, abi_ty: Any, stack_off: int, pos: Any) -> None:
        """Load one implicit out value from native stack storage into RAX."""
        a = self.asm
        ty_raw = self._abi_ty_to_str(abi_ty).strip()
        ty = ty_raw.lower()
        ext = (getattr(self, 'extern_structs', {}) or {}).get(ty_raw)
        if ext is None:
            # Qualified names are case-sensitive, scalar ABI names are not.
            ext = (getattr(self, 'extern_structs', {}) or {}).get(str(abi_ty))

        if isinstance(ext, dict):
            names = list(ext.get('fields', []) or ext.get('names', []) or ext.get('field_names', []) or [])
            types = list(ext.get('types', []) or ext.get('field_types', []) or [])
            offsets = list(ext.get('offsets', []) or [])
            sid = int((getattr(self, 'struct_id', {}) or {}).get(ty_raw, 0) or 0)
            if sid == 0 or len(names) != len(types) or len(names) != len(offsets):
                raise CompileError(f"Invalid extern struct layout for '{ty_raw}'", pos)
            base_off = self.alloc_expr_temps(8)
            a.mov_rcx_imm32(8 + len(names) * 8)
            a.call('fn_alloc')
            a.mov_rsp_disp32_rax(base_off)
            a.mov_r11_rax()
            a.mov_membase_disp_imm32('r11', 0, OBJ_STRUCT, qword=False)
            native_semantics.type_store(self, 'r11', 4, 'struct', sid)
            for i in range(len(names)):
                a.mov_membase_disp_imm32('r11', 8 + i * 8, 3, qword=True)
            for i, (fty, foff) in enumerate(zip(types, offsets)):
                self._emit_extern_out_from_stack(fty, int(stack_off) + int(foff), pos)
                a.mov_r64_membase_disp('r11', 'rsp', base_off)
                a.mov_membase_disp_r64('r11', 8 + i * 8, 'rax')
            a.mov_rax_rsp_disp32(base_off)
            self.free_expr_temps(8)
            return

        if ty == 'f32':
            a.movss_xmm_membase_disp('xmm0', 'rsp', int(stack_off))
            a.cvtss2sd_xmm_xmm('xmm0', 'xmm0')
            self.emit_force_xmm0_to_float_value()
            return
        if ty in ('double', 'f64'):
            a.movsd_xmm_membase_disp('xmm0', 'rsp', int(stack_off))
            self.emit_force_xmm0_to_float_value()
            return
        if self.target == 'macos-arm64' and ty in ('i8', 'u8', 'i16', 'u16', 'i32', 'u32', 'bool'):
            width = 1 if ty in ('i8', 'u8', 'bool') else 2 if ty in ('i16', 'u16') else 4
            a.native.ldr(0, 4, int(stack_off), width)
        elif ty in ('i8', 'u8', 'i16', 'u16', 'i32', 'u32', 'bool'):
            a.mov_r32_membase_disp('eax', 'rsp', int(stack_off))
        else:
            a.mov_rax_rsp_disp32(int(stack_off))
        if ty in ('bytes', 'buffer', 'bytebuffer'):
            ty = 'ptr'
        self._emit_extern_ret_from_native(ty, pos)

    def _emit_extern_call(self, e: Any, callee_name: str) -> None:
        """Emit a direct call to an `extern function` through its native import slot."""
        threaded_native = bool(getattr(self, 'native_threads_possible', True))
        if threaded_native:
            self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
        sig = self.extern_sigs.get(callee_name)
        if not sig:
            raise CompileError(f"Unknown extern function '{callee_name}'", getattr(e, "pos", None))

        if self.target == 'macos-arm64':
            from ..darwin_aggregate import has_aggregate, emit_direct_call
            if has_aggregate(self, sig):
                emit_direct_call(self, e, callee_name)
                return

        params = list(sig.get("params", []))
        ret_ty = sig.get("ret_ty", "void")
        dll = sig.get("dll", "")
        symbol = sig.get("symbol", callee_name)

        if len(e.args) > len(params):
            raise CompileError(
                f"Extern call arity mismatch: {callee_name} expects {len(params)} args, got {len(e.args)}", e.pos, )

        given = len(e.args)
        omitted = list(range(given, len(params)))
        if any(not (isinstance(params[i], dict) and bool(params[i].get('out', False))) for i in omitted):
            raise CompileError(
                f"Extern call arity mismatch: {callee_name} expects {len(params)} args, got {given}", e.pos, )

        a = self.asm
        fail_label = f"L_extern_fail_{self.new_label_id()}"
        cleanup_label = f"L_extern_cleanup_{self.new_label_id()}"
        done_label = f"L_extern_done_{self.new_label_id()}"

        wide_args = {
            i for i, param in enumerate(params[:given])
            if not (isinstance(param, dict) and param.get("out"))
            and self._abi_ty_to_str(param).strip().lower() in ("wstr", "wstring")
        }
        # Keep the original values and UTF-16 allocations live. Reserve private
        # native slots for wide calls so nested argument evaluation cannot reuse them.
        local_size = (given + len(wide_args) + (len(params) if wide_args else 0)) * 8
        roots_off = self.alloc_expr_temps(local_size) if local_size else 0
        wide_off = roots_off + given * 8
        native_off = wide_off + len(wide_args) * 8 if wide_args else self.call_temp_base

        out_offsets: dict[int, int] = {}
        out_sizes: dict[int, int] = {}
        out_bytes = 0
        for i in omitted:
            ty_raw = self._abi_ty_to_str(params[i]).strip()
            layout = (getattr(self, 'extern_structs', {}) or {}).get(ty_raw)
            size = int((layout or {}).get('size', 8) or 8) if isinstance(layout, dict) else 8
            align = int((layout or {}).get('align', 8) or 8) if isinstance(layout, dict) else min(size, 8)
            out_bytes = align_up(out_bytes, max(1, align))
            out_offsets[i] = out_bytes
            out_sizes[i] = max(1, size)
            out_bytes += max(8, align_up(size, 8))
        out_base = self.alloc_expr_temps(out_bytes) if out_bytes else 0
        if out_bytes:
            for zoff in range(0, out_bytes, 8):
                a.mov_membase_disp_imm32('rsp', out_base + zoff, 0, qword=True)

        for i, (arg_expr, abi_ty) in enumerate(zip(e.args, params)):
            self.emit_expr(arg_expr)  # -> RAX tagged
            source_off = roots_off + i * 8
            a.mov_membase_disp_r64("rsp", source_off, "rax")

            wstr_roots = None
            if i in wide_args:
                wstr_roots = (source_off, wide_off)
                wide_off += 8
            is_out = isinstance(abi_ty, dict) and bool(abi_ty.get('out', False))
            abi_name = self._abi_ty_to_str(abi_ty).strip().lower()

            preserve_pointer = self.target == 'macos-arm64' and (is_out or abi_name in ('ptr', 'pointer'))
            if preserve_pointer:
                self._emit_extern_arg_to_native('ptr', fail_label, e.pos)
                a.mov_r64_membase_disp('rax', 'rsp', roots_off + i * 8)
                a.mov_membase_disp_r64('rsp', native_off + i * 8, 'rax')
            elif is_out:
                # Explicit out arguments are already tagged native addresses;
                # omitted calls below synthesize the same representation.
                a.mov_membase_disp_r64("rsp", native_off + i * 8, "rax")
            elif abi_name in ("double", "f32"):
                self.emit_to_double_xmm(0, fail_label)
                a.movsd_membase_disp_xmm("rsp", native_off + i * 8, "xmm0")
            else:
                self._emit_extern_arg_to_native(abi_ty, fail_label, e.pos, wstr_roots=wstr_roots)  # RAX = native

                # Store native args GC-safe as TAG_INT on stack.
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
                a.mov_membase_disp_r64("rsp", native_off + i * 8, "rax")

        # Omitted trailing out parameters receive pointers to zeroed, thread-local
        # native storage in the current MiniLang stack frame.
        for i in omitted:
            a.lea_r64_membase_disp('rax', 'rsp', out_base + out_offsets[i])
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            a.mov_membase_disp_r64('rsp', native_off + i * 8, 'rax')

        # Native code may block indefinitely. Publish a stable stack-root chain
        # before entering it so stop-the-world GC need not wait for the OS call.
        if threaded_native:
            self.emit_gc_release_handoffs()
            a.call('fn_gc_native_enter')

        # Move first 4 args into registers (Windows x64 ABI), rest into outgoing stack args.
        # Linux extern slots point at ABI thunks that translate this stable internal layout to SysV.
        regs = ["rcx", "rdx", "r8", "r9"]
        xregs = ["xmm0", "xmm1", "xmm2", "xmm3"]
        for i in range(min(4, len(params))):
            param = params[i]
            abi_name = self._abi_ty_to_str(param).strip().lower()
            is_out = isinstance(param, dict) and bool(param.get('out', False))
            if abi_name in ("double", "f32") and not is_out:
                a.movsd_xmm_membase_disp(xregs[i], "rsp", native_off + i * 8)
            else:
                a.mov_r64_membase_disp(regs[i], "rsp", native_off + i * 8)
                if self.target == 'macos-arm64' and (is_out or abi_name in ('ptr', 'pointer')):
                    self._emit_extern_pointer_register(regs[i])
                else:
                    a.sar_r64_imm8(regs[i], 3)

        for i in range(4, len(params)):
            param = params[i]
            abi_name = self._abi_ty_to_str(param).strip().lower()
            is_out = isinstance(param, dict) and bool(param.get('out', False))
            a.mov_r64_membase_disp("rax", "rsp", native_off + i * 8)
            if self.target == 'macos-arm64' and (is_out or abi_name in ('ptr', 'pointer')):
                self._emit_extern_pointer_register('rax')
            elif abi_name not in ("double", "f32") or is_out:
                a.sar_r64_imm8("rax", 3)
            a.mov_membase_disp_r64("rsp", 0x20 + (i - 4) * 8, "rax")

        # Call through the imported function pointer.
        a.call_rip_qword(self._extern_iat_label(dll, symbol, sig))
        if self.is_elf_target:
            extern_resolved = f"L_extern_resolved_{self.new_label_id()}"
            a.jcc('ae', extern_resolved)
            if threaded_native:
                a.call('fn_gc_native_leave')
            self._emit_make_error_const(
                ERR_EXTERN_CONVERSION,
                f"Extern resolution failed: {callee_name} from {dll} symbol {symbol}",
            )
            a.jmp(cleanup_label)
            a.mark(extern_resolved)
        if threaded_native:
            a.call('fn_gc_native_leave')

        # Marshal either the native return value (legacy/full-arity call) or the
        # implicitly allocated out values. A false BOOL return is treated as a
        # failed out operation, which matches the common Win32 API convention.
        if omitted:
            out_ok = f"L_extern_out_ok_{self.new_label_id()}"
            if self._abi_ty_to_str(ret_ty).strip().lower() == 'bool':
                a.test_r64_r64('rax', 'rax')
                a.jcc('ne', out_ok)
                self._emit_make_error_const(
                    ERR_EXTERN_CONVERSION,
                    f"Extern out call failed: {callee_name} returned false",
                )
                a.jmp(cleanup_label)
                a.mark(out_ok)

            if len(omitted) == 1:
                oi = omitted[0]
                self._emit_extern_out_from_stack(params[oi], out_base + out_offsets[oi], e.pos)
            else:
                arr_root = self.alloc_expr_temps(8)
                a.mov_rcx_imm32(8 + len(omitted) * 8)
                a.call('fn_alloc')
                a.mov_rsp_disp32_rax(arr_root)
                a.mov_r11_rax()
                a.mov_membase_disp_imm32('r11', 0, OBJ_ARRAY, qword=False)
                a.mov_membase_disp_imm32('r11', 4, len(omitted), qword=False)
                for j, oi in enumerate(omitted):
                    self._emit_extern_out_from_stack(params[oi], out_base + out_offsets[oi], e.pos)
                    a.mov_r64_membase_disp('r11', 'rsp', arr_root)
                    a.mov_membase_disp_r64('r11', 8 + j * 8, 'rax')
                a.mov_rax_rsp_disp32(arr_root)
                self.free_expr_temps(8)
        else:
            self._emit_extern_ret_from_native(ret_ty, e.pos)
        a.jmp(cleanup_label)

        a.mark(fail_label)
        self._emit_make_error_const(ERR_EXTERN_CONVERSION,
                                    f"Extern call failed: {callee_name} (argument type mismatch or conversion failure)", )

        a.mark(cleanup_label)
        if out_bytes:
            self.free_expr_temps(out_bytes)
        if local_size:
            self.free_expr_temps(local_size)

        a.mark(done_label)

    # ---------- extern stub-only mode ----------

    def emit_extern_stubs(self) -> None:
        """Emit per-extern OBJ_BUILTIN stub functions.

        In stub-only mode, extern identifiers are globals that evaluate to an
        OBJ_BUILTIN object whose code_ptr points at one of these stubs.

        Calling convention (internal): arguments arrive as *tagged* MiniLang
        Values in RCX/RDX/R8/R9 and on the stack (Win64 ABI). The stub converts
        to native ABI values, calls the imported symbol via IAT, and converts
        the return value back to a tagged Value in RAX.
        """
        a = self.asm
        threaded_native = bool(getattr(self, 'native_threads_possible', True))
        if threaded_native:
            self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
        externs = getattr(self, 'extern_sigs', {}) or {}
        if not externs:
            return

        stub_labels = getattr(self, 'extern_stub_labels', {}) or {}

        for qn, sig in externs.items():
            if not isinstance(sig, dict):
                continue

            dll = sig.get('dll', '')
            sym = sig.get('symbol', None) or qn.split('.')[-1]
            params = list(sig.get('params', []) or [])
            ret_ty = sig.get('ret_ty', 'void')
            pos = sig.get('pos', None)

            nargs = len(params)
            out_args = max(0, nargs - 4)

            stub_lbl = stub_labels.get(qn)
            if not stub_lbl:
                # Fallback: sanitize qname (should not normally happen)
                safe = re.sub(r'[^A-Za-z0-9_]+', '_', str(qn)).strip('_')
                stub_lbl = f"fn_extern_{safe or 'anon'}"

            if self.target == 'macos-arm64':
                from ..darwin_aggregate import has_aggregate, emit_stubs
                if has_aggregate(self, sig):
                    emit_stubs(self, qn, sig, stub_lbl)
                    continue

            l_fail = f"lbl_extern_stub_fail_{self.new_label_id()}"
            l_done = f"lbl_extern_stub_done_{self.new_label_id()}"

            # Local layout:
            # - [rsp+0x20..] is reserved for outgoing stack args (and WinAPI helper arg slots)
            # - We store tagged args and converted native args above that.
            wide_args = {
                i for i, param in enumerate(params)
                if not (isinstance(param, dict) and param.get("out"))
                and self._abi_ty_to_str(param).strip().lower() in ("wstr", "wstring")
            }
            tag_off = align_up(0x40 + out_args * 8, 16)
            wide_off = tag_off + nargs * 8
            native_off = wide_off + len(wide_args) * 8
            root_rec_off = native_off + nargs * 8
            required = root_rec_off + (24 if wide_args else 0)
            # Ensure we have room for WinAPI helper arg slots up to [rsp+0x38].
            required = max(required, 0x40)
            # Ensure we have room for outgoing args (if many args).
            required = max(required, 0x20 + out_args * 8 + 0x20)
            frame = align_to_mod(required, 16, 8)  # keep 16B alignment for nested calls

            self.emit_runtime_alignment()
            a.mark(stub_lbl)
            if frame <= 0x7F:
                a.sub_rsp_imm8(frame)
            else:
                a.sub_rsp_imm32(frame)

            # Save incoming tagged args into locals (so conversions can freely clobber registers).
            if nargs >= 1:
                a.mov_membase_disp_r64('rsp', tag_off + 0 * 8, 'rcx')
            if nargs >= 2:
                a.mov_membase_disp_r64('rsp', tag_off + 1 * 8, 'rdx')
            if nargs >= 3:
                a.mov_membase_disp_r64('rsp', tag_off + 2 * 8, 'r8')
            if nargs >= 4:
                a.mov_membase_disp_r64('rsp', tag_off + 3 * 8, 'r9')

            # Stack args from caller are located at:
            #   [rsp + 0x28] = 5th arg
            #   [rsp + 0x30] = 6th arg
            #   [rsp + 0x38] = 7th arg
            # ...
            # because Windows x64 has a return address at [rsp] and 32 bytes of shadow space.
            for i in range(4, nargs):
                src_disp = frame + 0x28 + (i - 4) * 8
                a.mov_r64_membase_disp('rax', 'rsp', src_disp)
                a.mov_membase_disp_r64('rsp', tag_off + i * 8, 'rax')

            if wide_args:
                self.emit_gc_clear_root_slots(wide_off, native_off)
                self.emit_gc_push_root_frame(root_rec_off, tag_off, native_off)

            # Convert tagged args -> native (stored untagged in locals).
            for i, abi_ty in enumerate(params):
                source_off = tag_off + i * 8
                a.mov_r64_membase_disp('rax', 'rsp', source_off)
                wstr_roots = None
                if i in wide_args:
                    wstr_roots = (source_off, wide_off)
                    wide_off += 8
                is_out = isinstance(abi_ty, dict) and bool(abi_ty.get('out', False))
                abi_name = self._abi_ty_to_str(abi_ty).strip().lower()
                if is_out:
                    if self.target == 'macos-arm64':
                        self._emit_extern_arg_to_native('ptr', l_fail, pos)
                    else:
                        a.sar_rax_imm8(3)
                    a.mov_membase_disp_r64('rsp', native_off + i * 8, 'rax')
                elif abi_name in ('double', 'f32'):
                    self.emit_to_double_xmm(0, l_fail)
                    a.movsd_membase_disp_xmm('rsp', native_off + i * 8, 'xmm0')
                else:
                    self._emit_extern_arg_to_native(abi_ty, l_fail, pos, wstr_roots=wstr_roots)
                    a.mov_membase_disp_r64('rsp', native_off + i * 8, 'rax')

            if threaded_native:
                self.emit_gc_release_handoffs()
                a.call('fn_gc_native_enter')

            # Marshal args to the stable internal native ABI. Linux slots lead
            # through generated Win64-to-SysV thunks.
            regs = ['rcx', 'rdx', 'r8', 'r9']
            xregs = ['xmm0', 'xmm1', 'xmm2', 'xmm3']
            for i in range(min(4, nargs)):
                param = params[i]
                abi_name = self._abi_ty_to_str(param).strip().lower()
                is_out = isinstance(param, dict) and bool(param.get('out', False))
                if abi_name in ('double', 'f32') and not is_out:
                    a.movsd_xmm_membase_disp(xregs[i], 'rsp', native_off + i * 8)
                else:
                    a.mov_r64_membase_disp(regs[i], 'rsp', native_off + i * 8)

            for i in range(4, nargs):
                a.mov_r64_membase_disp('rax', 'rsp', native_off + i * 8)
                a.mov_membase_disp_r64('rsp', 0x20 + (i - 4) * 8, 'rax')

            # Call through the target's native import slot. On PE, sanity-check
            # registration so a missing import gets a useful compiler error.
            dll_n = str(dll or '').strip().lower()
            sym_s = str(sym or '').strip()
            imports = getattr(self, 'imports', {}) or {}
            if not self.is_elf_target and dll_n and sym_s:
                if dll_n not in imports or sym_s not in (imports.get(dll_n) or []):
                    raise CompileError(
                        f"Extern '{qn}' uses {dll_n}!{sym_s} but the symbol was not added to the PE import table (internal error)",
                        pos, )
            a.call_rip_qword(self._extern_iat_label(str(dll), str(sym), sig))
            if self.is_elf_target:
                extern_resolved = f"lbl_extern_stub_resolved_{self.new_label_id()}"
                a.jcc('ae', extern_resolved)
                if threaded_native:
                    a.call('fn_gc_native_leave')
                self._emit_make_error_const(
                    ERR_EXTERN_CONVERSION,
                    f"Extern resolution failed: {qn} from {dll} symbol {sym}",
                )
                a.jmp(l_done)
                a.mark(extern_resolved)
            if threaded_native:
                a.call('fn_gc_native_leave')

            # Convert return value back to a tagged MiniLang Value.
            self._emit_extern_ret_from_native(ret_ty, pos)
            a.jmp(l_done)

            # Type mismatch / conversion failure
            a.mark(l_fail)
            self._emit_make_error_const(ERR_EXTERN_CONVERSION,
                                        f"Extern call failed: {qn} (argument type mismatch or conversion failure)", )

            a.mark(l_done)
            if wide_args:
                self.emit_gc_pop_root_frame(root_rec_off)
            if frame <= 0x7F:
                a.add_rsp_imm8(frame)
            else:
                a.add_rsp_imm32(frame)
            a.ret()

    # ------------------------------------------------------------
    # Inline functions (function inline ...)
    # ------------------------------------------------------------

    def _opt_float_temporary_return(self, fn: Any) -> Any:
        """Fuse a private float temporary into a bounded inline return tree.

        The existing float-tree emitter checks actual operand tags and replays
        the ordinary Value operations whenever intermediate normalization can
        change the result. No local store is observable in this pure shape.
        """
        ml = self.ml
        params = list(getattr(fn, 'params', []) or [])
        types = list(getattr(fn, 'param_types', []) or [])
        optional = list(getattr(fn, 'param_optional', []) or [])
        body = list(getattr(fn, 'body', []) or [])
        if (bool(getattr(self, 'operator_overloads_present', False))
                or str(getattr(fn, 'return_type', '') or '') != 'float'
                or bool(getattr(fn, 'return_optional', False))
                or not params or len(body) != len(params) + 2
                or len(types) < len(params)
                or any(types[i] != 'float' or (i < len(optional) and optional[i])
                       for i in range(len(params)))):
            return None
        if any(not isinstance(body[i], ml.Assign) or body[i].name != params[i]
               or not isinstance(body[i].expr, ml.TypeGuard)
               for i in range(len(params))):
            return None
        temporary = body[len(params)]
        returned = body[-1]
        if (not isinstance(temporary, ml.Assign) or temporary.name in params
                or temporary.name in (getattr(fn, '_ml_globals_declared', set()) or set())
                or not isinstance(returned, ml.Return)
                or not isinstance(returned.expr, ml.TypeGuard)
                or returned.expr.type_name != 'float' or returned.expr.optional):
            return None

        def leaf(value, names):
            return ((isinstance(value, ml.Num) and type(value.value) is float)
                    or (isinstance(value, ml.Var) and value.name in names))

        first = temporary.expr
        second = returned.expr.expr
        if (not isinstance(first, ml.Bin) or first.op not in ('+', '-', '*')
                or not leaf(first.left, params) or not leaf(first.right, params)
                or not isinstance(second, ml.Bin) or second.op not in ('+', '-', '*')):
            return None
        temp_name = temporary.name
        left_is_temp = isinstance(second.left, ml.Var) and second.left.name == temp_name
        right_is_temp = isinstance(second.right, ml.Var) and second.right.name == temp_name
        if left_is_temp == right_is_temp:
            return None
        other = second.right if left_is_temp else second.left
        if not leaf(other, params):
            return None
        fused = ml.Bin(first if left_is_temp else other, second.op,
                       other if left_is_temp else first)
        guard = ml.TypeGuard(fused, 'float', False)
        result = ml.Return(guard)
        for source, target in ((second, fused), (returned.expr, guard), (returned, result)):
            for attr in ('_pos', '_filename'):
                if hasattr(source, attr):
                    setattr(target, attr, getattr(source, attr))
        return result

    def _emit_inline_call(self, e: Any, callee_name: str) -> None:
        """Emit a direct expansion of an inline function call (full body inlining).

        Direct calls like `f(x,y)` are expanded in-place (no call overhead).
        The callee body is emitted as statements, with `return` translated into a
        jump to a local end label that yields the call result in RAX.

        Implementation notes:
        - Arguments are evaluated left-to-right and stored in persistent stack slots.
        - The inline body is emitted inside an *isolated* scope stack so it cannot
          access or overwrite caller locals.
        - New local bindings inside the inline body allocate stack slots lazily
          in the expression-temp arena (see CodegenScope.emit_store_var_scoped).
        """

        ml = self.ml
        a = self.asm

        fn = (getattr(self, 'inline_functions', {}) or {}).get(callee_name)
        if fn is None:
            raise self.error(f"Unknown inline function '{callee_name}'", e)

        # Reject closure/capture machinery for now: those rely on a real function prologue.
        if bool(getattr(fn, "_ml_env_hop", False)):
            raise self.error(f"inline function '{callee_name}' cannot use closures/env hops", fn)
        if (getattr(fn, "_ml_env_slots", None) or []) or (getattr(fn, "_ml_captures", None) or set()):
            raise self.error(f"inline function '{callee_name}' cannot capture variables (closures not supported for inlining)",
                             fn)
        if (getattr(fn, "_ml_boxed", None) or set()):
            # Boxing is used for closures; keep this explicit until we inline env/box setup.
            raise self.error(f"inline function '{callee_name}' uses boxed variables (not supported for inlining)", fn)

        # Disallow nested function defs inside inline bodies for now.
        def _contains_nested_fn(stmts) -> bool:
            for st in stmts or []:
                if isinstance(st, ml.FunctionDef):
                    return True
                if isinstance(st, ml.If):
                    if _contains_nested_fn(getattr(st, 'then_body', None)):
                        return True
                    for _c, _b in getattr(st, 'elifs', []) or []:
                        if _contains_nested_fn(_b):
                            return True
                    if _contains_nested_fn(getattr(st, 'else_body', None)):
                        return True
                if isinstance(st, ml.While) or isinstance(st, getattr(ml, 'DoWhile', ())):
                    if _contains_nested_fn(getattr(st, 'body', None)):
                        return True
                if isinstance(st, ml.For) or isinstance(st, getattr(ml, 'ForEach', ())):
                    if _contains_nested_fn(getattr(st, 'body', None)):
                        return True
                if isinstance(st, ml.Switch):
                    for cs in getattr(st, 'cases', []) or []:
                        if _contains_nested_fn(getattr(cs, 'body', None)):
                            return True
                    if _contains_nested_fn(getattr(st, 'default_body', None)):
                        return True
            return False

        body = list(getattr(fn, 'body', []) or [])
        if _contains_nested_fn(body):
            raise self.error(f"inline function '{callee_name}' cannot contain nested function definitions", fn)

        # Recursion / mutual recursion guard.
        stk = getattr(self, '_inline_call_stack', None)
        if stk is None:
            self._inline_call_stack = []
            stk = self._inline_call_stack
        if callee_name in stk:
            chain = " -> ".join(list(stk) + [callee_name])
            raise self.error(f"inline recursion is not supported ({chain})", e)

        params = list(getattr(fn, 'params', []) or [])
        args = list(getattr(e, 'args', []) or [])
        if len(args) != len(params):
            raise self.error(f"Function {callee_name} expects {len(params)} args, got {len(args)}", e)

        # Allocate persistent param slots in the expression-temp arena.
        # We free the entire inline allocation delta at the end label.
        base_top = int(getattr(self, 'expr_temp_top', 0) or 0)
        nargs = len(params)
        param_bytes = nargs * 8
        param_base = self.alloc_expr_temps(param_bytes) if nargs else 0

        for i, arg in enumerate(args):
            self.emit_expr(arg)
            a.mov_rsp_disp32_rax(param_base + i * 8)

        if bool(getattr(self, 'call_profile', False)):
            code_name = str(getattr(fn, '_ml_codegen_name', callee_name) or callee_name)
            idx_cp = (getattr(self, '_callprof_index', {}) or {}).get(code_name)
            if idx_cp is not None:
                a.lea_r11_rip('callprof_counts')
                a.inc_membase_disp_qword('r11', int(idx_cp) * 8)

        inline_body_start = a.pos

        lid = self.new_label_id()
        l_end = f"inline_end_{lid}"

        # Save compiler/codegen state we temporarily override.
        saved_errprop = int(getattr(self, '_errprop_suppression', 0) or 0)
        saved_sync_depth = getattr(self, "_errprop_sync_depth", 0)
        saved_in_fn = bool(getattr(self, 'in_function', False))
        saved_ret = getattr(self, 'func_ret_label', None)
        saved_param_off = dict(getattr(self, 'func_param_offsets', {}) or {})
        saved_func_params = dict(getattr(self, 'func_param_offsets', {}) or {})
        saved_scope_stack = getattr(self, '_scope_stack', None)
        saved_scope_declared = getattr(self, '_scope_declared', None)

        saved_decl_site = dict(getattr(self, '_decl_site_bindings', {}) or {})
        saved_fn_locals = list(getattr(self, '_function_locals', []) or [])
        saved_fn_local_ids = set(getattr(self, '_function_local_ids', set()) or set())
        saved_func_globals = set(getattr(self, '_func_globals', set()) or set())
        saved_func_global_map = dict(getattr(self, '_func_global_map', {}) or {})

        saved_qpref = getattr(self, 'current_qname_prefix', '')
        saved_filepref = getattr(self, 'current_file_prefix', '')
        saved_ctx_file = getattr(self, '_current_fn_file', None)
        saved_ctx_qn = getattr(self, '_current_fn_qname', None)
        saved_inline_alloc = bool(getattr(self, '_inline_alloc_enabled', False))
        saved_known_value_types = dict(getattr(self, '_known_value_types', {}) or {})
        saved_known_numeric_value_types = dict(getattr(self, '_known_numeric_value_types', {}) or {})
        saved_known_int_names = set(getattr(self, '_known_int_names', set()) or set())
        saved_loop_index_fast_stack = list(getattr(self, '_loop_index_fast_stack', []) or [])

        # Inline callees own their error continuation and cold-block scope.
        # Arguments above still use the caller's try/synchronization context.
        self.push_cold_block_scope()
        try:
            self._errprop_suppression = 0
            self._errprop_sync_depth = 0
            # Isolate scope stack: globals + fresh inline root scope.
            base_globals = {}
            try:
                if saved_scope_stack and len(saved_scope_stack) > 0:
                    base_globals = dict(saved_scope_stack[0])
            except Exception:
                base_globals = {}

            if saved_scope_stack is not None:
                self._scope_stack = [base_globals, {}]
            if saved_scope_declared is not None:
                self._scope_declared = [[], []]

            # Reset per-function scope metadata so inline locals don't pollute the caller.
            self._decl_site_bindings = {}
            self._function_locals = []
            self._function_local_ids = set()
            self._func_globals = set()
            self._func_global_map = {}

            # Inline emission behaves like a function for returns + error propagation.
            self.in_function = True
            self.func_ret_label = l_end
            self._inline_alloc_enabled = True
            # Seed the isolated inline scope from the callee's non-optional
            # parameter contracts. Local flow facts belong to the native body
            # analysis and are intentionally not leaked into a caller scope.
            self._known_value_types = {}
            params_typed = list(getattr(fn, 'params', []) or [])
            declared_types = list(getattr(fn, 'param_types', []) or [])
            declared_optional = list(getattr(fn, 'param_optional', []) or [])
            aliases = {'integer': 'int', 'boolean': 'bool', 'str': 'string'}
            primitive = {'int', 'float', 'bool', 'string', 'array', 'bytes',
                         'function', 'thread', 'error', 'void'}
            for index, name in enumerate(params_typed):
                optional = bool(declared_optional[index]) if index < len(declared_optional) else False
                raw_type = declared_types[index] if index < len(declared_types) else None
                # Specialize an existing inline expansion for literal integer
                # arguments. No clones or new inlining decisions are introduced;
                # the normal byte budget and all parameter guards still apply.
                if (not raw_type and len(body) == 1 and isinstance(body[0], ml.Return)
                        and isinstance(args[index], ml.Num) and type(args[index].value) is int):
                    self._known_value_types[str(name)] = 'int'
                    continue
                if optional or not raw_type:
                    continue
                raw = str(raw_type)
                canonical = aliases.get(raw.lower(), raw.lower()) if '.' not in raw else raw
                if canonical in primitive:
                    fact = canonical
                else:
                    fact = self._operator_declared_type_fact(raw, '', fn)
                    if fact is None:
                        try:
                            fact = 'struct:' + str(self._qualify_identifier(raw, fn, kind='struct'))
                        except Exception:
                            fact = 'struct:' + raw
                self._known_value_types[str(name)] = fact
            # A guarded, pure integer temporary still has an exact integer
            # value after its initializer succeeds. Mirror the native body's
            # type-flow fact so inlining does not introduce an extra return
            # contract call when a user-defined typeof has side effects.
            if (not bool(getattr(self, 'operator_overloads_present', False))
                    and str(getattr(fn, 'return_type', '') or '') == 'int'
                    and len(params) > 0 and len(body) == len(params) + 2
                    and all(i < len(declared_types) and declared_types[i] == 'int'
                            and not (i < len(declared_optional) and declared_optional[i])
                            for i in range(len(params)))):
                temporary = body[len(params)]
                guarded = getattr(temporary, 'expr', None)
                if (isinstance(temporary, ml.Assign)
                        and temporary.name not in params
                        and isinstance(guarded, ml.TypeGuard)
                        and guarded.type_name == 'int' and not guarded.optional
                        and isinstance(guarded.expr, ml.Bin)
                        and guarded.expr.op in ('+', '-', '*')
                        and all((isinstance(leaf, ml.Num) and type(leaf.value) is int)
                                or (isinstance(leaf, ml.Var) and leaf.name in params)
                                for leaf in (guarded.expr.left, guarded.expr.right))):
                    self._known_value_types[str(temporary.name)] = 'int'
            self._known_int_names = {
                name for name, fact in self._known_value_types.items()
                if self._opt_value_type_base(fact) == 'int'
            }
            # Inline scopes retain their legacy facts. New numeric facts need
            # the whole-function proof and must not inherit caller assumptions.
            self._known_numeric_value_types = {}
            self._loop_index_fast_stack = []

            # Use the callee's qualification context for unqualified name resolution.
            try:
                if isinstance(callee_name, str) and '.' in callee_name:
                    self.current_qname_prefix = callee_name.rsplit('.', 1)[0] + '.'
                else:
                    self.current_qname_prefix = ''
                self._current_fn_qname = callee_name
                fn_file = getattr(fn, '_filename', None)
                if isinstance(fn_file, str) and fn_file:
                    self._current_fn_file = fn_file
            except Exception:
                pass

            # Bind params in the inline root scope and install fast param offsets.
            self.func_param_offsets = {}
            for i, p in enumerate(params):
                off = param_base + i * 8
                self.func_param_offsets[p] = off
                try:
                    self.bind_param(p, off, node=fn)
                except Exception:
                    # If scope stacks are not available for some reason, param offsets still work.
                    pass

            stk.append(callee_name)
            try:
                fused_return = self._opt_float_temporary_return(fn)
                if fused_return is not None:
                    for st in body[:len(params)]:
                        self.emit_stmt(st)
                    # Extended facts are runtime-guarded candidates. Seed them
                    # only after the entry contracts; a custom typeof may have
                    # accepted a non-float and the float tree must then replay
                    # the ordinary Value operations.
                    self._known_numeric_value_types = {str(p): 'float' for p in params}
                    self.emit_stmt(fused_return)
                else:
                    for st in body:
                        self.emit_stmt(st)
            finally:
                stk.pop()

            # Default fallthrough return value: void.
            a.mov_rax_imm64(enc_void())
            a.jmp(l_end)
            self.emit_deferred_cold_blocks()
            a.mark(l_end)

            emitted = max(0, int(a.pos) - int(inline_body_start))
            totals = getattr(self, '_inline_emitted_bytes', None)
            if not isinstance(totals, dict):
                totals = {}
                self._inline_emitted_bytes = totals
            totals[callee_name] = int(totals.get(callee_name, 0) or 0) + emitted

        finally:
            self.pop_cold_block_scope()
            self._errprop_suppression = saved_errprop
            self._errprop_sync_depth = saved_sync_depth
            # Restore compiler state.
            self._inline_alloc_enabled = saved_inline_alloc
            self.in_function = saved_in_fn
            self.func_ret_label = saved_ret
            self.func_param_offsets = saved_param_off
            self.current_qname_prefix = saved_qpref
            self.current_file_prefix = saved_filepref
            self._current_fn_file = saved_ctx_file
            self._current_fn_qname = saved_ctx_qn
            self._known_value_types = saved_known_value_types
            self._known_numeric_value_types = saved_known_numeric_value_types
            self._known_int_names = saved_known_int_names
            self._loop_index_fast_stack = saved_loop_index_fast_stack

            self._decl_site_bindings = saved_decl_site
            self._function_locals = saved_fn_locals
            self._function_local_ids = saved_fn_local_ids
            self._func_globals = saved_func_globals
            self._func_global_map = saved_func_global_map

            if saved_scope_stack is not None:
                self._scope_stack = saved_scope_stack
            if saved_scope_declared is not None:
                self._scope_declared = saved_scope_declared

            # Clear and release all expression-temp bytes allocated by this inline expansion.
            try:
                delta = int(getattr(self, 'expr_temp_top', 0) or 0) - base_top
                if delta > 0:
                    self.free_expr_temps(delta)
            except Exception:
                pass

    def _emit_std_math_roundlike_intrinsic(self, callee_name: str, arg: Any) -> bool:
        if callee_name not in ('std.math.floor', 'std.math.ceil', 'std.math.trunc', 'std.math.round'):
            return False

        a = self.asm
        lid = self.new_label_id()
        l_ptr = f"math_ptr_{lid}"
        l_float = f"math_float_{lid}"
        l_fail = f"math_fail_{lid}"
        l_done = f"math_done_{lid}"

        self.emit_expr(arg)

        a.mov_r64_r64("r11", "rax")
        a.mov_r64_r64("r10", "rax")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_INT)
        a.jcc('e', l_done)
        self.emit_to_double_xmm(0, l_fail)
        a.jmp(l_float)

        a.mark(l_float)
        if callee_name == 'std.math.floor':
            l_exact = f"math_floor_exact_{lid}"
            a.roundsd_xmm_xmm_imm8("xmm1", "xmm0", 1)
            a.ucomisd_xmm_xmm("xmm0", "xmm1")
            a.jcc('e', l_exact)
            a.movapd_xmm_xmm("xmm0", "xmm1")
            self.emit_normalize_xmm0_to_value()
            a.jmp(l_done)
            a.mark(l_exact)
            a.mov_r64_r64("rax", "r11")
            a.jmp(l_done)

        if callee_name == 'std.math.ceil':
            l_exact = f"math_ceil_exact_{lid}"
            a.roundsd_xmm_xmm_imm8("xmm1", "xmm0", 2)
            a.ucomisd_xmm_xmm("xmm0", "xmm1")
            a.jcc('e', l_exact)
            a.movapd_xmm_xmm("xmm0", "xmm1")
            self.emit_normalize_xmm0_to_value()
            a.jmp(l_done)
            a.mark(l_exact)
            a.mov_r64_r64("rax", "r11")
            a.jmp(l_done)

        if callee_name == 'std.math.trunc':
            a.roundsd_xmm_xmm_imm8("xmm0", "xmm0", 3)
            self.emit_normalize_xmm0_to_value()
            a.jmp(l_done)

        if callee_name == 'std.math.round':
            l_nonneg = f"math_round_nonneg_{lid}"
            a.xorpd_xmm_xmm("xmm2", "xmm2")
            a.ucomisd_xmm_xmm("xmm0", "xmm2")
            a.mov_rax_imm64(_F64_POS_HALF_BITS)
            a.movq_xmm_r64("xmm1", "rax")
            a.jcc('ae', l_nonneg)
            a.subsd_xmm_xmm("xmm0", "xmm1")
            a.roundsd_xmm_xmm_imm8("xmm0", "xmm0", 2)
            self.emit_normalize_xmm0_to_value()
            a.jmp(l_done)
            a.mark(l_nonneg)
            a.addsd_xmm_xmm("xmm0", "xmm1")
            a.roundsd_xmm_xmm_imm8("xmm0", "xmm0", 1)
            self.emit_normalize_xmm0_to_value()
            a.jmp(l_done)

        a.mark(l_fail)
        a.mov_rax_imm64(enc_void())
        a.mark(l_done)
        return True

    # Support qualified-name calls like fubar.a() and fubar.Point(...).
    # The frontend may encode these either as Var('fubar.a') or as a Member-chain
    # (Member(Var('fubar'), 'a')). We flatten Member-chains here.
    def _qname_exists(self, qn: str) -> bool:
        """Recognize callable/type declarations and compile-time enum variants."""
        if not isinstance(qn, str) or not qn:
            return False
        try:
            if qn in (getattr(self, 'user_functions', {}) or {}):
                return True
            if qn in (getattr(self, 'extern_sigs', {}) or {}):
                return True
            if qn in (getattr(self, 'struct_fields', {}) or {}):
                return True
            if qn in (getattr(self, 'enum_id', {}) or {}):
                return True
            # Both compilers recognize variants here, so type queries never
            # need a fallback that could mistake a shadowing value for a type.
            if '.' in qn:
                enum_base, enum_variant = qn.rsplit('.', 1)
                enum_base = self._apply_import_alias(enum_base)
                if (enum_base in (getattr(self, 'enum_id', {}) or {})
                        and enum_variant in (getattr(self, 'enum_variants', {}) or {}).get(enum_base, [])):
                    return True
            if hasattr(self, 'resolve_binding') and callable(getattr(self, 'resolve_binding')):
                return self.resolve_binding(qn) is not None
        except Exception:
            return False
        return False

    def _validate_modern_constructor_calls(self, program: List[Any]) -> None:
        """Consume Modern's constructor-only syntax before optimization.

        Calls use the ordinary shared qualified-name resolver. The temporary
        lexical scopes contain storage-free bindings, so validation also sees
        parameter/local/import-alias shadowing without emitting runtime code.
        Every source branch and function is visited, including unused code.
        """
        from .codegen_scope import VarBinding
        ml = self.ml

        def children(node):
            if isinstance(node, (list, tuple)):
                return node
            if not isinstance(node, (ml.Expr, ml.Stmt, ml.SwitchCase)):
                return ()
            return [value for key, value in vars(node).items() if not key.startswith('_')]

        def contains(node):
            return bool(getattr(node, '_modern_new', False)) or any(contains(child) for child in children(node))

        if not contains(program):
            return
        attrs = ('_scope_stack', '_in_function', '_func_globals', '_func_global_map',
                 '_current_fn_file', '_current_fn_qname', 'current_qname_prefix',
                 'current_file_prefix')
        saved = {name: getattr(self, name, None) for name in attrs}
        self._scope_stack = [{}]
        self._in_function = False
        self._func_globals = set()
        self._func_global_map = {}

        def bind(name, node, *, fresh=False, kind=None):
            if not fresh and self.resolve_binding_for_write(name) is not None:
                return
            if not fresh and self.in_function and name in self._func_globals:
                global_name = self._func_global_map.get(name, name)
                self._scope_stack[0][global_name] = VarBinding(
                    0, global_name, 'global', None, None, 0, decl_node=node)
                return
            kind = kind or ('local' if self.in_function else 'global')
            self._scope_stack[-1][name] = VarBinding(
                0, name, kind, None, None, len(self._scope_stack) - 1, decl_node=node)

        def expression(node):
            if getattr(node, '_modern_new', False):
                root = node.callee
                while isinstance(root, ml.Member):
                    root = root.target
                binding = self.resolve_binding(root.name) if isinstance(root, ml.Var) else None
                name = self._qname_of(node.callee)
                if (name not in self.struct_fields or
                        binding is not None and binding.kind != 'global'):
                    raise self.error("'new' requires a statically resolved struct or class type", node)
                delattr(node, '_modern_new')
            for child in children(node):
                expression(child)

        def function(fn):
            prior = {name: getattr(self, name, None) for name in attrs}
            try:
                qname = str(getattr(fn, 'name', '') or '')
                if '.' not in qname and self.current_qname_prefix:
                    qname = self.current_qname_prefix + qname
                self._current_fn_qname = qname
                self.current_qname_prefix = qname.rpartition('.')[0] + '.' if '.' in qname else ''
                self._current_fn_file = getattr(fn, '_filename', None) or self._current_fn_file
                self.current_file_prefix = self._file_prefix_map.get(self._current_fn_file, '')
                # Defaults are evaluated in declaration context, before params.
                expression(getattr(fn, 'param_defaults', []))
                self._scope_stack = self._scope_stack + [{}]
                self._in_function = True
                self._func_globals = set()
                self._func_global_map = {}
                for param in fn.params:
                    bind(param, fn, fresh=True, kind='param')
                block(fn.body)
            finally:
                for name, value in prior.items():
                    setattr(self, name, value)

        def scoped(body, variable=None, node=None):
            self._scope_stack.append({})
            try:
                if variable is not None:
                    bind(variable, node, fresh=True, kind='local')
                block(body)
            finally:
                self._scope_stack.pop()

        def block(body, namespace=None):
            for st in body:
                if not self.in_function:
                    self._current_fn_file = getattr(st, '_filename', None) or getattr(self, '_current_fn_file', self.filename)
                    self.current_file_prefix = self._file_prefix_map.get(self._current_fn_file, '')
                    self.current_qname_prefix = namespace if namespace is not None else self.current_file_prefix
                    self._current_fn_qname = (self.current_qname_prefix + '__toplevel__'
                                              if self.current_qname_prefix else None)
                if isinstance(st, ml.NamespaceDef):
                    block(st.body, self.current_qname_prefix + st.name + '.')
                elif isinstance(st, ml.FunctionDef):
                    if self.in_function:
                        bind(st.name, st)
                    function(st)
                elif isinstance(st, ml.StructDef):
                    expression(st.field_defaults)
                    # Method bodies share the hoisted FunctionDef objects' body
                    # lists and are checked with their actual qualified names.
                    for method in self.user_functions.values():
                        if method.name.startswith(st.name + '.'):
                            function(method)
                elif isinstance(st, ml.GlobalDecl):
                    self._func_globals.update(st.names)
                    for name in st.names:
                        self._func_global_map[name] = self._qualify_identifier(name, st)
                elif isinstance(st, (ml.Assign, ml.ConstDecl)):
                    expression(st.expr)
                    bind(st.name, st)
                elif isinstance(st, ml.If):
                    expression(st.cond)
                    scoped(st.then_body)
                    for cond, branch in st.elifs:
                        expression(cond)
                        scoped(branch)
                    scoped(st.else_body)
                elif isinstance(st, ml.While):
                    expression(st.cond)
                    scoped(st.body)
                elif isinstance(st, ml.DoWhile):
                    scoped(st.body)
                    expression(st.cond)
                elif isinstance(st, ml.For):
                    expression((st.start, st.end))
                    scoped(st.body, st.var, st)
                elif isinstance(st, ml.ForEach):
                    expression(st.iterable)
                    scoped(st.body, st.var, st)
                elif isinstance(st, ml.Switch):
                    expression(st.expr)
                    for case in st.cases:
                        expression((case.values, case.range_start, case.range_end))
                        scoped(case.body)
                    scoped(st.default_body)
                elif isinstance(st, ml.SynchronizedBlock):
                    expression(st.lock)
                    scoped(st.body)
                else:
                    expression(st)

        try:
            block(program)
        finally:
            for name, value in saved.items():
                setattr(self, name, value)

    def _qname_with_prefixes(self, qn: str) -> List[str]:
        """Try exact, function-namespace and source-package names in that order."""
        cands: List[str] = [qn]
        try:
            qpref = str(getattr(self, 'current_qname_prefix', '') or '')
        except Exception:
            qpref = ''
        try:
            fpref = str(getattr(self, 'current_file_prefix', '') or '')
        except Exception:
            fpref = ''
        if qpref and not qpref.endswith('.'):
            qpref += '.'
        if fpref and not fpref.endswith('.'):
            fpref += '.'
        if qpref and not qn.startswith(qpref):
            cands.append(qpref + qn)
        if fpref and not qn.startswith(fpref):
            cands.append(fpref + qn)
        return cands

    def _qname_of(self, expr: Any, call_arity: Optional[int] = None) -> Optional[str]:
        """Resolve compile-time qualified-name calls (Var or Member-chain).

        Returns a qualified name only when it can be resolved to a known
        callable/decl (function/extern/struct/const binding). This avoids
        misclassifying real runtime member calls as namespace calls when
        an identifier collides with an import alias.
        """
        ml = self.ml
        if expr is None:
            return None

        if isinstance(expr, ml.Var):
            return self._qualify_identifier(str(expr.name), expr)

        if not (hasattr(ml, 'Member') and isinstance(expr, ml.Member)):
            return None

        def _qname_parts(expr2: Any) -> Optional[List[str]]:
            if isinstance(expr2, ml.Var):
                nm2 = str(getattr(expr2, 'name', ''))
                return nm2.split('.') if '.' in nm2 else [nm2]
            if hasattr(ml, 'Member') and isinstance(expr2, ml.Member):
                tgt2 = getattr(expr2, 'target', None)
                if tgt2 is None:
                    tgt2 = getattr(expr2, 'obj', None)
                base2 = _qname_parts(tgt2)
                if base2 is None:
                    return None
                nm2 = getattr(expr2, 'name', None)
                if nm2 is None:
                    nm2 = getattr(expr2, 'field', None)
                if nm2 is None:
                    return None
                return base2 + [str(nm2)]
            return None

        parts2 = _qname_parts(expr)
        if not parts2:
            return None

        full = ".".join(parts2)
        full_m = self._apply_import_alias(full)

        # Binding/shadowing check on the left-most identifier.
        base0 = parts2[0]
        b0 = None
        if hasattr(self, 'resolve_binding') and callable(getattr(self, 'resolve_binding')):
            try:
                b0 = self.resolve_binding(base0)
            except Exception:
                b0 = None
        kind0 = getattr(b0, 'kind', None)
        base_localish = (b0 is not None) and (kind0 is not None) and (kind0 != 'global')
        if base_localish:
            return None

        # Static struct method reference: StructName.method -> hoisted static function
        struct_qn = ".".join(parts2[:-1])
        meth = parts2[-1]
        struct_qn_m = self._apply_import_alias(struct_qn)
        smap = getattr(self, 'struct_static_methods', {}) or {}
        for sq in self._qname_with_prefixes(struct_qn_m):
            md = smap.get(sq) or {}
            overload = md.get(f"__ml_overload${meth}${call_arity}") if call_arity is not None else None
            fn_qn = overload or md.get(meth)
            if fn_qn:
                return str(fn_qn)

        # If this Member-chain denotes a compile-time struct type ref (StructName.method),
        # allow it even if `StructName` is a visible *global* binding. But if it is shadowed
        # by a local/param, treat it as a runtime value.
        is_struct_type_ref = False
        try:
            for sq in self._qname_with_prefixes(struct_qn_m):
                if sq in (getattr(self, 'struct_fields', {}) or {}):
                    if not base_localish:
                        is_struct_type_ref = True
                    break
        except Exception:
            is_struct_type_ref = False

        # Import-alias base: treat as namespace unless shadowed by local/param.
        aliases0 = self._alias_map(expr)
        if base0 in aliases0 and not base_localish:
            for cand in self._qname_with_prefixes(full_m):
                if self._qname_exists(cand):
                    return cand
            return None

        # Struct type ref: only if it resolves.
        if is_struct_type_ref:
            for cand in self._qname_with_prefixes(full_m):
                if self._qname_exists(cand):
                    return cand
            return None

        # Otherwise: if base is a visible runtime binding, keep it dynamic.
        if b0 is not None:
            return None

        # Unbound base: treat as qualified only if it resolves.
        for cand in self._qname_with_prefixes(full_m):
            if self._qname_exists(cand):
                return cand

        return None

    def _type_query_qname(self, expr: Any) -> Optional[str]:
        """Resolve a type identifier without treating a shadowing value as a type."""
        if isinstance(expr, self.ml.Var):
            name = self._qualify_identifier(str(expr.name), expr)
            binding = self.resolve_binding(name)
            if binding is not None and binding.kind != 'global':
                return None
        return self._qname_of(expr)

    def _typeof_fold_arg(self, e: Any) -> Any:
        """Return the arg of a direct typeof(x) call that lowers to the generic fn_typeof path, else None."""
        ml = self.ml
        if not isinstance(e, ml.Call):
            return None
        callee = getattr(e, 'callee', None)
        if not isinstance(callee, ml.Var):
            return None
        if str(getattr(callee, 'name', '')) != 'typeof':
            return None
        args = getattr(e, 'args', None)
        if not isinstance(args, (list, tuple)) or len(args) != 1:
            return None
        # Leave invalid named builtin calls on the normal diagnostic path.
        if any(name is not None for name in (getattr(e, 'arg_names', []) or [])):
            return None
        # A declared function may normalize defaults or resolve in a namespace.
        call_name = self._qname_of(callee)
        if call_name != 'typeof' or call_name in (getattr(self, 'user_functions', {}) or {}):
            return None
        arg = args[0]
        known = self._opt_try_known_type_label(arg, detailed=False)
        if isinstance(known, str) and known:
            return None
        arg_name = self._type_query_qname(arg)
        if arg_name is not None:
            if arg_name in self.struct_fields:
                return None
            if hasattr(self, 'enum_id') and arg_name in getattr(self, 'enum_id', {}):
                return None
            if '.' in arg_name:
                parts = arg_name.split('.')
                base = self._apply_import_alias('.'.join(parts[:-1]))
                if (base in getattr(self, 'enum_id', {})
                        and parts[-1] in getattr(self, 'enum_variants', {}).get(base, [])):
                    return None
        return arg

    def _typeof_fold_literal(self, e: Any) -> str:
        """Return the primitive type name when an expression is a string literal that runtime typeof can return through tag or object-type checks."""
        ml = self.ml
        if not isinstance(e, ml.Str):
            return ''
        lit = getattr(e, 'value', None)
        if not isinstance(lit, str):
            return ''
        if lit in ('int', 'bool', 'float', 'string', 'array', 'bytes', 'function', 'thread', 'pointer', 'struct', 'enum', 'void'):
            return lit
        return ''

    def _opt_literal_expr(self, e: Any) -> bool:
        """Recognize expression trees whose leaves are primitive literals only.

        Deliberately exclude names, calls and nested TypeGuards. In particular,
        a declaration's inferred type must not prove its own initializer guard,
        and parameter contracts must run before their facts can be trusted.
        Constant evaluation below decides whether an allowed tree is valid.
        """
        ml = self.ml
        if isinstance(e, (ml.Num, ml.Bool, ml.Str)):
            return True
        if isinstance(e, ml.Unary):
            return self._opt_literal_expr(e.right)
        if isinstance(e, ml.Bin):
            return (self._opt_literal_expr(e.left)
                    and self._opt_literal_expr(e.right))
        return False

    def _opt_literal_guard_is_redundant(self, e: Any) -> bool:
        """Prove a primitive guard independently of all flow/type assumptions."""
        if not self._opt_literal_expr(e.expr):
            return False
        try:
            value = self._opt_try_const_value(e.expr)
        except Exception:
            return False
        value_type = {bool: 'bool', int: 'int', float: 'float', str: 'string'}.get(type(value), '')
        raw_type = str(getattr(e, 'type_name', '') or '')
        aliases = {'integer': 'int', 'boolean': 'bool', 'str': 'string'}
        canonical = aliases.get(raw_type.lower(), raw_type.lower()) if '.' not in raw_type else raw_type
        if not value_type or canonical != value_type:
            return False
        if getattr(e, 'binding_write', 0):
            return True
        # Match the existing guard's direct typeof/tag-check resolution. A user
        # declaration of typeof can have effects or return a different label.
        probe_arg = self.ml.DeferredCapture(0)
        probe = self.ml.Call(self.ml.Var('typeof'), [probe_arg])
        return self._typeof_fold_arg(probe) is probe_arg

    def _opt_proven_int_bin_guard_is_redundant(self, guard: Any) -> bool:
        """Prove a pure integer result from checked parameters or locals.

        Parameter-entry guards are bare variables, so this cannot remove them.
        Only pure builtin integer arithmetic is accepted; a user-defined
        typeof or operator must still run at the declared assignment.
        """
        ml = self.ml
        if (not self.in_function or bool(getattr(guard, 'optional', False))
                or str(getattr(guard, 'type_name', '') or '') != 'int'
                or bool(getattr(self, 'operator_overloads_present', False))):
            return False
        expr = getattr(guard, 'expr', None)
        if not isinstance(expr, ml.Bin) or expr.op not in ('+', '-', '*'):
            return False
        params = getattr(self, 'func_param_offsets', {}) or {}
        for leaf in (expr.left, expr.right):
            if isinstance(leaf, ml.Num) and type(leaf.value) is int:
                continue
            if not isinstance(leaf, ml.Var):
                return False
            binding = self.resolve_binding(leaf.name)
            if binding is None:
                return False
            parameter = binding.kind == 'param' and leaf.name in params
            if (not parameter and (binding.kind != 'local' or not guard.binding_write)
                    or self._opt_value_type_base(self._opt_expr_known_type(leaf, not parameter)) != 'int'):
                return False
        probe_arg = ml.DeferredCapture(0)
        probe = ml.Call(ml.Var('typeof'), [probe_arg])
        return self._typeof_fold_arg(probe) is probe_arg

    def _opt_fixed_binding_copy_is_redundant(self, guard: Any) -> bool:
        """Reuse the checked declaration of an already visible local."""
        if not guard.binding_write or not isinstance(guard.expr, self.ml.Var):
            return False
        expected = self.ml._binding_type_key(guard.type_name)
        if (expected not in ('int', 'float', 'bool', 'string', 'array', 'bytes', 'function', 'thread')
                and not self.ml.typed_array_code(expected)):
            return False
        binding = self.resolve_binding(guard.expr.name)
        if binding is None or binding.kind != 'local' or binding.boxed:
            return False
        decl = binding.decl_node
        return (self.ml._declares_binding_type(decl)
                and (not decl.declared_optional or guard.optional)
                and self.ml._binding_type_key(decl.declared_type) == expected)

    def _proved_contract_type(self, value: Any, follow_call: bool = True) -> str:
        """Prove a concrete type without evaluating a source expression."""
        ml = self.ml
        if isinstance(value, ml.Num):
            return 'int' if type(value.value) is int else 'float'
        if isinstance(value, ml.Bool):
            return 'bool'
        if isinstance(value, ml.Str):
            return 'string'
        if isinstance(value, ml.VoidLit):
            return 'void'
        if isinstance(value, ml.ArrayLit):
            return 'array'
        if isinstance(value, ml.TypeGuard) and value.binding_write == 3:
            return value.type_name
        if isinstance(value, ml.Var):
            binding = self.resolve_binding(value.name)
            decl = binding.decl_node if binding and binding.kind == 'local' and not binding.boxed else None
            if ml._declares_binding_type(decl) and not decl.declared_optional:
                return ml._binding_type_key(decl.declared_type)
        if follow_call and isinstance(value, ml.Call):
            name = self._opt_static_user_fn(value.callee)
            return self._proved_direct_leaf_type(self.user_functions.get(name))
        return ''

    def _proved_direct_leaf_type(self, fn: Any) -> str:
        """Summarize the successful return of a literal leaf function."""
        if getattr(fn, '_ml_native_key', None):
            return ''
        ml = self.ml
        if not fn or not fn.body or not isinstance(fn.body[-1], ml.Return):
            return ''
        # Parameter guards can abort, but branches and calls can change the result.
        if not all(isinstance(st, ml.Assign) and st.name in fn.params
                   and isinstance(st.expr, ml.TypeGuard) for st in fn.body[:-1]):
            return ''
        result = fn.body[-1].expr
        if isinstance(result, ml.TypeGuard) and result.binding_write != 3:
            result = result.expr
        if isinstance(result, (ml.Num, ml.Bool, ml.Str, ml.VoidLit, ml.ArrayLit)):
            return self._proved_contract_type(result, False)
        return ''

    def _strict_contract_check(self, value: Any, expected: str, optional: bool,
                               description: str, node: Any) -> None:
        if not self.heap_config.get('strict_types'):
            return
        ml = self.ml
        expected_key = ml._binding_type_key(expected)
        actual = self._proved_contract_type(value)
        primitives = ('int', 'float', 'bool', 'string', 'array', 'bytes', 'void')
        if not ((actual in primitives or ml.typed_array_code(actual))
                and (expected_key in primitives or ml.typed_array_code(expected_key))):
            return
        if (actual == expected_key or (actual == 'void' and optional)
                or (expected_key == 'array' and ml.typed_array_code(actual))):
            return
        suffix = '?' if optional else ''
        raise self.error(f"{description} expects {expected}{suffix}, got {actual}", node)

    def _strict_check_call(self, call: Any, fn: Any, args: list, implicit: int) -> None:
        if not self.heap_config.get('strict_types'):
            return
        for index, value in enumerate(args, start=implicit):
            if index < len(fn.param_types) and fn.param_types[index]:
                optional = index < len(fn.param_optional) and fn.param_optional[index]
                self._strict_contract_check(
                    value, fn.param_types[index], optional,
                    f"Argument '{fn.params[index]}' of {fn.name}", call)

    def _typed_store_plan(self, stmt: Any) -> tuple[bool, bool]:
        """Return whether to check the element and whether the store is immediate-only."""
        if not self.ml.has_typed_arrays():
            return False, False
        typ = self._proved_contract_type(stmt.target, False)
        if not self.ml.typed_array_code(typ):
            return True, False
        element = typ[6:-1]
        optional = element.endswith('?')
        element = element.rstrip('?')
        self._strict_contract_check(stmt.expr, element, optional, "Array element", stmt)
        actual = self._proved_contract_type(stmt.expr, False)
        proven = actual == element or (optional and actual == 'void')
        return not proven, proven and element in ('int', 'bool')

    @staticmethod
    def _typed_array_header(code: int) -> int:
        # Immediate-only element contracts never need reference scanning.
        kind = OBJ_ARRAY_IMM if code & 127 in (1, 3) else OBJ_ARRAY
        return kind | (code << 8)

    def _emit_packed_i32_access(self, args: list, store: bool) -> None:
        """Access a signed cell only after checking its complete byte range."""
        a = self.asm
        lid = self.new_label_id()
        bad_type = f"packed_i32_type_{lid}"
        bad_index = f"packed_i32_index_{lid}"
        bad_value = f"packed_i32_value_{lid}"
        done = f"packed_i32_done_{lid}"
        size = len(args) * 8
        base = self.alloc_expr_temps(size)
        for i, arg in enumerate(args):
            self.emit_expr(arg)
            a.mov_rsp_disp32_rax(base + i * 8)

        # Reload the rooted buffer after all argument expressions have run.
        a.mov_r64_membase_disp("r11", "rsp", base)
        a.test_r64_r64("r11", "r11")
        a.jcc("e", bad_type)
        a.mov_r64_r64("r10", "r11")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_PTR)
        a.jcc("ne", bad_type)
        a.mov_r32_membase_disp("edx", "r11", 0)
        a.cmp_r32_imm("edx", OBJ_BYTES)
        a.jcc("ne", bad_type)
        a.mov_r64_membase_disp("rcx", "rsp", base + 8)
        a.mov_r64_r64("r10", "rcx")
        a.and_r64_imm("r10", 7)
        a.cmp_r64_imm("r10", TAG_INT)
        a.jcc("ne", bad_type)
        if store:
            a.mov_r64_membase_disp("r8", "rsp", base + 16)
            a.mov_r64_r64("r10", "r8")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_INT)
            a.jcc("ne", bad_type)
        a.sar_r64_imm8("rcx", 3)
        a.mov_r32_membase_disp("edx", "r11", 4)
        a.shr_r64_imm8("rdx", 2)
        a.test_r64_r64("rcx", "rcx")
        nonnegative = f"packed_i32_nonnegative_{lid}"
        a.jcc("ge", nonnegative)
        a.add_r64_r64("rcx", "rdx")
        a.mark(nonnegative)
        # An unsigned comparison rejects both a still-negative index and
        # any index at or beyond the count, with no 32-bit truncation.
        a.cmp_r64_r64("rcx", "rdx")
        a.jcc("ae", bad_index)
        if store:
            a.sar_r64_imm8("r8", 3)
            a.cmp_r64_imm("r8", -2147483648)
            a.jcc("l", bad_value)
            a.cmp_r64_imm("r8", 2147483647)
            a.jcc("g", bad_value)
            a.mov_mem_bis_r32("r11", "rcx", 4, 8, "r8d")
            a.mov_rax_imm64(enc_void())
        else:
            a.mov_r32_mem_bis("eax", "r11", "rcx", 4, 8)
            # Sign-extend the dword and shift it into tagged-int position.
            a.shl_rax_imm8(32)
            a.sar_rax_imm8(29)
            a.or_rax_imm8(TAG_INT)
        a.jmp(done)
        a.mark(bad_type)
        self._emit_make_error_const(ERR_TYPE_GUARD, "Int32Array access requires bytes and integer arguments")
        self._emit_auto_errprop()
        a.jmp(done)
        a.mark(bad_index)
        self._emit_make_error_const(ERR_INDEX_OOB, "Int32Array index out of bounds")
        self._emit_auto_errprop()
        if store:
            a.jmp(done)
            a.mark(bad_value)
            self._emit_make_error_const(ERR_TYPE_GUARD, "Int32Array element requires a signed 32-bit integer")
            self._emit_auto_errprop()
        a.mark(done)
        self.free_expr_temps(size)

    def _emit_typed_array_test(self, value: Any, code: int, negated: bool = False) -> None:
        """Test the invariant element contract stored in the object's header."""
        a = self.asm
        lid = self.new_label_id()
        miss, done = f"typed_array_miss_{lid}", f"typed_array_test_done_{lid}"
        self.emit_expr(value)
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', miss)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', miss)
        a.mov_r32_membase_disp('r10d', 'rax', 0)
        a.cmp_r32_imm('r10d', self._typed_array_header(code))
        a.jcc('ne', miss)
        a.mov_rax_imm64(enc_bool(not negated))
        a.jmp(done)
        a.mark(miss)
        a.mov_rax_imm64(enc_bool(negated))
        a.mark(done)

    def _emit_typed_array_copy(self, value: Any, code: int, typ: str) -> None:
        """Copy a source array into an independently checked typed array."""
        a = self.asm
        lid = self.new_label_id()
        bad, valid = f"typed_copy_bad_{lid}", f"typed_copy_ok_{lid}"
        loop, finish, done = (f"typed_copy_{name}_{lid}" for name in ('loop', 'finish', 'done'))
        self.emit_expr(value)
        source = self.alloc_expr_temps(8)
        a.mov_rsp_disp32_rax(source)
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_PTR)
        a.jcc('ne', bad)
        a.test_r64_r64('rax', 'rax')
        a.jcc('e', bad)
        a.movzx_r32_membase_disp('edx', 'rax', 0)
        a.cmp_r32_imm('edx', OBJ_ARRAY)
        a.jcc('e', valid)
        a.cmp_r32_imm('edx', OBJ_ARRAY_IMM)
        a.jcc('ne', bad)
        a.mark(valid)
        a.mov_r32_membase_disp('ecx', 'rax', 4)
        a.shl_r64_imm8('rcx', 3)
        a.add_r64_imm('rcx', 8)
        a.call('fn_alloc')
        a.mov_r64_r64('r12', 'rax')
        a.mov_r64_membase_disp('r11', 'rsp', source)
        header = self._typed_array_header(code)
        a.mov_membase_disp_imm32('r12', 0, header, qword=False)
        a.mov_r32_membase_disp('edx', 'r11', 4)
        a.mov_membase_disp_r32('r12', 4, 'edx')
        a.xor_r32_r32('ecx', 'ecx')
        a.mark(loop)
        a.mov_r32_membase_disp('edx', 'r11', 4)
        a.cmp_r32_r32('ecx', 'edx')
        a.jcc('ge', finish)
        a.mov_r64_mem_bis('r10', 'r11', 'rcx', 8, 8)
        a.mov_r32_imm32('edx', header)
        a.call('fn_typed_array_element')
        a.test_r32_r32('eax', 'eax')
        a.jcc('e', bad)
        a.mov_mem_bis_r64('r12', 'rcx', 8, 8, 'r10')
        a.inc_r32('ecx')
        a.jmp(loop)
        a.mark(finish)
        a.mov_r64_r64('rax', 'r12')
        a.jmp(done)
        a.mark(bad)
        self._emit_make_error_const(ERR_TYPE_GUARD, f"Cannot construct {typ} from the supplied value")
        a.mark(done)
        self.free_expr_temps(8)
        self._emit_auto_errprop()

    def _emit_indirect_struct_guards(self, arity: int, base: int, failure: str, node: Any) -> None:
        """Validate the arguments of a first-class struct constructor."""
        contracts = self._indirect_struct_contracts.get(arity)
        if not contracts:
            return
        a, ml = self.asm, self.ml
        lid = self.new_label_id()
        done = f"icall_field_guards_done_{lid}"
        a.mov_r32_membase_disp('r10d', 'r11', 8)
        for sid, _ in contracts:
            if any(layout.get('binary') and self.struct_id.get(name) == sid
                   for name, layout in (getattr(self, 'extern_structs', {}) or {}).items()):
                continue
            native_semantics.type_cmp(self, 'r10d', 'struct', sid)
            a.jcc('e', f"icall_field_guards_{lid}_{sid}")
        a.jmp(done)
        for sid, entries in contracts:
            if any(layout.get('binary') and self.struct_id.get(name) == sid
                   for name, layout in (getattr(self, 'extern_structs', {}) or {}).items()):
                continue
            a.mark(f"icall_field_guards_{lid}_{sid}")
            for index, typ, optional in entries:
                value = ml.DeferredCapture(base + (index + 1) * 8)
                self._emit_type_guard(ml._copy_source_pos(
                    ml.TypeGuard(value, typ, optional, 2), node), failure)
            a.jmp(done)
        a.mark(done)

    def _emit_type_guard(self, e: Any, failure: str = '') -> None:
        """Emit a type contract, optionally skipping a pending store on mismatch."""
        ml, a = self.ml, self.asm
        array_code = ml.typed_array_code(e.type_name)
        if e.binding_write == 3:
            self._emit_typed_array_copy(e.expr, array_code, e.type_name)
            return
        if (not failure and array_code and isinstance(e.expr, ml.TypeGuard) and e.expr.binding_write == 3
                and e.expr.type_name == e.type_name and not getattr(self, '_errprop_suppression', 0)):
            self.emit_expr(e.expr)
            return
        self._strict_contract_check(e.expr, e.type_name, e.optional, "Type contract", e)
        literal_call = (e.binding_write in (1, 2)
                        and isinstance(e.expr, ml.Call)
                        and not getattr(self, '_errprop_suppression', 0)
                        and ml._binding_type_key(e.type_name) in ('int', 'float', 'bool', 'string')
                        and self._proved_contract_type(e.expr) == ml._binding_type_key(e.type_name))
        if (literal_call or self._opt_literal_guard_is_redundant(e)
                or self._opt_fixed_binding_copy_is_redundant(e)
                or self._opt_proven_int_bin_guard_is_redundant(e)):
            # Ordinary emission keeps exact numeric normalization. The
            # proof excludes effects, allocation and error results, so
            # this guard needs no temp root or error continuation.
            self.emit_expr(e.expr)
            return
        lid = self.new_label_id()
        l_valid = f"type_guard_valid_{lid}"
        l_done = f"type_guard_done_{lid}"
        off = self.alloc_expr_temps(8)
        self.emit_expr(e.expr)
        a.mov_rsp_disp32_rax(off)
        if bool(getattr(e, 'optional', False)):
            a.cmp_rax_imm8(enc_void())
            a.jcc('e', l_valid)

        raw_type = str(getattr(e, 'type_name', '') or '')
        aliases = {'integer': 'int', 'boolean': 'bool', 'str': 'string'}
        canonical = aliases.get(raw_type.lower(), raw_type.lower()) if '.' not in raw_type else raw_type
        loaded = ml.DeferredCapture(off) if hasattr(ml, 'DeferredCapture') else e.expr
        primitives = {'int', 'float', 'bool', 'string', 'array', 'bytes', 'function', 'struct',
                      'enum', 'error', 'thread', 'void', 'unknown'}
        if array_code:
            self._emit_typed_array_test(loaded, array_code)
        elif canonical == '__ml_native_number' and self.heap_config.get('library_mode'):
            numeric_done = f'library_numeric_guard_{lid}'
            self._emit_typeof_literal_check(loaded, 'int')
            a.cmp_rax_imm8(enc_bool(True))
            a.jcc('e', numeric_done)
            self._emit_typeof_literal_check(loaded, 'float')
            a.mark(numeric_done)
        elif e.binding_write and canonical in primitives:
            if canonical in ('error', 'unknown'):
                self.emit_expr(loaded)
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_typeof')
                a.lea_rdx_rip('obj_type_' + canonical)
                a.cmp_r64_r64('rax', 'rdx')
                a.setcc_al('e')
                a.movzx_eax_al()
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_BOOL)
            else:
                self._emit_typeof_literal_check(loaded, canonical)
        elif canonical in primitives:
            check = ml.Bin(ml.Call(ml.Var('typeof'), [loaded]), '==', ml.Str(canonical))
            if self._qname_of(check.left.callee) != 'typeof':
                # This check is inserted by the compiler. A namespace may
                # shadow explicit typeof calls without capturing the guard.
                check = DeclaredDefault(check, '', '')
            self.emit_expr(check)
        else:
            check = ml.IsType(loaded, raw_type, False)
            self.emit_expr(check)
        a.cmp_rax_imm8(enc_bool(True))
        a.jcc('e', l_valid)
        self._emit_make_error_const(ERR_TYPE_GUARD, f"Expected value of type {raw_type}{'?' if bool(getattr(e, 'optional', False)) else ''}")
        stores_error = bool(e.binding_write and canonical == 'error')
        if failure:
            a.mov_membase_disp_imm32('rsp', off, enc_void(), qword=True)
            a.jmp(failure)
        elif stores_error:
            # An explicitly caught Error is a valid payload here. Only
            # the guard's mismatch propagates automatically.
            self._emit_auto_errprop()
        a.jmp(l_done)
        a.mark(l_valid)
        a.mov_rax_rsp_disp32(off)
        a.mark(l_done)
        self.free_expr_temps(8)
        # Type contracts are ordinary MiniLang error boundaries. Propagate
        # a failed guard unless the expression is explicitly wrapped in try().
        if not stores_error and not failure:
            self._emit_auto_errprop()
        return

    def _emit_typeof_literal_check(self, arg: Any, lit: str) -> None:
        """Emit a direct `typeof(<arg>) == "<lit>"` check: value tag and, for pointer types, object-type checks replace the fn_typeof call and the generic equality cascade."""
        a = self.asm
        eid = self.new_label_id()
        l_false = f"tolf_false_{eid}"
        l_true = f"tolf_true_{eid}"
        l_done = f"tolf_done_{eid}"

        self.emit_expr(arg)
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)

        if lit in ('int', 'bool', 'void', 'enum'):
            tag = TAG_INT
            if lit == 'bool':
                tag = TAG_BOOL
            elif lit == 'void':
                tag = TAG_VOID
            elif lit == 'enum':
                tag = TAG_ENUM
            a.cmp_r64_imm('r10', tag)
            a.setcc_al('e')
            a.movzx_eax_al()
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_BOOL)
            return

        if lit == 'float':
            a.cmp_r64_imm('r10', TAG_FLOAT)
            a.jcc('e', l_true)
            a.cmp_r64_imm('r10', TAG_PTR)
            a.jcc('ne', l_false)
            a.mov_r32_membase_disp('edx', 'rax', 0)
            a.cmp_r32_imm('edx', OBJ_FLOAT)
            a.jcc('e', l_true)
        else:
            a.cmp_r64_imm('r10', TAG_PTR)
            a.jcc('ne', l_false)
            a.movzx_r32_membase_disp('edx', 'rax', 0)
            if lit == 'string':
                a.cmp_r32_imm('edx', OBJ_STRING)
                a.setcc_al('e')
                a.movzx_eax_al()
                a.jmp(l_done)
            elif lit == 'bytes':
                a.cmp_r32_imm('edx', OBJ_BYTES)
                a.setcc_al('e')
                a.movzx_eax_al()
                a.jmp(l_done)
            elif lit == 'pointer':
                a.cmp_r32_imm('edx', OBJ_NATIVE_PTR)
                a.setcc_al('e')
                a.movzx_eax_al()
                a.jmp(l_done)
            elif lit == 'thread':
                a.cmp_r32_imm('edx', OBJ_THREAD)
                a.setcc_al('e')
                a.movzx_eax_al()
                a.jmp(l_done)
            elif lit == 'array':
                a.cmp_r32_imm('edx', OBJ_ARRAY_IMM)
                a.jcc('e', l_true)
                a.cmp_r32_imm('edx', OBJ_ARRAY)
                a.setcc_al('e')
                a.movzx_eax_al()
                a.jmp(l_done)
            elif lit == 'function':
                a.cmp_r32_imm('edx', OBJ_FUNCTION)
                a.jcc('e', l_true)
                a.cmp_r32_imm('edx', OBJ_CLOSURE)
                a.jcc('e', l_true)
                a.cmp_r32_imm('edx', OBJ_BUILTIN)
                a.setcc_al('e')
                a.movzx_eax_al()
                a.jmp(l_done)
            else:
                a.cmp_r32_imm('edx', OBJ_STRUCTTYPE)
                a.jcc('e', l_true)
                a.cmp_r32_imm('edx', OBJ_STRUCT)
                a.jcc('ne', l_false)
                a.mov_r32_membase_disp('edx', 'rax', 4)
                a.cmp_r32_imm('edx', ERROR_STRUCT_ID)
                a.setcc_al('ne')
                a.movzx_eax_al()
                a.jmp(l_done)

        a.mark(l_false)
        a.xor_r32_r32('eax', 'eax')
        if lit in ('float', 'array', 'function', 'struct'):
            a.jmp(l_done)
            a.mark(l_true)
            a.xor_r32_r32('eax', 'eax')
            a.inc_r32('eax')
        a.mark(l_done)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_BOOL)

    def _binary_field_layout(self, name: str, field: str):
        layout = (getattr(self, 'extern_structs', {}) or {}).get(name)
        if not layout or not layout.get('binary') or field not in layout['fields']:
            return None
        index = layout['fields'].index(field)
        return str(layout['types'][index]).lower(), 8 + int(layout['offsets'][index])

    def _emit_binary_zero_payload(self, base: str, size: int) -> None:
        # fn_alloc may reuse a dirty block. Clear fields and padding before
        # any store so raw pointers and snapshots never expose old heap bytes.
        for offset in range(0, (int(size) + 7) & ~7, 8):
            self.asm.mov_membase_disp_imm32(base, 8 + offset, 0, qword=True)

    def _emit_binary_field_load(self, typ: str, base: str, disp: int) -> None:
        a = self.asm
        if typ in ('bytes', 'string', 'array') or typ.startswith('array<'):
            a.mov_r64_membase_disp('rax', base, disp)
            return
        if typ == 'f32':
            a.movss_xmm_membase_disp('xmm0', base, disp)
            a.cvtss2sd_xmm_xmm('xmm0', 'xmm0')
            self.emit_force_xmm0_to_float_value()
            return
        if typ == 'f64':
            a.movsd_xmm_membase_disp('xmm0', base, disp)
            self.emit_force_xmm0_to_float_value()
            return
        bits = int(typ[1:])
        if bits == 8:
            a.mov_r8_membase_disp('al', base, disp)
            a.movzx_eax_al()
        elif bits == 16:
            a.mov_r16_membase_disp('eax', base, disp)
            a.and_r64_imm('rax', 0xffff)
        elif bits == 32:
            a.mov_r32_membase_disp('eax', base, disp)
        else:
            a.mov_r64_membase_disp('rax', base, disp)
        if typ[0] == 'i' and bits < 64:
            a.shl_rax_imm8(64 - bits)
            a.sar_rax_imm8(64 - bits)
        a.shl_rax_imm8(3)
        a.or_rax_imm8(TAG_INT)

    def _emit_binary_field_store(self, typ: str, base: str, disp: int,
                                 failure: str = '') -> None:
        """Store tagged RAX in a fixed-width field. Caller checks the value type."""
        a = self.asm
        if typ in ('bytes', 'string', 'array') or typ.startswith('array<'):
            fail = f'binary_ref_fail_{self.new_label_id()}'
            done = f'binary_ref_done_{self.new_label_id()}'
            a.mov_r64_r64('r10', 'rax')
            a.and_r64_imm('r10', 7)
            a.cmp_r64_imm('r10', TAG_PTR)
            a.jcc('ne', fail)
            a.test_r64_r64('rax', 'rax')
            a.jcc('e', fail)
            a.mov_r32_membase_disp('r10d', 'rax', 0)
            array_code = self.ml.typed_array_code(typ)
            if not array_code:
                a.and_r64_imm('r10', 255)
            kinds = ((OBJ_BYTES,) if typ == 'bytes' else
                     (OBJ_STRING,) if typ == 'string' else
                     (OBJ_ARRAY, OBJ_ARRAY_IMM) if typ == 'array' else
                     (self._typed_array_header(array_code),))
            good = f'binary_ref_good_{self.new_label_id()}'
            for kind in kinds:
                a.cmp_r32_imm('r10d', kind)
                a.jcc('e', good)
            a.jmp(fail)
            a.mark(good)
            a.mov_membase_disp_r64(base, disp, 'rax')
            a.jmp(done)
            a.mark(fail)
            self._emit_make_error_const(ERR_EXTERN_CONVERSION, f'Binary field requires {typ}')
            if failure:
                a.jmp(failure)
            else:
                self._emit_auto_errprop()
            a.mark(done)
            return
        if typ in ('f32', 'f64'):
            fail = f'binary_float_fail_{self.new_label_id()}'
            done = f'binary_float_done_{self.new_label_id()}'
            self.emit_to_double_xmm(0, fail)
            if typ == 'f32':
                a.cvtsd2ss_xmm_xmm('xmm0', 'xmm0')
                a.movss_membase_disp_xmm(base, disp, 'xmm0')
            else:
                a.movsd_membase_disp_xmm(base, disp, 'xmm0')
            a.jmp(done)
            a.mark(fail)
            self._emit_make_error_const(ERR_EXTERN_CONVERSION, 'Binary field requires a number')
            if failure:
                a.jmp(failure)
            else:
                self._emit_auto_errprop()
            a.mark(done)
            return
        bits = int(typ[1:])
        fail = f'binary_int_fail_{self.new_label_id()}'
        done = f'binary_int_done_{self.new_label_id()}'
        a.mov_r64_r64('r10', 'rax')
        a.and_r64_imm('r10', 7)
        a.cmp_r64_imm('r10', TAG_INT)
        a.jcc('ne', fail)
        a.sar_rax_imm8(3)
        if bits < 64:
            if typ[0] == 'u':
                a.cmp_r64_imm('rax', 0)
                a.jcc('l', fail)
                a.mov_r64_r64('r10', 'rax')
                a.shr_r64_imm8('r10', bits)
                a.cmp_r64_imm('r10', 0)
                a.jcc('ne', fail)
            else:
                a.mov_r64_r64('r10', 'rax')
                a.shl_r64_imm8('r10', 64 - bits)
                a.sar_r64_imm8('r10', 64 - bits)
                a.cmp_r64_r64('r10', 'rax')
                a.jcc('ne', fail)
        elif typ[0] == 'u':
            a.cmp_r64_imm('rax', 0)
            a.jcc('l', fail)
        if bits == 8:
            a.mov_membase_disp_r8(base, disp, 'al')
        elif bits == 16:
            a.mov_membase_disp_r16(base, disp, 'eax')
        elif bits == 32:
            a.mov_membase_disp_r32(base, disp, 'eax')
        else:
            a.mov_membase_disp_r64(base, disp, 'rax')
        a.jmp(done)
        a.mark(fail)
        self._emit_make_error_const(ERR_EXTERN_CONVERSION, f'Value does not fit binary {typ} field')
        if failure:
            a.jmp(failure)
        else:
            self._emit_auto_errprop()
        a.mark(done)

    def emit_expr(self, e: Any, *, allow_float_box_elision: bool = True,
                  allow_float_tree_elision: bool = True,
                  skip_thread_method: bool = False) -> None:
        """Emit code so that RAX contains the Value."""
        ml = self.ml
        a = self.asm

        if isinstance(e, DeclaredDefault):
            self._emit_declared_default(e)
            return

        if hasattr(ml, 'AsmExpr') and isinstance(e, ml.AsmExpr):
            if self.target == 'macos-arm64':
                raise self.error('macos-arm64 cannot execute an asm x64 block; select a portable TARGET_ARCH branch', e)
            from .codegen_inline_asm import emit_inline_asm
            emit_inline_asm(self, e)
            return

        # New high-level operators deliberately reuse the existing Value ABI;
        # no runtime object kinds or GC paths are needed.
        if hasattr(ml, 'Coalesce') and isinstance(e, ml.Coalesce):
            lid = self.new_label_id()
            l_done = f"coalesce_done_{lid}"
            self.emit_expr(e.left)
            a.cmp_rax_imm8(enc_void())
            a.jcc('ne', l_done)
            self.emit_expr(e.right)
            a.mark(l_done)
            return

        if (hasattr(ml, 'SafeMember') and isinstance(e, ml.Call)
                and isinstance(getattr(e, 'callee', None), ml.SafeMember)):
            safe = e.callee
            lid = self.new_label_id()
            l_void = f"safe_call_void_{lid}"
            l_done = f"safe_call_done_{lid}"
            off = self.alloc_expr_temps(8)
            self.emit_expr(safe.target)
            a.mov_rsp_disp32_rax(off)
            a.cmp_rax_imm8(enc_void())
            a.jcc('e', l_void)
            target = ml.DeferredCapture(off) if hasattr(ml, 'DeferredCapture') else safe.target
            nested = ml.Call(ml.Member(target, safe.name), list(getattr(e, 'args', []) or []),
                             list(getattr(e, 'arg_names', []) or []))
            for attr in ('_pos', '_filename'):
                if hasattr(e, attr):
                    setattr(nested, attr, getattr(e, attr))
            self.emit_expr(nested)
            a.jmp(l_done)
            a.mark(l_void)
            a.mov_rax_imm64(enc_void())
            a.mark(l_done)
            self.free_expr_temps(8)
            return

        if hasattr(ml, 'SafeMember') and isinstance(e, ml.SafeMember):
            lid = self.new_label_id()
            l_void = f"safe_member_void_{lid}"
            l_done = f"safe_member_done_{lid}"
            off = self.alloc_expr_temps(8)
            self.emit_expr(e.target)
            a.mov_rsp_disp32_rax(off)
            a.cmp_rax_imm8(enc_void())
            a.jcc('e', l_void)
            target = ml.DeferredCapture(off) if hasattr(ml, 'DeferredCapture') else e.target
            member = ml.Member(target, e.name)
            for attr in ('_pos', '_filename'):
                if hasattr(e, attr):
                    setattr(member, attr, getattr(e, attr))
            self.emit_expr(member)
            a.jmp(l_done)
            a.mark(l_void)
            a.mov_rax_imm64(enc_void())
            a.mark(l_done)
            self.free_expr_temps(8)
            return

        if hasattr(ml, 'TypeGuard') and isinstance(e, ml.TypeGuard):
            self._emit_type_guard(e)
            return

        # Internal operand used by the defer epilogue.  It deliberately bypasses
        # name lookup: the value was captured in a GC-visible function-frame slot
        # when the defer statement was reached.
        if hasattr(ml, 'DeferredCapture') and isinstance(e, ml.DeferredCapture):
            a.mov_rax_rsp_disp32(int(getattr(e, 'offset', 0) or 0))
            return

        # Step 4: constant folding (safe subset).
        try:
            cv = self._opt_try_const_value(e)
        except Exception:
            cv = self._OPT_NO
        if cv is not self._OPT_NO:
            try:
                self._opt_emit_const_value(cv)
                return
            except Exception:
                # Fall back to normal emission if something about this constant is unsupported.
                pass

        if isinstance(e, ml.Num):
            if isinstance(e.value, int):
                a.mov_rax_imm64(enc_int(e.value))
            else:
                enc = try_enc_float_immediate(float(e.value))
                if isinstance(enc, int):
                    a.mov_rax_imm64(enc)
                else:
                    # boxed float literal fallback in .rdata
                    lbl = f"flt_{len(self.rdata.labels)}"
                    self.rdata.add_obj_float(lbl, float(e.value))
                    a.lea_rax_rip(lbl)
            return

        if isinstance(e, ml.Bool):
            a.mov_rax_imm64(enc_bool(e.value))
            return

        if hasattr(ml, 'VoidLit') and isinstance(e, ml.VoidLit):
            a.mov_rax_imm64(enc_void())
            return

        # `is` named type checks (struct/enum)
        if hasattr(ml, 'IsType') and isinstance(e, ml.IsType):
            ty_raw = str(getattr(e, 'type_name', '') or '')
            neg = bool(getattr(e, 'negated', False))
            if self.heap_config.get('library_mode') and ty_raw in ('int', 'float', '__ml_native_number'):
                off = self.alloc_expr_temps(8)
                self.emit_expr(e.expr)
                a.mov_rsp_disp32_rax(off)
                loaded = ml.DeferredCapture(off)
                if ty_raw == '__ml_native_number':
                    done = f'library_is_number_{self.new_label_id()}'
                    self._emit_typeof_literal_check(loaded, 'int')
                    a.cmp_rax_imm8(enc_bool(True))
                    a.jcc('e', done)
                    self._emit_typeof_literal_check(loaded, 'float')
                    a.mark(done)
                else:
                    self._emit_typeof_literal_check(loaded, ty_raw)
                self.free_expr_temps(8)
                if neg:
                    a.xor_r64_imm8('rax', 8)
                return
            array_code = ml.typed_array_code(ty_raw)
            if array_code:
                self._emit_typed_array_test(e.expr, array_code, neg)
                return

            # Resolve qualified name similar to identifiers (package/namespace + import aliases)
            ty_q = ty_raw
            try:
                if '.' in ty_q:
                    ty_q = self._apply_import_alias(ty_q)
                else:
                    # Prefer struct resolution, then enum resolution
                    cand_s = self._qualify_identifier(ty_q, e, kind='struct')
                    if cand_s in getattr(self, 'struct_id', {}):
                        ty_q = cand_s
                    else:
                        cand_e = self._qualify_identifier(ty_q, e, kind='enum')
                        if cand_e in getattr(self, 'enum_id', {}):
                            ty_q = cand_e
                        else:
                            ty_q = self._apply_import_alias(ty_q)
            except Exception:
                pass

            # If user wrote Enum.Variant, treat as Enum.
            try:
                if '.' in ty_q and hasattr(self, 'enum_variants'):
                    base, var = ty_q.rsplit('.', 1)
                    base = self._apply_import_alias(base)
                    if base in getattr(self, 'enum_id', {}) and var in getattr(self, 'enum_variants', {}).get(base, []):
                        ty_q = base
            except Exception:
                pass

            # Concrete struct, class ancestor, or declared interface check.
            interface_names = getattr(self, 'interface_names', set()) or set()
            if ty_q not in interface_names and ty_raw in interface_names:
                ty_q = ty_raw
            if ty_q not in interface_names and '.' not in ty_raw:
                matches = [name for name in interface_names if name.endswith('.' + ty_raw)]
                if len(matches) == 1:
                    ty_q = matches[0]
            if (native_semantics.active(self)
                    and (ty_q in getattr(self, 'struct_id', {})
                         or ty_q in getattr(self, 'enum_id', {}) or ty_q in interface_names)):
                self._emit_native_semantic_call('is:' + ty_q, [e.expr], e)
                if neg:
                    a.xor_r64_imm8('rax', 8)
                return
            if ty_q in getattr(self, 'struct_id', {}) or ty_q in interface_names:
                if ty_q in interface_names:
                    accepted = list((getattr(self, 'interface_implementers', {}) or {}).get(ty_q, []))
                else:
                    accepted = [ty_q]
                    accepted.extend(name for name, ancestors in (getattr(self, 'class_ancestors', {}) or {}).items()
                                    if ty_q in ancestors)
                accepted_ids = [int(self.struct_id[name]) for name in accepted if name in self.struct_id]
                self.emit_expr(getattr(e, 'expr'))

                fid = self.new_label_id()
                l_false = f"is_s_false_{fid}"
                l_true = f"is_s_true_{fid}"
                l_done = f"is_s_done_{fid}"
                l_type_ok = f"is_s_typeok_{fid}"

                # Must be pointer
                a.mov_r10_rax()
                a.and_r64_imm('r10', 7)
                a.cmp_r64_imm('r10', TAG_PTR)
                a.jcc('ne', l_false)

                # r11 = obj
                a.mov_r11_rax()
                l_struct_inst = f"is_type_struct_inst_{fid}"
                l_struct_sid = f"is_type_struct_sid_{fid}"

                a.mov_r32_membase_disp('edx', 'r11', 0)
                a.cmp_r32_imm('edx', OBJ_STRUCT)
                a.jcc('e', l_struct_inst)
                a.cmp_r32_imm('edx', OBJ_STRUCTTYPE)
                a.jcc('ne', l_false)
                a.mov_r32_membase_disp('edx', 'r11', 8)  # structtype.struct_id
                a.jmp(l_struct_sid)

                a.mark(l_struct_inst)
                a.mov_r32_membase_disp('edx', 'r11', 4)  # struct.struct_id

                a.mark(l_struct_sid)
                for sid in accepted_ids:
                    native_semantics.type_cmp(self, 'edx', 'struct', sid)
                    a.jcc('e', l_true)
                if shared_runtime.dynamic_dispatch(self):
                    a.cmp_r32_imm('edx', shared_runtime.DYNAMIC_TYPE_FIRST)
                    a.jcc('b', l_false)
                    a.cmp_r32_imm('edx', shared_runtime.DYNAMIC_TYPE_LIMIT)
                    a.jcc('ae', l_false)
                    receiver_slot = self.alloc_expr_temps(8)
                    a.mov_membase_disp_r64('rsp', receiver_slot, 'rax')
                    shared_runtime.emit_dynamic_lookup(self, 's:is:' + ty_q, 'rdx')
                    a.test_r64_r64('rax', 'rax')
                    a.jcc('e', l_false)
                    a.mov_r64_membase_disp('rcx', 'rsp', receiver_slot)
                    a.mov_r64_imm64('r10', enc_void())
                    a.call_rax()
                    a.jmp(l_done)
                else:
                    a.jmp(l_false)

                a.mark(l_true)
                a.mov_rax_imm64(enc_bool(True))
                a.jmp(l_done)

                a.mark(l_false)
                a.mov_rax_imm64(enc_bool(False))

                a.mark(l_done)
                if shared_runtime.dynamic_dispatch(self):
                    self.free_expr_temps(8)
                if neg:
                    a.xor_r64_imm8('rax', 8)
                return

            # Enum check
            if hasattr(self, 'enum_id') and ty_q in getattr(self, 'enum_id', {}):
                eid = int(getattr(self, 'enum_id', {}).get(ty_q, 0) or 0)
                self.emit_expr(getattr(e, 'expr'))

                fid = self.new_label_id()
                l_false = f"is_e_false_{fid}"
                l_true = f"is_e_true_{fid}"
                l_done = f"is_e_done_{fid}"

                a.mov_r10_rax()
                a.and_r64_imm('r10', 7)
                a.cmp_r64_imm('r10', TAG_ENUM)
                a.jcc('ne', l_false)

                # payload: (variant<<16)|enum_id at bits [3..]
                a.mov_r64_r64('r10', 'rax')
                a.shr_r64_imm8('r10', 3)
                a.and_r64_imm('r10', 0xFFFF)
                native_semantics.type_cmp(self, 'r10', 'enum', eid, ty_q, width=64)
                a.jcc('e', l_true)
                a.jmp(l_false)

                a.mark(l_true)
                a.mov_rax_imm64(enc_bool(True))
                a.jmp(l_done)

                a.mark(l_false)
                a.mov_rax_imm64(enc_bool(False))

                a.mark(l_done)
                if neg:
                    a.xor_r64_imm8('rax', 8)
                return

            # Value-enum check (enums materialized as constexpr const members)
            # For these enums, member values are plain int/string values, not TAG_ENUM.
            # `x is Color` is treated as: x equals one of Color.<variant> values.
            if hasattr(self, 'value_enum_values') and ty_q in (getattr(self, 'value_enum_values', {}) or {}):
                members = (getattr(self, 'value_enum_values', {}) or {}).get(ty_q) or {}
                if not isinstance(members, dict) or not members:
                    raise CompileError(f"Unknown type '{ty_raw}' in 'is' expression", getattr(e, 'pos', None))

                # Evaluate expr once and spill to temp.
                self.emit_expr(getattr(e, 'expr'))
                off = self.alloc_expr_temps(8)
                a.mov_rsp_disp32_rax(off)

                fid = self.new_label_id()
                l_true = f"is_ve_true_{fid}"
                l_false = f"is_ve_false_{fid}"
                l_done = f"is_ve_done_{fid}"

                # Iterate members: if any equals(expr) => true
                for vn in list(members.keys()):
                    qmem = f"{ty_q}.{vn}"
                    pyv = None
                    try:
                        b = self.resolve_binding(qmem) if hasattr(self, 'resolve_binding') else None
                    except Exception:
                        b = None
                    if b is not None and getattr(b, 'is_const', False):
                        pyv = getattr(b, 'const_value_py', None)

                    # Load rhs
                    if isinstance(pyv, bool):
                        a.mov_r64_imm64('rdx', enc_bool(bool(pyv)))
                    elif isinstance(pyv, int) and not isinstance(pyv, bool):
                        a.mov_r64_imm64('rdx', enc_int(int(pyv)))
                    elif isinstance(pyv, str):
                        lbl = f"cstr_ve_{len(self.rdata.labels)}"
                        self.rdata.add_obj_string(lbl, str(pyv))
                        a.lea_rdx_rip(lbl)
                    else:
                        # Fallback: load the const member value (should fold to an immediate or rdata)
                        try:
                            self.emit_load_var(qmem, e)
                            a.mov_rdx_rax()
                        except Exception:
                            a.mov_r64_imm64('rdx', enc_void())

                    # Load lhs (after rhs load; emit_load_var may clobber rcx)
                    a.mov_r64_membase_disp('rcx', 'rsp', off)

                    a.call('fn_val_eq')
                    a.cmp_r64_imm('rax', enc_bool(True))
                    a.jcc('e', l_true)

                a.jmp(l_false)

                a.mark(l_true)
                a.mov_rax_imm64(enc_bool(True))
                a.jmp(l_done)

                a.mark(l_false)
                a.mov_rax_imm64(enc_bool(False))

                a.mark(l_done)
                self.free_expr_temps(8)
                if neg:
                    a.xor_r64_imm8('rax', 8)
                return

            raise CompileError(f"Unknown type '{ty_raw}' in 'is' expression", getattr(e, 'pos', None))


        if isinstance(e, ml.Var):
            # Inline-param override (used by `function inline ...` expansion).
            nm0 = str(getattr(e, 'name', ''))
            for mp in reversed(getattr(self, '_inline_param_stack', []) or []):
                if nm0 in mp:
                    a.mov_rax_rsp_disp32(int(mp[nm0]))
                    return

            nm = self._qualify_identifier(nm0, e)
            try:
                e.name = nm
            except Exception:
                pass
            self.emit_load_var(nm, e)
            return

        # Struct member read: obj.field
        if hasattr(ml, 'Member') and isinstance(e, ml.Member):
            # Immediate primitive projections need no temporary heap object.
            scalar_offset = codegen_opt.scalar_slot(self, e.target, e.name)
            if scalar_offset is not None:
                self.asm.mov_r64_membase_disp('rax', 'rsp', scalar_offset)
                return
            projected = self._opt_project_temporary_struct(e)
            if projected is not None:
                self.emit_expr(projected)
                return
            # Resolve dotted names, e.g. package std.time: win32.Sleep -> std.time.win32.Sleep.
            def _qualify_dotted(qn: str, *, kind: str | None = None) -> str:
                qn0 = self._apply_import_alias(str(qn))
                # Simple name: reuse existing qualifier (package + function prefix)
                if '.' not in qn0:
                    return self._qualify_identifier(qn0, e, kind=kind)

                # If already a known decl/binding, keep it
                pools: list[object] = []
                try:
                    if kind in (None, 'func'):
                        pools.append(getattr(self, 'user_functions', {}) or {})
                    if kind in (None, 'extern'):
                        pools.append(getattr(self, 'extern_sigs', {}) or {})
                    if kind in (None, 'struct'):
                        pools.append(getattr(self, 'struct_fields', {}) or {})
                    if kind in (None, 'enum'):
                        pools.append(getattr(self, 'enum_id', {}) or {})  # value-enums are handled via bindings
                except Exception:
                    pools = []

                for pool in pools:
                    try:
                        if qn0 in pool:
                            return qn0
                    except Exception:
                        pass
                try:
                    if hasattr(self, 'resolve_binding') and self.resolve_binding(qn0) is not None:
                        return qn0
                except Exception:
                    pass

                # Try package prefix + dotted name
                pkg = ''
                try:
                    pkg = self._current_file_package_prefix() or ''
                except Exception:
                    pkg = ''
                if isinstance(pkg, str) and pkg and not qn0.startswith(pkg):
                    cand = pkg + qn0
                    for pool in pools:
                        try:
                            if cand in pool:
                                return cand
                        except Exception:
                            pass
                    try:
                        if hasattr(self, 'resolve_binding') and self.resolve_binding(cand) is not None:
                            return cand
                    except Exception:
                        pass

                return qn0

            # Enum variant literal: Color.Red (or qualified: geom.Color.Red).
            # If this member-chain refers to a known enum type, compile it as an enum immediate.
            def _qname_parts(expr: Any) -> Optional[List[str]]:
                if isinstance(expr, ml.Var):
                    # The frontend may encode qualified names as Var("a.b.c").
                    nm = str(expr.name)
                    return nm.split('.') if '.' in nm else [nm]
                if hasattr(ml, 'Member') and isinstance(expr, ml.Member):
                    tgt = getattr(expr, 'target', None)
                    if tgt is None:
                        tgt = getattr(expr, 'obj', None)
                    base = _qname_parts(tgt)
                    if base is None:
                        return None
                    nm = getattr(expr, 'name', None)
                    if nm is None:
                        nm = getattr(expr, 'field', None)
                    if nm is None:
                        return None
                    return base + [str(nm)]
                return None

            parts = _qname_parts(e)
            # A local/parameter can shadow a namespace, enum or struct name.
            # Preserve the runtime field read before considering any static
            # enum, method or qualified-declaration fast path.
            if parts:
                base_binding = self.resolve_binding(parts[0])
                if base_binding is not None and base_binding.kind != 'global':
                    parts = None
            if parts is not None and len(parts) >= 2:
                enum_qname = ".".join(parts[:-1])
                variant = parts[-1]
                enum_qname = _qualify_dotted(enum_qname, kind='enum')
                # Value-enum members (Step 10): treat EnumName.Member as a qualified const binding.
                val_enums = getattr(self, 'value_enum_values', {}) or {}
                if enum_qname in val_enums:
                    members = val_enums.get(enum_qname) or {}
                    if variant not in members:
                        raise self.error(f"Enum {enum_qname} has no variant {variant}", e)
                    # Load as qualified global (EnumName.Member).
                    self.emit_load_var(f"{enum_qname}.{variant}", e)
                    return

                if enum_qname in self.enum_id:
                    variants = self.enum_variants.get(enum_qname, [])
                    if variant not in variants:
                        raise self.error(f"Enum {enum_qname} has no variant {variant}", e)
                    enum_id = self.enum_id[enum_qname]
                    variant_id = variants.index(variant)
                    native_semantics.emit_enum(self, enum_qname, enum_id, variant_id)
                    return

                    native_semantics.emit_enum(self, enum_qname, enum_id, variant_id)
                    return

            # Struct static method reference: StructName.method  -> StructName.__static__.method
            if parts is not None and len(parts) >= 2:
                struct_qn = ".".join(parts[:-1])
                meth = parts[-1]
                struct_qn_m = _qualify_dotted(struct_qn, kind='struct')
                smap = getattr(self, 'struct_static_methods', {}) or {}
                if struct_qn_m in smap and meth in (smap.get(struct_qn_m) or {}):
                    fn_qn = (smap.get(struct_qn_m) or {}).get(meth)
                    if fn_qn:
                        self.emit_load_var(str(fn_qn), e)
                        return

            # Namespace-qualified user function / extern reference: geom.add (compile-time only)

            # Only treat it as a qualified name if the base identifier is NOT a visible
            # runtime binding (so `geom.add` can still mean struct member access when
            # `geom` is a variable).
            if parts is not None:
                full_qname = ".".join(parts)
                full_qname_m = self._apply_import_alias(full_qname)
                full_qname_q = _qualify_dotted(full_qname_m)

                externs = getattr(self, 'extern_sigs', {}) or {}
                externs_q = externs

                has_direct = (
                        full_qname_m in self.user_functions or full_qname_m in self.struct_fields or full_qname_m in externs)
                has_q = (
                        full_qname_q in self.user_functions or full_qname_q in self.struct_fields or full_qname_q in externs_q)
                try:
                    has_direct = has_direct or (
                            hasattr(self, 'resolve_binding') and self.resolve_binding(full_qname_m) is not None)
                except Exception:
                    pass
                try:
                    has_q = has_q or (
                            hasattr(self, 'resolve_binding') and self.resolve_binding(full_qname_q) is not None)
                except Exception:
                    pass

                if has_direct or has_q:
                    # Prefer qualified candidate if it exists
                    if has_q:
                        full_qname_m = full_qname_q
                    base0 = parts[0]
                    b0 = None
                    base_bound = False
                    if hasattr(self, "resolve_binding") and callable(getattr(self, "resolve_binding")):
                        try:
                            b0 = self.resolve_binding(base0)
                        except Exception:
                            b0 = None
                    base_bound = b0 is not None
                    aliases0 = self._alias_map(e)
                    if base0 in aliases0:
                        # Import-alias bases behave like compile-time namespaces unless shadowed.
                        if b0 is None:
                            base_bound = False
                        else:
                            k0 = getattr(b0, "kind", None)
                            if k0 is None or k0 == "global":
                                base_bound = False
                    if (not base_bound) or (base0 in self.struct_fields and (
                            full_qname_m in self.user_functions or full_qname_m in externs)):
                        self.emit_load_var(full_qname_m, e)
                        return

            # Evaluate target into RAX
            tgt = getattr(e, 'target', None)
            if tgt is None:
                tgt = getattr(e, 'obj', None)
            if tgt is None:
                raise self.error("Invalid member access node", e)

            if native_semantics.active(self):
                field = str(getattr(e, 'name', getattr(e, 'field', '')))
                self._emit_native_semantic_call('get:' + field, [tgt], e)
                return

            # A local initialized exclusively by one concrete struct
            # constructor has a fixed field layout. Resolve the field offset at
            # compile time instead of emitting tag/object/id dispatch.
            known_struct = self._opt_expr_known_type(tgt)
            field_fast = getattr(e, 'name', None)
            if field_fast is None:
                field_fast = getattr(e, 'field', None)
            if (isinstance(known_struct, str) and known_struct.startswith('struct:')
                    and isinstance(field_fast, str)):
                struct_qname = known_struct.split(':', 1)[1]
                fields_fast = (getattr(self, 'struct_fields', {}) or {}).get(struct_qname)
                if isinstance(fields_fast, list) and field_fast in fields_fast:
                    a.mark(f'struct_member_fast_{self.new_label_id()}')
                    self.emit_expr(tgt)
                    field_index = fields_fast.index(field_fast)
                    binary_field = self._binary_field_layout(struct_qname, field_fast)
                    if binary_field:
                        self._emit_binary_field_load(binary_field[0], 'rax', binary_field[1])
                    else:
                        a.mov_r64_membase_disp('rax', 'rax', 8 + field_index * 8)
                    return
                methods_fast = ((getattr(self, 'struct_methods', {}) or {}).get(struct_qname, {}) or {})
                if isinstance(fields_fast, list) and field_fast not in methods_fast:
                    raise self.error(
                        f"Struct '{struct_qname}' has no member '{field_fast}'", e)

            self.emit_expr(tgt)

            fid = self.new_label_id()
            l_ok = f"memb_ok_{fid}"
            l_fail = f"memb_fail_{fid}"
            l_done = f"memb_done_{fid}"

            # Tag check: only pointers can be structs
            a.mov_r10_rax()
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_PTR)
            a.jcc("ne", l_fail)

            # r11 = object ptr
            a.mov_r11_rax()

            # type check
            a.mov_r32_membase_disp("edx", "r11", 0)  # [r11] => type
            a.cmp_r32_imm("edx", OBJ_STRUCT)
            a.jcc("ne", l_fail)

            # load struct_id (u32) into EDX
            a.mov_r32_membase_disp("edx", "r11", 4)  # [r11+4] => struct_id

            field = getattr(e, 'name', None)
            if field is None:
                field = getattr(e, 'field', None)
            field = str(field)

            if shared_runtime.dynamic_dispatch(self):
                static = f'memb_static_{fid}'
                missing = f'memb_dynamic_missing_{fid}'
                a.cmp_r32_imm('edx', shared_runtime.DYNAMIC_TYPE_FIRST)
                a.jcc('b', static)
                a.cmp_r32_imm('edx', shared_runtime.DYNAMIC_TYPE_LIMIT)
                a.jcc('ae', static)
                receiver_slot = self.alloc_expr_temps(8)
                a.mov_membase_disp_r64('rsp', receiver_slot, 'rax')
                shared_runtime.emit_dynamic_lookup(self, 's:get:' + field, 'rdx')
                a.test_r64_r64('rax', 'rax')
                a.jcc('e', missing)
                a.mov_r64_membase_disp('rcx', 'rsp', receiver_slot)
                a.mov_r64_imm64('r10', enc_void())
                a.call_rax()
                self._emit_auto_errprop()
                a.jmp(l_done)
                a.mark(missing)
                a.mov_r64_membase_disp('rax', 'rsp', receiver_slot)
                a.jmp(l_fail)
                a.mark(static)

            # Dispatch struct_id -> field index (ECX). Jumps to ok/fail.
            self.emit_struct_field_index_dispatch(field, 'edx', 'ecx', l_ok, l_fail, tag=f"memb_{fid}")

            a.mark(l_ok)
            binary_arms = []
            for binary_name, binary_layout in (getattr(self, 'extern_structs', {}) or {}).items():
                if binary_layout.get('binary') and field in binary_layout['fields']:
                    binary_arms.append((self.struct_id.get(binary_name, -1),
                                        self._binary_field_layout(binary_name, field)))
            if binary_arms:
                normal = f'memb_normal_{fid}'
                for sid, _ in binary_arms:
                    native_semantics.type_cmp(self, 'edx', 'struct', sid)
                    a.jcc('e', f'memb_binary_{fid}_{sid}')
                a.jmp(normal)
                for sid, field_layout in binary_arms:
                    a.mark(f'memb_binary_{fid}_{sid}')
                    self._emit_binary_field_load(field_layout[0], 'r11', field_layout[1])
                    a.jmp(l_done)
                a.mark(normal)
            # value at [r11 + rcx*8 + 8]
            a.mov_r64_mem_bis("rax", "r11", "rcx", 8, 8)
            a.jmp(l_done)

            a.mark(l_fail)
            # Strict void: member access on void is a runtime error.
            vid = self.new_label_id()
            l_nvoid = f"memb_nvoid_{vid}"
            a.mov_r64_r64("r10", "rax")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_VOID)
            a.jcc("ne", l_nvoid)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            mname = getattr(e, 'name', None)
            if mname is None:
                mname = getattr(e, 'field', None)
            self._emit_make_error_const(ERR_VOID_OP, f"Cannot access member '{mname}' on void")
            self._emit_auto_errprop()
            a.jmp(l_done)
            a.mark(l_nvoid)
            # Non-void failures: wrong receiver type OR missing member.
            # We distinguish by checking TAG_PTR + OBJ_STRUCT.
            vid2 = self.new_label_id()
            l_is_ptr = f"memb_isptr_{vid2}"
            l_is_struct = f"memb_isstruct_{vid2}"

            # if not TAG_PTR -> target-type error
            a.mov_r64_r64("r10", "rax")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_PTR)
            a.jcc('e', l_is_ptr)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            mname2 = getattr(e, 'name', None)
            if mname2 is None:
                mname2 = getattr(e, 'field', None)
            self._emit_make_error_const(ERR_MEMBER_TARGET_TYPE, f"Cannot access member '{mname2}' on non-struct value")
            self._emit_auto_errprop()
            a.jmp(l_done)

            a.mark(l_is_ptr)
            # if not OBJ_STRUCT -> target-type error
            a.mov_r32_membase_disp("edx", "rax", 0)
            a.cmp_r32_imm("edx", OBJ_STRUCT)
            a.jcc('e', l_is_struct)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            mname3 = getattr(e, 'name', None)
            if mname3 is None:
                mname3 = getattr(e, 'field', None)
            self._emit_make_error_const(ERR_MEMBER_TARGET_TYPE, f"Cannot access member '{mname3}' on non-struct value")
            self._emit_auto_errprop()
            a.jmp(l_done)

            a.mark(l_is_struct)
            # Missing member on a struct
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            mname4 = getattr(e, 'name', None)
            if mname4 is None:
                mname4 = getattr(e, 'field', None)
            self._emit_make_error_const(ERR_MEMBER_NOT_FOUND, f"Struct has no member '{mname4}'")
            self._emit_auto_errprop()

            a.mark(l_done)
            if shared_runtime.dynamic_dispatch(self):
                self.free_expr_temps(8)
            return

        if isinstance(e, ml.Unary):
            if self._emit_operator_overload(str(e.op), [e.right], e):
                return
            self.emit_expr(e.right)
            if e.op == '+':
                # Unary plus is an identity operation, but it still enforces
                # the language's numeric-only contract at runtime.
                lid = self.new_label_id()
                l_ok = f"uplus_ok_{lid}"
                l_fail = f"uplus_fail_{lid}"
                l_end = f"uplus_end_{lid}"
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_INT)
                a.jcc('e', l_ok)
                a.cmp_r64_imm("rdx", TAG_FLOAT)
                a.jcc('e', l_ok)
                a.cmp_r64_imm("rdx", TAG_PTR)
                a.jcc('ne', l_fail)
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_FLOAT)
                a.jcc('e', l_ok)
                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())
                a.jmp(l_end)
                a.mark(l_ok)
                # RAX already contains the original numeric value.
                a.mark(l_end)
                return
            if e.op == '-':
                # unary minus: int or float
                lid = self.new_label_id()
                l_int = f"uminus_int_{lid}"
                l_fail = f"uminus_fail_{lid}"
                l_end = f"uminus_end_{lid}"

                # rdx = tag
                a.mov_r64_r64("rdx", "rax")  # mov rdx,rax
                a.and_r64_imm("rdx", 7)  # and rdx,7
                a.cmp_r64_imm("rdx", 1)  # cmp rdx,TAG_INT
                a.jcc('e', l_int)
                self.emit_to_double_xmm(0, l_fail)
                a.xorpd_xmm_xmm("xmm1", "xmm1")  # xorpd xmm1,xmm1
                a.subsd_xmm_xmm("xmm1", "xmm0")  # subsd xmm1,xmm0
                a.movapd_xmm_xmm("xmm0", "xmm1")  # movapd xmm0,xmm1
                self.emit_normalize_xmm0_to_value()
                a.jmp(l_end)

                a.mark(l_int)
                a.neg_rax()
                a.add_rax_imm8(2)
                a.jmp(l_end)

                a.mark(l_fail)
                # Strict void: unary '-' on void is a runtime error.
                vid = self.new_label_id()
                l_nvoid = f"uminus_nvoid_{vid}"
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_VOID)
                a.jcc('ne', l_nvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, "Cannot apply unary '-' to void")
                self._emit_auto_errprop()
                a.jmp(l_end)
                a.mark(l_nvoid)
                a.mov_rax_imm64(enc_void())

                a.mark(l_end)
                return
            if e.op == 'not':
                # compute truthy, then invert -> bool
                lbl_false = f"not_false_{a.pos}"
                lbl_end = f"not_end_{a.pos}"

                # default assume true -> if false jump
                # if falsy -> set true (inverted)
                # We'll branch based on truthy:
                # if cond false -> result true
                # else -> result false

                # Strict void: unary 'not' on void is a runtime error.
                vid = self.new_label_id()
                l_nvoid = f"not_nvoid_{vid}"
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_VOID)
                a.jcc('ne', l_nvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, "Cannot apply unary 'not' to void")
                self._emit_auto_errprop()
                a.jmp(lbl_end)
                a.mark(l_nvoid)

                # Jump if false to lbl_false
                self.emit_jmp_if_false_rax(lbl_false)

                # truthy => not => false
                a.mov_rax_imm64(enc_bool(False))
                a.jmp(lbl_end)

                a.mark(lbl_false)
                a.mov_rax_imm64(enc_bool(True))

                a.mark(lbl_end)
                return

            if e.op == '~':
                # bitwise NOT: int only (tagged ints)
                lid = self.new_label_id()
                l_ok = f"bnot_ok_{lid}"
                l_fail = f"bnot_fail_{lid}"
                l_end = f"bnot_end_{lid}"

                # tag check
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_INT)
                a.jcc('e', l_ok)
                a.jmp(l_fail)

                a.mark(l_ok)
                # untag -> ~ -> retag
                a.sar_r64_imm8("rax", 3)
                a.xor_r64_imm("rax", -1)
                a.shl_r64_imm8("rax", 3)
                a.or_rax_imm8(TAG_INT)
                a.jmp(l_end)

                a.mark(l_fail)
                # Strict void: unary '~' on void is a runtime error.
                vid = self.new_label_id()
                l_nvoid = f"bnot_nvoid_{vid}"
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_VOID)
                a.jcc('ne', l_nvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, "Cannot apply unary '~' to void")
                self._emit_auto_errprop()
                a.jmp(l_end)
                a.mark(l_nvoid)
                a.mov_rax_imm64(enc_void())

                a.mark(l_end)
                return

            raise self.error(f"Unsupported unary op: {e.op}", e)

        if isinstance(e, ml.Bin):
            if self._emit_operator_overload(str(e.op), [e.left, e.right], e):
                return
            if self._try_emit_left_string_concat_chain(e):
                return
            # logical short-circuit
            if e.op in ('and', 'or'):
                if e.op == 'and':
                    lid = self.new_label_id()
                    lbl_false = f"and_false_{lid}"
                    lbl_end = f"and_end_{lid}"
                    self.emit_expr(e.left)
                    # Strict void: boolean ops on void are runtime errors.
                    vid = self.new_label_id()
                    l_nvoid = f"and_nvoid_{vid}"
                    a.mov_r64_r64("rdx", "rax")
                    a.and_r64_imm("rdx", 7)
                    a.cmp_r64_imm("rdx", TAG_VOID)
                    a.jcc('ne', l_nvoid)
                    if hasattr(self, 'emit_dbg_line'):
                        try:
                            self.emit_dbg_line(e)
                        except Exception:
                            pass
                    self._emit_make_error_const(ERR_VOID_OP, "Cannot apply 'and' to void")
                    self._emit_auto_errprop()
                    a.jmp(lbl_end)
                    a.mark(l_nvoid)
                    self.emit_jmp_if_false_rax(lbl_false)
                    self.emit_expr(e.right)
                    vidr = self.new_label_id()
                    l_rnvoid = f"and_rnvoid_{vidr}"
                    a.mov_r64_r64("rdx", "rax")
                    a.and_r64_imm("rdx", 7)
                    a.cmp_r64_imm("rdx", TAG_VOID)
                    a.jcc('ne', l_rnvoid)
                    if hasattr(self, 'emit_dbg_line'):
                        try:
                            self.emit_dbg_line(e)
                        except Exception:
                            pass
                    self._emit_make_error_const(ERR_VOID_OP, "Cannot apply 'and' to void")
                    self._emit_auto_errprop()
                    a.jmp(lbl_end)
                    a.mark(l_rnvoid)
                    # result = truthy(right)
                    lbl_rfalse = f"and_rfalse_{lid}"
                    self.emit_jmp_if_false_rax(lbl_rfalse)
                    a.mov_rax_imm64(enc_bool(True))
                    a.jmp(lbl_end)
                    a.mark(lbl_rfalse)
                    a.mov_rax_imm64(enc_bool(False))
                    a.jmp(lbl_end)
                    a.mark(lbl_false)
                    a.mov_rax_imm64(enc_bool(False))
                    a.mark(lbl_end)
                    return

                if e.op == 'or':
                    lid = self.new_label_id()
                    lbl_end = f"or_end_{lid}"
                    self.emit_expr(e.left)
                    vid = self.new_label_id()
                    l_nvoid = f"or_nvoid_{vid}"
                    a.mov_r64_r64("rdx", "rax")
                    a.and_r64_imm("rdx", 7)
                    a.cmp_r64_imm("rdx", TAG_VOID)
                    a.jcc('ne', l_nvoid)
                    if hasattr(self, 'emit_dbg_line'):
                        try:
                            self.emit_dbg_line(e)
                        except Exception:
                            pass
                    self._emit_make_error_const(ERR_VOID_OP, "Cannot apply 'or' to void")
                    self._emit_auto_errprop()
                    a.jmp(lbl_end)
                    a.mark(l_nvoid)
                    # if truthy -> result true
                    lbl_eval_right = f"or_eval_{lid}"
                    self.emit_jmp_if_false_rax(lbl_eval_right)
                    a.mov_rax_imm64(enc_bool(True))
                    a.jmp(lbl_end)
                    a.mark(lbl_eval_right)
                    self.emit_expr(e.right)
                    vidr = self.new_label_id()
                    l_rnvoid = f"or_rnvoid_{vidr}"
                    a.mov_r64_r64("rdx", "rax")
                    a.and_r64_imm("rdx", 7)
                    a.cmp_r64_imm("rdx", TAG_VOID)
                    a.jcc('ne', l_rnvoid)
                    if hasattr(self, 'emit_dbg_line'):
                        try:
                            self.emit_dbg_line(e)
                        except Exception:
                            pass
                    self._emit_make_error_const(ERR_VOID_OP, "Cannot apply 'or' to void")
                    self._emit_auto_errprop()
                    a.jmp(lbl_end)
                    a.mark(l_rnvoid)
                    lbl_rfalse = f"or_rfalse_{lid}"
                    self.emit_jmp_if_false_rax(lbl_rfalse)
                    a.mov_rax_imm64(enc_bool(True))
                    a.jmp(lbl_end)
                    a.mark(lbl_rfalse)
                    a.mov_rax_imm64(enc_bool(False))
                    a.mark(lbl_end)
                    return

            # Fold `typeof(<expr>) == "<primitive>"` (either side) into direct
            # tag and object-type checks, skipping the fn_typeof call and the
            # generic equality cascade.
            if e.op in ('==', '!='):
                ty_arg = self._typeof_fold_arg(e.left)
                ty_lit = ''
                if ty_arg is not None:
                    ty_lit = self._typeof_fold_literal(e.right)
                else:
                    ty_arg = self._typeof_fold_arg(e.right)
                    if ty_arg is not None:
                        ty_lit = self._typeof_fold_literal(e.left)
                if ty_arg is not None and ty_lit != '':
                    self._emit_typeof_literal_check(ty_arg, ty_lit)
                    if e.op == '!=':
                        a.xor_r64_imm('rax', 8)
                    return

            if allow_float_tree_elision and self._opt_emit_float_tree(e):
                return
            if allow_float_box_elision and self._opt_emit_float_parent_without_child_box(e):
                return

            # Normal binary expressions may nest calls, indexing, and helper paths
            # that transiently repurpose scratch/non-volatile registers. Keep the
            # generic path on rooted stack homes so nested call-heavy expressions
            # remain semantically stable; the register-backed temp allocator is
            # still used in narrower hot paths that do not hit this hazard.
            if isinstance(e.right, ml.Num) and type(e.right.value) is int:
                # Loading an immediate cannot call, collect or clobber R10.
                self.emit_expr(e.left)
                a.mov_r64_r64('r10', 'rax')
                a.mov_r64_imm64('r11', enc_int(e.right.value))
            elif (isinstance(e.right, ml.Var) and self._opt_expr_known_int(e.right)
                  and self._opt_expr_known_int(e.left)):
                # An unboxed integer local/parameter (or constexpr) is loaded
                # using RAX only. Preserve left-to-right effects, but keep the
                # completed left value in R10 across this non-allocating load.
                self.emit_expr(e.left)
                a.mov_r64_r64('r10', 'rax')
                self.emit_expr(e.right)
                a.mov_r64_r64('r11', 'rax')
            elif (isinstance(e.left, ml.Bin) and isinstance(e.right, ml.Bin)
                  and self._opt_same_local_int_expr(e.left, e.right)):
                self.emit_expr(e.left)
                a.mov_r64_r64('r10', 'rax')
                a.mov_r64_r64('r11', 'rax')
            else:
                left_tmp = self.alloc_expr_temps(8)
                self.emit_expr(e.left)
                a.mov_rsp_disp32_rax(left_tmp)
                self.emit_expr(e.right)
                # No safepoint intervenes: the right store/load pair is dead.
                a.mov_r64_r64('r11', 'rax')
                a.mov_r64_membase_disp('r10', 'rsp', left_tmp)
                self.free_expr_temps(8)

            lhs_const_int = self._opt_try_const_int(getattr(e, 'left', None))
            rhs_const_int = self._opt_try_const_int(getattr(e, 'right', None))

            # Straight-line local type flow can prove many accumulator/index
            # expressions to be integers. In that case, bypass the large
            # dynamic numeric/string/array dispatch trees entirely.
            if (self._opt_expr_known_int(getattr(e, 'left', None))
                    and self._opt_expr_known_int(getattr(e, 'right', None))
                    and self._opt_emit_known_int_binop(str(getattr(e, 'op', '')),
                                                      lhs_const_int, rhs_const_int)):
                return
            if self._opt_emit_known_float_binop(e):
                return

            # -------------------------
            # Numeric ops (int + float)
            # -------------------------

            # -------------------------
            # Bitwise ops (ints)
            # -------------------------
            if e.op in ('&', '|', '^'):
                lid = self.new_label_id()
                l_fail = f"bit_fail_{lid}"
                l_done = f"bit_done_{lid}"

                # both operands must be TAG_INT
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)

                a.mov_rax_r10()
                if e.op == '&':
                    a.and_r64_r64("rax", "r11")
                elif e.op == '|':
                    a.or_r64_r64("rax", "r11")
                else:  # '^'
                    a.xor_r64_r64("rax", "r11")
                    a.or_rax_imm8(TAG_INT)  # fix tag bits (1^1 -> 0)

                a.jmp(l_done)

                a.mark(l_fail)
                # Strict void: bitwise ops on void are runtime errors.
                vid = self.new_label_id()
                l_nvoid = f"bit_nvoid_{vid}"
                l_isvoid = f"bit_isvoid_{vid}"
                a.mov_r64_r64("rax", "r10")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('e', l_isvoid)
                a.mov_r64_r64("rax", "r11")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('ne', l_nvoid)
                a.mark(l_isvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, f"Cannot apply '{e.op}' to void")
                self._emit_auto_errprop()
                a.jmp(l_done)
                a.mark(l_nvoid)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
                return

            if e.op in ('<<', '>>'):
                # Variable shifts for tagged ints.
                # Semantics: arithmetic shift right for '>>' (matches Python / interpreter for ints).
                lid = self.new_label_id()
                l_fail = f"sh_fail_{lid}"
                l_done = f"sh_done_{lid}"

                # lhs must be TAG_INT
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)

                # rhs must be TAG_INT
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)

                # rax = untagged lhs
                a.mov_rax_r10()
                a.sar_r64_imm8("rax", 3)

                # rcx = untagged rhs (shift amount), masked to 0..63
                a.mov_r64_r64("rcx", "r11")
                a.sar_r64_imm8("rcx", 3)
                # negative shift counts are invalid -> void
                a.cmp_r64_imm("rcx", 0)
                a.jcc('l', l_fail)
                a.and_r64_imm("rcx", 63)

                if e.op == '<<':
                    a.shl_r64_cl("rax")
                else:
                    a.sar_r64_cl("rax")

                # retag
                a.shl_r64_imm8("rax", 3)
                a.or_rax_imm8(TAG_INT)
                a.jmp(l_done)

                a.mark(l_fail)
                                # Strict void: shift ops on void are runtime errors.
                vid = self.new_label_id()
                l_nvoid = f"sh_nvoid_{vid}"
                l_isvoid = f"sh_isvoid_{vid}"
                a.mov_r64_r64("rax", "r10")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('e', l_isvoid)
                a.mov_r64_r64("rax", "r11")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('ne', l_nvoid)
                a.mark(l_isvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, f"Cannot apply '{e.op}' to void")
                self._emit_auto_errprop()
                a.jmp(l_done)
                a.mark(l_nvoid)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
                return

                lid = self.new_label_id()
                l_fail = f"sh_fail_{lid}"
                l_done = f"sh_done_{lid}"

                # lhs must be TAG_INT
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)

                a.mov_rax_r10()
                # untag
                a.sar_r64_imm8("rax", 3)
                # compile-time check: negative literal shift -> void
                if sh < 0:
                    a.jmp(l_fail)
                if e.op == '<<':
                    a.shl_r64_imm8("rax", sh)
                else:
                    a.sar_r64_imm8("rax", sh)
                # retag
                a.shl_r64_imm8("rax", 3)
                a.or_rax_imm8(TAG_INT)
                a.jmp(l_done)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
                return

            # '/' : always numeric division (float), normalize if exact int (matches interpreter)
            if e.op == '/':
                lid = self.new_label_id()
                l_fail = f"div_fail_{lid}"
                l_done = f"div_done_{lid}"

                # Strict void: division on void is a runtime error.
                vidv = self.new_label_id()
                l_nvoid = f"div_nvoid_{vidv}"
                l_isvoid = f"div_isvoid_{vidv}"
                a.mov_r64_r64("rax", "r10")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('e', l_isvoid)
                a.mov_r64_r64("rax", "r11")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('ne', l_nvoid)
                a.mark(l_isvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, "Cannot apply '/' to void")
                self._emit_auto_errprop()
                a.jmp(l_done)
                a.mark(l_nvoid)

                a.mov_rax_r10()
                self.emit_to_double_xmm(0, l_fail)
                a.mov_rax_r11()
                self.emit_to_double_xmm(1, l_fail)

                # division by 0 -> fail (return void)
                a.xorpd_xmm_xmm("xmm2", "xmm2")  # xorpd xmm2,xmm2
                a.ucomisd_xmm_xmm("xmm1", "xmm2")  # ucomisd xmm1,xmm2
                a.jcc('e', l_fail)

                a.divsd_xmm_xmm("xmm0", "xmm1")  # divsd xmm0,xmm1
                self.emit_normalize_xmm0_to_value()
                a.jmp(l_done)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
                return

            # 'div' is explicit floor division for integer operands. It never
            # silently turns an integer expression into a floating-point index.
            if e.op == 'div':
                lid = self.new_label_id()
                l_fail = f"intdiv_fail_{lid}"
                l_retag = f"intdiv_retag_{lid}"
                l_done = f"intdiv_done_{lid}"

                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_fail)

                a.mov_rax_r10()
                a.sar_rax_imm8(3)
                a.sar_r64_imm8('r11', 3)
                a.test_r64_r64('r11', 'r11')
                a.jcc('e', l_fail)
                a.cqo()
                a.idiv_r64('r11')
                # IDIV truncates toward zero; adjust a non-exact quotient when
                # operand signs differ to obtain mathematical floor division.
                a.test_r64_r64('rdx', 'rdx')
                a.jcc('e', l_retag)
                a.mov_r64_r64('rcx', 'rdx')
                a.xor_r64_r64('rcx', 'r11')
                a.test_r64_r64('rcx', 'rcx')
                a.jcc('ge', l_retag)
                a.dec_r64('rax')
                a.mark(l_retag)
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
                a.jmp(l_done)
                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
                return

            # '+' : numeric addition if both operands are numeric; otherwise string concatenation
            # (matches interpreter: numbers add, lists concat, else string concat)
            if e.op == '+':
                lid = self.new_label_id()
                l_check_numeric = f"add_checknum_{lid}"
                l_num2_check = f"add_checknum2_{lid}"
                l_float_add = f"add_float_{lid}"
                l_bytes = f"add_bytes_{lid}"
                l_bytes_fail = f"add_bytes_fail_{lid}"
                l_bytes_check2 = f"add_bytes_check2_{lid}"
                l_bytes_after = f"add_bytes_after_{lid}"
                l_str = f"add_str_{lid}"
                l_done = f"add_done_{lid}"
                l_arrcheck = f"add_arrcheck_{lid}"

                # Strict void: '+' on void is a runtime error unless used in string concatenation.
                vidv = self.new_label_id()
                l_nvoid = f"add_nvoid_{vidv}"
                l_isvoid = f"add_isvoid_{vidv}"
                l_void_lhs = f"add_voidlhs_{vidv}"
                l_void_rhs = f"add_voidrhs_{vidv}"

                # if lhs is void, allow only when rhs is string
                a.mov_r64_r64("rax", "r10")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('e', l_void_lhs)

                # if rhs is void, allow only when lhs is string
                a.mov_r64_r64("rax", "r11")
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_VOID)
                a.jcc('e', l_void_rhs)
                a.jmp(l_nvoid)

                a.mark(l_void_lhs)
                a.mov_r64_r64("rax", "r11")
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_PTR)
                a.jcc('ne', l_isvoid)
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_STRING)
                a.jcc('e', l_nvoid)
                a.jmp(l_isvoid)

                a.mark(l_void_rhs)
                a.mov_r64_r64("rax", "r10")
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_PTR)
                a.jcc('ne', l_isvoid)
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_STRING)
                a.jcc('e', l_nvoid)
                a.jmp(l_isvoid)

                a.mark(l_isvoid)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, "Cannot apply '+' to void")
                self._emit_auto_errprop()
                a.jmp(l_done)
                a.mark(l_nvoid)

                # ---- int fast path (both TAG_INT) ----
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_check_numeric)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_check_numeric)

                if rhs_const_int == 1:
                    a.mov_rax_r10()
                    a.add_rax_imm8(8)
                elif rhs_const_int == -1:
                    a.mov_rax_r10()
                    a.sub_rax_imm8(8)
                elif lhs_const_int == 1:
                    a.mov_rax_r11()
                    a.add_rax_imm8(8)
                elif lhs_const_int == -1:
                    a.mov_rax_r11()
                    a.sub_rax_imm8(8)
                else:
                    a.mov_rax_r10()
                    a.add_r64_r64("rax", "r11")  # add rax,r11
                    a.sub_rax_imm8(1)
                a.jmp(l_done)

                # ---- non-int: if both numeric (int/float), do float add, else string concat ----
                a.mark(l_check_numeric)

                # check operand1 is numeric (TAG_INT, immediate float, or boxed float)
                a.mov_rax_r10()
                a.mov_r64_r64("rdx", "rax")  # mov rdx,rax
                a.and_r64_imm("rdx", 7)  # and rdx,7
                a.cmp_r64_imm("rdx", 1)  # cmp rdx,TAG_INT
                a.jcc('e', l_num2_check)
                a.cmp_r64_imm("rdx", TAG_FLOAT)
                a.jcc('e', l_num2_check)
                a.cmp_r64_imm("rdx", 0)  # cmp rdx,TAG_PTR
                a.jcc('ne', l_arrcheck)
                a.mov_r32_membase_disp("edx", "rax", 0)  # mov edx,[rax]
                a.cmp_r32_imm("edx", OBJ_FLOAT)
                a.jcc('ne', l_arrcheck)

                # check operand2 is numeric
                a.mark(l_num2_check)
                a.mov_rax_r11()
                a.mov_r64_r64("rdx", "rax")  # mov rdx,rax
                a.and_r64_imm("rdx", 7)  # and rdx,7
                a.cmp_r64_imm("rdx", 1)  # cmp rdx,TAG_INT
                a.jcc('e', l_float_add)
                a.cmp_r64_imm("rdx", TAG_FLOAT)
                a.jcc('e', l_float_add)
                a.cmp_r64_imm("rdx", 0)  # cmp rdx,TAG_PTR
                a.jcc('ne', l_arrcheck)
                a.mov_r32_membase_disp("edx", "rax", 0)  # mov edx,[rax]
                a.cmp_r32_imm("edx", OBJ_FLOAT)
                a.jcc('ne', l_arrcheck)

                # ---- float add (covers int+float, float+int, float+float) ----
                a.mark(l_float_add)
                a.mov_rax_r10()
                self.emit_to_double_xmm(0, l_str)
                a.mov_rax_r11()
                self.emit_to_double_xmm(1, l_str)
                a.addsd_xmm_xmm("xmm0", "xmm1")  # addsd xmm0,xmm1
                self.emit_normalize_xmm0_to_value()
                a.jmp(l_done)

                # ---- bytes concat check (bytes + bytes) ----
                # If either operand is bytes:
                #   - bytes + bytes => bytes concat
                #   - bytes + other => void
                a.mark(l_arrcheck)

                # if op1 is bytes -> l_bytes
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_PTR)
                a.jcc('ne', l_bytes_check2)
                a.mov_rax_r10()
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc('e', l_bytes)

                # else if op2 is bytes -> l_bytes_fail (mixed)
                a.mark(l_bytes_check2)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_PTR)
                a.jcc('ne', l_bytes_after)
                a.mov_rax_r11()
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc('e', l_bytes_fail)

                a.mark(l_bytes_after)

                # ---- array concat check (list + list) ----
                l_arr_ok1 = f"arr_add_ok1_{lid}"
                l_arr_ok2 = f"arr_add_ok2_{lid}"
                # operand1 must be ptr to OBJ_ARRAY
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_PTR)
                a.jcc('ne', l_str)
                a.mov_rax_r10()
                a.movzx_r32_membase_disp("edx", "rax", 0)  # mov edx,[rax]
                a.cmp_r32_imm("edx", OBJ_ARRAY)
                a.jcc('e', l_arr_ok1)
                a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
                a.jcc('ne', l_str)

                # operand2 must be ptr to OBJ_ARRAY
                a.mark(l_arr_ok1)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_PTR)
                a.jcc('ne', l_str)
                a.mov_rax_r11()
                a.movzx_r32_membase_disp("edx", "rax", 0)  # mov edx,[rax]
                a.cmp_r32_imm("edx", OBJ_ARRAY)
                a.jcc('e', l_arr_ok2)
                a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
                a.jcc('ne', l_str)

                # call fn_add_array(rcx=r10, rdx=r11)
                a.mark(l_arr_ok2)
                a.mov_r64_r64("rcx", "r10")  # mov rcx,r10
                a.mov_r64_r64("rdx", "r11")  # mov rdx,r11
                a.call('fn_add_array')
                a.jmp(l_done)

                # ---- bytes concat (bytes + bytes) ----
                a.mark(l_bytes)
                # operand2 must be ptr to OBJ_BYTES
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_PTR)
                a.jcc('ne', l_bytes_fail)
                a.mov_rax_r11()
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc('ne', l_bytes_fail)

                a.mov_r64_r64("rcx", "r10")
                a.mov_r64_r64("rdx", "r11")
                a.call('fn_add_bytes')
                a.jmp(l_done)

                # bytes mixed types => error
                a.mark(l_bytes_fail)
                if hasattr(self, 'emit_dbg_line'):
                    try:
                        self.emit_dbg_line(e)
                    except Exception:
                        pass
                self._emit_make_error_const(ERR_VOID_OP, "Cannot add bytes with non-bytes")
                self._emit_auto_errprop()
                a.jmp(l_done)

                # ---- string concat fallback ----
                a.mark(l_str)
                a.mov_r64_r64("rcx", "r10")  # mov rcx,r10
                a.mov_r64_r64("rdx", "r11")  # mov rdx,r11
                a.call('fn_add_string')
                self._emit_auto_errprop()
                a.jmp(l_done)

                a.mark(l_done)
                return

            # - * % : int fast-path, otherwise float numeric path
            if e.op in ('-', '*', '%'):
                lid = self.new_label_id()
                l_float = f"arith_float_{lid}"
                l_fail = f"arith_fail_{lid}"
                l_done = f"arith_done_{lid}"

                # check both int-tags
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_float)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_float)

                # ---- int fast path ----
                if e.op == '-':
                    a.mov_rax_r10()
                    if rhs_const_int == 1:
                        a.sub_rax_imm8(8)
                    elif rhs_const_int == -1:
                        a.add_rax_imm8(8)
                    else:
                        a.sub_rax_r11()
                        a.add_rax_imm8(1)
                    a.jmp(l_done)

                elif e.op == '*':
                    a.mov_rax_r10()
                    a.sar_rax_imm8(3)
                    a.sar_r64_imm8("r11", 3)  # sar r11,3
                    a.imul_r64_r64("rax", "r11")  # imul rax,r11
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_INT)
                    a.jmp(l_done)

                elif e.op == '%':
                    # integer modulo with Python semantics: remainder has sign of divisor
                    l_mod_ok = f"mod_ok_{lid}"
                    a.mov_rax_r10()
                    a.sar_rax_imm8(3)
                    a.sar_r64_imm8("r11", 3)  # sar r11,3

                    # modulo by 0 -> fail (avoid CPU exception)
                    a.test_r64_r64("r11", "r11")  # test r11,r11
                    a.jcc('e', l_fail)
                    l_mod_divide = f"mod_divide_{lid}"
                    a.cmp_r64_imm("r11", -1)
                    a.jcc('ne', l_mod_divide)
                    a.xor_r32_r32("edx", "edx")
                    a.jmp(l_mod_ok)
                    a.mark(l_mod_divide)
                    a.cqo()  # cqo
                    a.idiv_r64("r11")  # idiv r11

                    # rdx = remainder (CPU remainder, sign of dividend). Adjust to Python semantics:
                    # if rdx != 0 and sign(rdx) != sign(divisor) then rdx += divisor
                    a.test_r64_r64("rdx", "rdx")  # test rdx,rdx
                    a.jcc('e', l_mod_ok)
                    a.mov_r64_r64("rax", "rdx")  # mov rax,rdx
                    a.xor_r64_r64("rax", "r11")  # xor rax,r11
                    a.test_r64_r64("rax", "rax")  # test rax,rax
                    a.jcc('ge', l_mod_ok)
                    a.add_r64_r64("rdx", "r11")  # add rdx,r11
                    a.mark(l_mod_ok)

                    a.mov_r64_r64("rax", "rdx")  # mov rax,rdx
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_INT)
                    a.jmp(l_done)

                # ---- float numeric path ----
                a.mark(l_float)

                a.mov_rax_r10()
                self.emit_to_double_xmm(0, l_fail)
                a.mov_rax_r11()
                self.emit_to_double_xmm(1, l_fail)

                if e.op == '-':
                    a.subsd_xmm_xmm("xmm0", "xmm1")  # subsd xmm0,xmm1
                elif e.op == '*':
                    a.mulsd_xmm_xmm("xmm0", "xmm1")  # mulsd xmm0,xmm1
                elif e.op == '%':
                    # float modulo with Python semantics: r = a - floor(a/b)*b
                    # divisor == 0 ?
                    a.xorpd_xmm_xmm("xmm2", "xmm2")  # xorpd xmm2,xmm2
                    a.ucomisd_xmm_xmm("xmm1", "xmm2")  # ucomisd xmm1,xmm2
                    a.jcc('e', l_fail)

                    # preserve dividend in xmm3
                    a.movapd_xmm_xmm("xmm3", "xmm0")  # movapd xmm3,xmm0

                    # q = a / b
                    a.divsd_xmm_xmm("xmm0", "xmm1")  # divsd xmm0,xmm1

                    # floor(q) into xmm2 (round down)
                    a.roundsd_xmm_xmm_imm8("xmm2", "xmm0", 1)  # roundsd xmm2,xmm0,1

                    # trunc(q) * b
                    a.mulsd_xmm_xmm("xmm2", "xmm1")  # mulsd xmm2,xmm1

                    # r = a - trunc(q)*b
                    a.subsd_xmm_xmm("xmm3", "xmm2")  # subsd xmm3,xmm2

                    # move result to xmm0
                    a.movapd_xmm_xmm("xmm0", "xmm3")  # movapd xmm0,xmm3

                self.emit_normalize_xmm0_to_value()
                a.jmp(l_done)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())
                a.mark(l_done)
                return

            # comparisons
            cmp_map = {'==': ('e', 'e'), '!=': ('ne', 'ne'), '<': ('l', 'b'), '<=': ('le', 'be'), '>': ('g', 'a'),
                       '>=': ('ge', 'ae'), }
            if e.op in cmp_map:
                lid = self.new_label_id()
                l_float = f"cmp_float_{lid}"
                l_fail = f"cmp_fail_{lid}"
                l_done = f"cmp_done_{lid}"

                int_cc, float_cc = cmp_map[e.op]

                # int fast-path if both tagged ints
                a.mov_rax_r10()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_float)
                a.mov_rax_r11()
                a.and_rax_imm8(7)
                a.cmp_rax_imm8(TAG_INT)
                a.jcc('ne', l_float)

                # compare encoded ints directly
                a.cmp_r64_r64("r10", "r11")  # cmp r10, r11
                a.setcc_al(int_cc)
                a.movzx_eax_al()
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_BOOL)
                a.jmp(l_done)

                # float numeric compare
                a.mark(l_float)
                a.mov_rax_r10()
                self.emit_to_double_xmm(0, l_fail)
                a.mov_rax_r11()
                self.emit_to_double_xmm(1, l_fail)
                a.ucomisd_xmm_xmm("xmm0", "xmm1")  # ucomisd xmm0,xmm1

                # Handle unordered (NaN) comparisons like Python:
                #   NaN == x  -> False
                #   NaN != x  -> True
                #   NaN <,<=,>,>= x -> False
                if e.op == '==':
                    # result = (ZF==1 and PF==0)
                    a.setcc_al('e')
                    a.setcc_r8("dl", "p")  # setp dl
                    a.xor_r8_imm8("dl", 1)  # xor dl,1
                    a.and_r8_r8("al", "dl")  # and al,dl
                elif e.op == '!=':
                    # result = (ZF==0 or PF==1)
                    a.setcc_al('ne')
                    a.setcc_r8("dl", "p")  # setp dl
                    a.or_r8_r8("al", "dl")  # or al,dl
                else:
                    # ordered compare; if unordered -> false
                    a.setcc_al(float_cc)
                    a.setcc_r8("dl", "p")  # setp dl
                    a.xor_r8_imm8("dl", 1)  # xor dl,1
                    a.and_r8_r8("al", "dl")  # and al,dl

                a.movzx_eax_al()
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_BOOL)
                a.jmp(l_done)

                # fallback
                a.mark(l_fail)
                if e.op in ('==', '!='):
                    # Full value equality (strings/arrays by content, numeric mix incl. bool).
                    # Special-case bytes here because older fn_val_eq versions don't know OBJ_BYTES.
                    eid = self.new_label_id()
                    l_lhs_not_bytes = f"eq_lhs_not_bytes_{eid}"
                    l_rhs_not_bytes = f"eq_rhs_not_bytes_{eid}"
                    l_bytes_only = f"eq_bytes_only_{eid}"
                    l_call_val = f"eq_call_val_{eid}"
                    l_done_eq = f"eq_done_{eid}"


                    # Enum equality extensions (== / !=):
                    # - enum == enum: compare ordinal (variant_id) only (cross-enum allowed)
                    # - enum == int: compare ordinal to int
                    # - enum == string/other: always false (or true for !=)
                    cc = 'e' if e.op == '==' else 'ne'
                    eeid = self.new_label_id()
                    l_no_enum = f"eq_no_enum_{eeid}"
                    l_lhs_enum = f"eq_lhs_enum_{eeid}"
                    l_rhs_enum = f"eq_rhs_enum_{eeid}"
                    l_enum_enum = f"eq_enum_enum_{eeid}"
                    l_enum_int = f"eq_enum_int_{eeid}"
                    l_int_enum = f"eq_int_enum_{eeid}"

                    # if lhs is enum -> l_lhs_enum
                    a.mov_rax_r10()
                    a.and_rax_imm8(7)
                    a.cmp_rax_imm8(TAG_ENUM)
                    a.jcc('e', l_lhs_enum)
                    # else if rhs is enum -> l_rhs_enum
                    a.mov_rax_r11()
                    a.and_rax_imm8(7)
                    a.cmp_rax_imm8(TAG_ENUM)
                    a.jcc('e', l_rhs_enum)
                    a.jmp(l_no_enum)

                    a.mark(l_lhs_enum)
                    # rhs enum?
                    a.mov_rax_r11()
                    a.and_rax_imm8(7)
                    a.cmp_rax_imm8(TAG_ENUM)
                    a.jcc('e', l_enum_enum)
                    # rhs int?
                    a.cmp_rax_imm8(TAG_INT)
                    a.jcc('e', l_enum_int)
                    # else: non-int rhs
                    a.xor_r32_r32('eax', 'eax')
                    if e.op == '!=':
                        a.inc_r32('eax')
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_BOOL)
                    a.jmp(l_done_eq)

                    a.mark(l_rhs_enum)
                    # lhs int?
                    a.mov_rax_r10()
                    a.and_rax_imm8(7)
                    a.cmp_rax_imm8(TAG_INT)
                    a.jcc('e', l_int_enum)
                    # else: non-int lhs
                    a.xor_r32_r32('eax', 'eax')
                    if e.op == '!=':
                        a.inc_r32('eax')
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_BOOL)
                    a.jmp(l_done_eq)

                    a.mark(l_enum_enum)
                    # compare ordinals (variant_id)
                    a.mov_r64_r64('r8', 'r10')
                    a.shr_r64_imm8('r8', 19)   # (v>>3)>>16
                    a.mov_r64_r64('r9', 'r11')
                    a.shr_r64_imm8('r9', 19)
                    a.cmp_r64_r64('r8', 'r9')
                    a.setcc_al(cc)
                    a.movzx_eax_al()
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_BOOL)
                    a.jmp(l_done_eq)

                    a.mark(l_enum_int)
                    # enum ordinal vs int
                    a.mov_r64_r64('r8', 'r10')
                    a.shr_r64_imm8('r8', 19)
                    a.mov_r64_r64('r9', 'r11')
                    a.sar_r64_imm8('r9', 3)
                    a.cmp_r64_r64('r8', 'r9')
                    a.setcc_al(cc)
                    a.movzx_eax_al()
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_BOOL)
                    a.jmp(l_done_eq)

                    a.mark(l_int_enum)
                    a.mov_r64_r64('r8', 'r10')
                    a.sar_r64_imm8('r8', 3)
                    a.mov_r64_r64('r9', 'r11')
                    a.shr_r64_imm8('r9', 19)
                    a.cmp_r64_r64('r8', 'r9')
                    a.setcc_al(cc)
                    a.movzx_eax_al()
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_BOOL)
                    a.jmp(l_done_eq)

                    a.mark(l_no_enum)

                    # --- check if lhs is bytes ---
                    a.mov_r64_r64('rax', 'r10')
                    a.mov_r64_r64('r9', 'rax')
                    a.and_r64_imm('r9', 7)
                    a.cmp_r64_imm('r9', TAG_PTR)
                    a.jcc('ne', l_lhs_not_bytes)
                    a.mov_r32_membase_disp('r9d', 'rax', 0)
                    a.cmp_r32_imm('r9d', OBJ_BYTES)
                    a.jcc('ne', l_lhs_not_bytes)

                    # lhs is bytes: check rhs is bytes
                    a.mov_r64_r64('rax', 'r11')
                    a.mov_r64_r64('r9', 'rax')
                    a.and_r64_imm('r9', 7)
                    a.cmp_r64_imm('r9', TAG_PTR)
                    a.jcc('ne', l_bytes_only)
                    a.mov_r32_membase_disp('r9d', 'rax', 0)
                    a.cmp_r32_imm('r9d', OBJ_BYTES)
                    a.jcc('ne', l_bytes_only)

                    # both bytes -> call fn_bytes_eq
                    a.mov_r64_r64('rcx', 'r10')
                    a.mov_r64_r64('rdx', 'r11')
                    a.call('fn_bytes_eq')
                    if e.op == '!=':
                        a.xor_r64_imm('rax', 8)  # invert encoded bool
                    a.jmp(l_done_eq)

                    # --- lhs not bytes ---
                    a.mark(l_lhs_not_bytes)
                    # if rhs is bytes => bytes_only
                    a.mov_r64_r64('rax', 'r11')
                    a.mov_r64_r64('r9', 'rax')
                    a.and_r64_imm('r9', 7)
                    a.cmp_r64_imm('r9', TAG_PTR)
                    a.jcc('ne', l_call_val)
                    a.mov_r32_membase_disp('r9d', 'rax', 0)
                    a.cmp_r32_imm('r9d', OBJ_BYTES)
                    a.jcc('e', l_bytes_only)

                    # neither bytes -> call fn_val_eq
                    a.mark(l_call_val)
                    a.mov_r64_r64('rcx', 'r10')
                    a.mov_r64_r64('rdx', 'r11')
                    a.call('fn_val_eq')
                    if e.op == '!=':
                        a.xor_r64_imm('rax', 8)
                    a.jmp(l_done_eq)

                    # one side bytes => (== false) or (!= true)
                    a.mark(l_bytes_only)
                    a.xor_r32_r32('eax', 'eax')
                    if e.op == '!=':
                        a.inc_r32('eax')
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_BOOL)

                    a.mark(l_done_eq)
                else:
                    # Strict void: ordered comparisons on void are runtime errors.
                    vidv = self.new_label_id()
                    l_nvoid = f"cmp_nvoid_{vidv}"
                    l_isvoid = f"cmp_isvoid_{vidv}"
                    a.mov_r64_r64("rax", "r10")
                    a.and_rax_imm8(7)
                    a.cmp_rax_imm8(TAG_VOID)
                    a.jcc('e', l_isvoid)
                    a.mov_r64_r64("rax", "r11")
                    a.and_rax_imm8(7)
                    a.cmp_rax_imm8(TAG_VOID)
                    a.jcc('ne', l_nvoid)
                    a.mark(l_isvoid)
                    if hasattr(self, 'emit_dbg_line'):
                        try:
                            self.emit_dbg_line(e)
                        except Exception:
                            pass
                    self._emit_make_error_const(ERR_VOID_OP, f"Cannot apply '{e.op}' to void")
                    self._emit_auto_errprop()
                    a.jmp(l_done)
                    a.mark(l_nvoid)
                    if hasattr(self, 'emit_dbg_line'):
                        try:
                            self.emit_dbg_line(e)
                        except Exception:
                            pass
                    self._emit_make_error_const(ERR_VOID_OP, f"Cannot apply '{e.op}' to non-numeric values")
                    self._emit_auto_errprop()

                # Fall through without replacing the earlier void-error skip
                # as the assembler's sole candidate for forward relaxation.
                a.mark(l_done)
                return

            raise self.error(f"Unsupported binary op: {e.op}", e)

        # -------- arrays --------

        if isinstance(e, ml.ArrayLit):
            # IMPORTANT: array literals can contain nested array literals.
            # Many helper/builtin calls clobber volatile registers (including r11),
            # so we must preserve the base pointer of the *outer* array across
            # element evaluation.
            n = len(e.items)
            imm_items: Optional[list[int]] = []
            for it in e.items:
                enc = self._opt_try_const_immediate_encoded(it)
                if enc is None:
                    imm_items = None
                    break
                imm_items.append(int(enc))
            size = 8 + n * 8
            # allocate bytes via fn_alloc(size)
            a.mov_rcx_imm32(size)
            a.call('fn_alloc')

            # An element may expand an inline function body.  Statement code in
            # that body is allowed to use r12/r13/r14 as scratch registers and
            # does not form an ABI call boundary that restores them.  A dirty
            # ExprValueTemp is spilled before calls, but keeping ``tmp.reg`` set
            # would make the reload below prefer a subsequently clobbered
            # register over its valid, published home slot.  Keep managed array
            # bases in the shadow-rooted stack slot for the entire arbitrary
            # element evaluation instead.
            base_tmp = self.alloc_expr_value_temp(prefer_reg=False)
            self.expr_value_temp_store_rax(base_tmp)

            # base pointer in r11 for header writes
            a.mov_r11_rax()

            # header: type/len
            a.mov_membase_disp_imm32("r11", 0, OBJ_ARRAY_IMM if imm_items is not None else OBJ_ARRAY, qword=False)
            # mov dword [r11+4], n
            a.mov_membase_disp_imm32("r11", 4, n, qword=False)

            # fill elements
            if imm_items is not None:
                for i, enc in enumerate(imm_items):
                    a.mov_rax_imm64(enc)
                    self.expr_value_temp_load("r11", base_tmp)
                    disp = 8 + i * 8
                    a.mov_membase_disp_r64("r11", disp, "rax")
            else:
                for i, it in enumerate(e.items):
                    self.emit_expr(it)
                    # restore outer base pointer into r11 (do NOT clobber rax)
                    self.expr_value_temp_load("r11", base_tmp)
                    disp = 8 + i * 8
                    # mov [r11+disp32], rax
                    a.mov_membase_disp_r64("r11", disp, "rax")

            # return ptr in rax
            self.expr_value_temp_load("rax", base_tmp)
            self.free_expr_value_temp(base_tmp)
            return

        if isinstance(e, ml.Index):
            self._validate_statically_known_index(e)
            fast_index = self._opt_known_index_plan(e)
            if isinstance(fast_index, dict):
                self._opt_emit_known_index(e, fast_index)
                return

            lid = self.new_label_id()
            l_arr = f"idx_arr_{lid}"
            l_bytes = f"idx_bytes_{lid}"
            l_str = f"idx_str_{lid}"
            l_bad_target = f"idx_bad_target_{lid}"
            l_oob = f"idx_oob_{lid}"
            l_done = f"idx_done_{lid}"

            # eval target
            self.emit_expr(e.target)

            # Strict void: indexing void is a runtime error.
            vid = self.new_label_id()
            l_nvoid = f"idx_nvoid_{vid}"
            a.mov_r64_r64("r10", "rax")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_VOID)
            a.jcc("ne", l_nvoid)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            self._emit_make_error_const(ERR_VOID_OP, "Cannot index void")
            self._emit_auto_errprop()
            a.jmp(l_done)
            a.mark(l_nvoid)

            # Index expressions can nest calls and helper paths on both the
            # target and index sides. Keep the generic base value in a rooted
            # stack home here; the register-backed temp allocator stays enabled
            # for narrower safe hotspots.
            base_off = self.alloc_expr_temps(8)
            # NOTE: Some nested emitters (notably inline expansion cleanup)
            # may temporarily restore expr_temp_top to an earlier checkpoint.
            # That can break LIFO freeing here and cause us to clear the *wrong*
            # slot (e.g. clobbering an outer binary-op spill). We compute the
            # expected top *from the returned offset* and pin expr_temp_top to
            # at least that value before/after emitting the index expression.
            try:
                need_top = int(base_off - int(getattr(self, 'expr_temp_base', 0) or 0) + 8)
            except Exception:
                need_top = None
            try:
                if isinstance(need_top, int):
                    cur_top0 = int(getattr(self, 'expr_temp_top', 0) or 0)
                    if cur_top0 < need_top:
                        self.expr_temp_top = need_top
            except Exception:
                pass
            a.mov_rsp_disp32_rax(base_off)

            # eval index
            self.emit_expr(e.index)

            # Pin expr_temp_top so freeing `base_off` cannot underflow into
            # outer allocations.
            try:
                if isinstance(need_top, int):
                    cur_top1 = int(getattr(self, 'expr_temp_top', 0) or 0)
                    if cur_top1 < need_top:
                        self.expr_temp_top = need_top
            except Exception:
                pass

            # Strict void: using void as index is a runtime error.
            vid2 = self.new_label_id()
            l_iok = f"idx_iok_{vid2}"
            a.mov_r64_r64("r10", "rax")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_VOID)
            a.jcc("ne", l_iok)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            self._emit_make_error_const(ERR_VOID_OP, "Cannot use void as index")
            self._emit_auto_errprop()
            # IMPORTANT: Do not call free_expr_temps() here.
            # Codegen is linear and will also emit the non-void path below,
            # which frees the same spill slot. Freeing in both branches causes
            # compile-time expr_temp underflow and corrupts outer allocations
            # (e.g. a[i] ^ b[i]). We only clear the spill slot at runtime.
            a.mov_membase_disp_imm32("rsp", base_off, enc_void(), qword=True)
            a.jmp(l_done)
            a.mark(l_iok)

            # Strict type: index must be TAG_INT
            vid3 = self.new_label_id()
            l_int_idx = f"idx_intidx_{vid3}"
            a.mov_r64_r64("r10", "rax")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_INT)
            a.jcc('e', l_int_idx)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            self._emit_make_error_const(ERR_INDEX_TYPE, "Index must be an int")
            self._emit_auto_errprop()
            a.mov_membase_disp_imm32("rsp", base_off, enc_void(), qword=True)
            a.jmp(l_done)
            a.mark(l_int_idx)

            # rcx = decoded index
            a.mov_r64_r64("rcx", "rax")
            a.sar_r64_imm8("rcx", 3)

            # restore target -> r11
            a.mov_r64_membase_disp("r11", "rsp", base_off)

            # free temp (clobbers RAX only, safe here)
            self.free_expr_temps(8)

            # --- safety: target must be TAG_PTR and non-null ---
            a.mov_r64_r64("r10", "r11")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_PTR)  # TAG_PTR == 0
            a.jcc("ne", l_bad_target)
            a.test_r64_r64("r11", "r11")
            a.jcc("e", l_bad_target)

            # dispatch by obj type
            a.movzx_r32_membase_disp("edx", "r11", 0)  # type
            a.cmp_r32_imm("edx", OBJ_ARRAY)
            a.jcc('e', l_arr)
            a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
            a.jcc('e', l_arr)
            a.cmp_r32_imm("edx", OBJ_STRING)
            a.jcc('e', l_str)
            a.cmp_r32_imm("edx", OBJ_BYTES)
            a.jcc('e', l_bytes)
            a.jmp(l_bad_target)

            # ---- array indexing ----
            a.mark(l_arr)
            a.mov_r32_membase_disp("edx", "r11", 4)  # len
            # support negative indices: if idx < 0 => idx += len
            l_a_ok = f"idx_a_ok_{lid}"
            a.cmp_r64_imm("rcx", 0)
            a.jcc('ge', l_a_ok)
            a.add_r64_r64("rcx", "rdx")
            a.mark(l_a_ok)
            # bounds check after normalization
            a.cmp_r64_r64("rcx", "rdx")
            # A still-negative index is unsigned-above every valid length.
            a.jcc('ae', l_oob)
            a.mov_r64_mem_bis("rax", "r11", "rcx", 8, 8)
            a.jmp(l_done)

            # ---- bytes indexing -> int (0..255) ----
            a.mark(l_bytes)
            a.mov_r32_membase_disp("edx", "r11", 4)  # len
            # support negative indices: if idx < 0 => idx += len
            l_b_ok = f"idx_b_ok_{lid}"
            a.cmp_r64_imm("rcx", 0)
            a.jcc('ge', l_b_ok)
            a.add_r64_r64("rcx", "rdx")
            a.mark(l_b_ok)
            # bounds check after normalization
            a.cmp_r64_r64("rcx", "rdx")
            a.jcc('ae', l_oob)

            # addr = r11 + 8 + i
            a.mov_r64_r64("rax", "r11")
            a.add_r64_r64("rax", "rcx")
            a.add_rax_imm8(8)

            # eax = byte [rax]
            a.movzx_r32_membase_disp("eax", "rax", 0)
            # tag int
            a.shl_rax_imm8(3)
            a.or_rax_imm8(TAG_INT)
            a.jmp(l_done)

            # ---- string indexing -> cached 1-char string ----
            a.mark(l_str)
            a.mov_r32_membase_disp("edx", "r11", 4)  # len
            # support negative indices: if idx < 0 => idx += len
            l_s_ok = f"idx_s_ok_{lid}"
            a.cmp_r64_imm("rcx", 0)
            a.jcc('ge', l_s_ok)
            a.add_r64_r64("rcx", "rdx")
            a.mark(l_s_ok)
            # bounds check after normalization
            a.cmp_r64_r64("rcx", "rdx")
            a.jcc('ae', l_oob)

            a.mov_r64_r64("rax", "r11")
            a.add_r64_r64("rax", "rcx")
            a.add_rax_imm8(8)
            a.movzx_r32_membase_disp("eax", "rax", 0)
            a.lea_r11_rip("obj_char_table")
            a.shl_rax_imm8(4)
            a.add_r64_r64("rax", "r11")
            a.jmp(l_done)

            # ---- error paths ----
            a.mark(l_bad_target)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            self._emit_make_error_const(ERR_INDEX_TARGET_TYPE, "Indexing requires array, string, or bytes")
            self._emit_auto_errprop()
            a.jmp(l_done)

            a.mark(l_oob)
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass
            self._emit_make_error_const(ERR_INDEX_OOB, "Array index out of bounds")
            self._emit_auto_errprop()

            a.mark(l_done)
            return

        # -------- builtin calls --------

        if isinstance(e, ml.Call):
            # Update debug line for this call expression so errors created in builtins
            # can report the exact callsite.
            if hasattr(self, 'emit_dbg_line'):
                try:
                    self.emit_dbg_line(e)
                except Exception:
                    pass

            callee_expr = getattr(e, 'callee', None)
            if callee_expr is None:
                callee_expr = getattr(e, 'func', None)

            if isinstance(callee_expr, ml.Member):
                static_target = self._qname_of(callee_expr, len(e.args))
                if static_target is not None:
                    method_name = static_target.rsplit(".", 1)[-1]
                    if method_name.startswith("__ml_overload$"):
                        callee_expr.name = method_name

            # Native Thread object methods. They intentionally share the member-call
            # spelling with user structs but dispatch by the reserved OBJ_THREAD id.
            if (isinstance(callee_expr, ml.Member) and self._qname_of(callee_expr) is None
                    and not skip_thread_method):
                mname = str(getattr(callee_expr, 'name', getattr(callee_expr, 'field', '')) or '')
                thread_methods = {
                    'Start': ((0, 1), 'fn_thread_start'),
                    'Stop': (0, 'fn_thread_stop'),
                    'Join': ((0, 1), 'fn_thread_join'),
                    'Status': (0, 'fn_thread_status'),
                    'IsAlive': (0, 'fn_thread_alive'),
                    'Id': (0, 'fn_thread_id'),
                    'LogicalId': (0, 'fn_thread_logical_id'),
                    'SetLogicalId': (1, 'fn_thread_set_logical_id'),
                    'Result': (0, 'fn_thread_result'),
                    'Close': (0, 'fn_thread_close'),
                }
                tgt = getattr(callee_expr, 'target', getattr(callee_expr, 'obj', None))
                known_type = self._opt_expr_known_type(tgt)
                # Concrete user types retain normal named/default argument normalization.
                if (mname in thread_methods
                        and not (isinstance(known_type, str) and known_type.startswith('struct:'))):
                    arity_spec, helper = thread_methods[mname]
                    args = list(getattr(e, 'args', []) or [])
                    arg_names = list(getattr(e, 'arg_names', []) or [])
                    named = any(name is not None for name in arg_names)
                    allowed = arity_spec if isinstance(arity_spec, tuple) else (arity_spec,)
                    total = 1 + len(args)
                    base = self.alloc_expr_temps(total * 8)
                    self.emit_expr(tgt)
                    a.mov_rsp_disp32_rax(base)
                    for i, aa in enumerate(args):
                        self.emit_expr(aa)
                        a.mov_rsp_disp32_rax(base + (i + 1) * 8)

                    fid = self.new_label_id()
                    l_fallback = f'thread_method_fallback_{fid}'
                    l_bad_timeout = f'thread_method_bad_timeout_{fid}'
                    l_done = f'thread_method_done_{fid}'
                    a.mov_r64_membase_disp('rcx', 'rsp', base)
                    a.mov_r64_r64('r11', 'rcx')
                    a.and_r64_imm('r11', 7)
                    a.cmp_r64_imm('r11', TAG_PTR)
                    a.jcc('ne', l_fallback)
                    a.test_r64_r64('rcx', 'rcx')
                    a.jcc('e', l_fallback)
                    a.mov_r32_membase_disp('r11d', 'rcx', 0)
                    a.cmp_r32_imm('r11d', OBJ_THREAD)
                    a.jcc('ne', l_fallback)

                    # The spelling alone does not establish a Thread receiver.
                    # Signature errors belong only to the OBJ_THREAD branch.
                    if named:
                        self._emit_make_error_const(
                            ERR_CALL_NOT_CALLABLE,
                            f"Thread.{mname} does not accept named arguments")
                    elif len(args) not in allowed:
                        allowed_s = ' or '.join(str(x) for x in allowed)
                        self._emit_make_error_const(
                            ERR_CALL_NOT_CALLABLE,
                            f"Thread.{mname} expects {allowed_s} arguments, got {len(args)}")
                    else:
                        if mname == 'Start':
                            if args:
                                a.mov_r64_membase_disp('rdx', 'rsp', base + 8)
                                a.mov_r32_imm32('r8d', 1)
                            else:
                                a.mov_r64_imm64('rdx', enc_void())
                                a.xor_r32_r32('r8d', 'r8d')
                        elif mname == 'SetLogicalId':
                            a.mov_r64_membase_disp('rdx', 'rsp', base + 8)
                        elif mname == 'Join':
                            if args:
                                a.mov_r64_membase_disp('rdx', 'rsp', base + 8)
                                a.mov_r64_r64('r11', 'rdx')
                                a.and_r64_imm('r11', 7)
                                a.cmp_r64_imm('r11', TAG_INT)
                                a.jcc('ne', l_bad_timeout)
                                a.sar_r64_imm8('rdx', 3)
                                a.cmp_r64_imm('rdx', 0)
                                a.jcc('l', l_bad_timeout)
                                a.cmp_r64_imm('rdx', 0x7FFFFFFF)
                                a.jcc('g', l_bad_timeout)
                            else:
                                a.mov_r32_imm32('edx', 0xFFFFFFFF)
                        a.call(helper)
                    a.jmp(l_done)
                    a.mark(l_bad_timeout)
                    self._emit_make_error_const(
                        ERR_CALL_NOT_CALLABLE,
                        'Thread.Join timeout must be an integer in range 0..2147483647')
                    a.jmp(l_done)
                    a.mark(l_fallback)
                    # Preserve left-to-right, exactly-once evaluation while
                    # reusing ordinary struct and native semantic dispatch.
                    receiver = ml.DeferredCapture(base)
                    captured_args = [ml.DeferredCapture(base + (i + 1) * 8)
                                     for i in range(len(args))]
                    fallback = ml.Call(ml.Member(receiver, mname), captured_args, arg_names)
                    for attr in ('_pos', '_filename'):
                        if hasattr(e, attr):
                            setattr(fallback, attr, getattr(e, attr))
                        if hasattr(callee_expr, attr):
                            setattr(fallback.callee, attr, getattr(callee_expr, attr))
                    self.emit_expr(fallback, skip_thread_method=True)
                    a.mark(l_done)
                    self._emit_auto_errprop()
                    self.free_expr_temps(total * 8)
                    return

            # --- OOP-style struct methods: obj.method(args...)  (implicit `this`) ---
            # Compiled as dynamic dispatch on receiver.struct_id -> direct call of the hoisted method function.
            if isinstance(callee_expr, ml.Member) and self._qname_of(callee_expr, len(e.args)) is None:
                mname = getattr(callee_expr, 'name', None)
                if mname is None:
                    mname = getattr(callee_expr, 'field', None)
                mname = str(mname) if mname is not None else None

                tgt = getattr(callee_expr, 'target', None)
                if tgt is None:
                    tgt = getattr(callee_expr, 'obj', None)

                dynamic_dispatch = shared_runtime.dynamic_dispatch(self)
                if mname and ((getattr(self, 'struct_methods', {}) or {})
                              or native_semantics.active(self) or dynamic_dispatch):
                    args = list(getattr(e, 'args', []) or [])

                    # Type flow can prove the concrete receiver for locals that
                    # retain a struct-constructor fact. In that case the runtime
                    # tag/type checks, struct-id dispatch and polymorphic cache
                    # are all redundant. Besides being a cheaper direct call,
                    # this also exposes small `function inline` methods to the
                    # existing source-level inliner.
                    known_type = self._opt_expr_known_type(tgt)
                    known_qname = (known_type.split(':', 1)[1]
                                   if isinstance(known_type, str) and known_type.startswith('struct:') else None)
                    methods = (getattr(self, 'struct_methods', {}) or {}).get(known_qname, {})
                    overload_prefix = f"__ml_overload${mname}$"
                    overload = methods.get(overload_prefix + str(len(args)))
                    known_method = overload or methods.get(mname)
                    if known_method is None and any(name.startswith(overload_prefix) for name in methods):
                        raise self.error(f"No overload of '{mname}' accepts {len(args)} arguments", e)
                    known_def = ((getattr(self, 'user_functions', {}) or {}).get(known_method)
                                 if known_method is not None else None)
                    if known_def is not None:
                        args = self._normalize_declared_call_args(e, known_def, implicit=1)
                        self._strict_check_call(e, known_def, args, 1)
                        setattr(e, 'args', args)
                        if hasattr(e, 'arg_names'):
                            setattr(e, 'arg_names', [None] * len(args))
                    elif any(name is not None for name in list(getattr(e, 'arg_names', []) or [])):
                        raise self.error("Named method arguments require a statically known struct receiver", e)
                    total = 1 + len(args)  # receiver + normalized explicit args
                    if native_semantics.active(self) and not mname.startswith("__ml_method$"):
                        self._emit_native_semantic_call(f'method:{mname}:{len(args)}', [tgt] + args, e)
                        return
                    polymorphic_known = known_qname in (getattr(self, 'polymorphic_class_names', set()) or set())
                    # The receiver type selects an overload set. The dispatcher
                    # still calls the selected signature virtually.
                    if (known_def is not None and (overload or not polymorphic_known) and not dynamic_dispatch
                            and len(list(getattr(known_def, 'params', []) or [])) == total):
                        inline_used = int((getattr(self, '_inline_emitted_bytes', {}) or {}).get(known_method, 0) or 0)
                        if not self.debug_info and inline_used < self._pgo_inline_budget(known_method) and known_method in (getattr(self, 'inline_functions', {}) or {}):
                            inline_call = ml.Call(callee_expr, [tgt] + args)
                            for attr in ('_pos', '_filename'):
                                if hasattr(e, attr):
                                    setattr(inline_call, attr, getattr(e, attr))
                            self._emit_inline_call(inline_call, str(known_method))
                            self._emit_auto_errprop()
                            return

                        base = self.alloc_expr_temps(total * 8)
                        self.emit_expr(tgt)
                        a.mov_rsp_disp32_rax(base)
                        for i, aa in enumerate(args):
                            self.emit_expr(aa)
                            a.mov_rsp_disp32_rax(base + (i + 1) * 8)

                        call_regs = ('rcx', 'rdx', 'r8', 'r9')
                        for i in range(min(total, 4)):
                            a.mov_r64_membase_disp(call_regs[i], 'rsp', base + i * 8)
                        for i in range(4, total):
                            a.mov_r64_membase_disp('r11', 'rsp', base + i * 8)
                            a.mov_membase_disp_r64('rsp', 0x20 + (i - 4) * 8, 'r11')

                        a.mov_r64_imm64('r10', enc_void())
                        a.call(f'fn_user_{known_method}')
                        self._emit_auto_errprop()
                        self.free_expr_temps(total * 8)
                        for i in range(4, total):
                            a.mov_membase_disp_imm32('rsp', 0x20 + (i - 4) * 8, enc_void(), qword=True)
                        return

                    # Candidates: structs that implement this method with matching arity.
                    candidates = (getattr(self, 'method_candidates', {}) or {}).get((mname, total), [])

                    interface_call = (mname, len(args)) in getattr(ml, 'LANGUAGE_INTERFACE_METHODS', ())
                    if candidates or (dynamic_dispatch and interface_call):
                        a = self.asm
                        fid = self.new_label_id()
                        l_fail = f"mcall_fail_{fid}"
                        l_done = f"mcall_done_{fid}"
                        l_ic_try1 = f"mcall_ic_try1_{fid}"
                        l_ic_miss = f"mcall_ic_miss_{fid}"
                        cache_sid0_lbl = f"mcall_ic_sid0_{fid}"
                        cache_pad0_lbl = f"mcall_ic_sid0pad_{fid}"
                        cache_code0_lbl = f"mcall_ic_code0_{fid}"
                        cache_sid1_lbl = f"mcall_ic_sid1_{fid}"
                        cache_pad1_lbl = f"mcall_ic_sid1pad_{fid}"
                        cache_code1_lbl = f"mcall_ic_code1_{fid}"
                        # Small closed method sets use direct calls without a
                        # writable cache; larger sets retain the two-entry PIC.
                        if len(candidates) > 2:
                            self.data.pad_align(8)
                            self.data.add_u32(cache_sid0_lbl, 0xFFFFFFFF)
                            self.data.add_u32(cache_pad0_lbl, 0)
                            self.data.add_u64(cache_code0_lbl, 0)
                            self.data.add_u32(cache_sid1_lbl, 0xFFFFFFFF)
                            self.data.add_u32(cache_pad1_lbl, 0)
                            self.data.add_u64(cache_code1_lbl, 0)

                        base = self.alloc_expr_temps(total * 8)

                        # Evaluate receiver + args into temp slots (left-to-right).
                        self.emit_expr(tgt)
                        a.mov_rsp_disp32_rax(base)
                        for i, aa in enumerate(args):
                            self.emit_expr(aa)
                            a.mov_rsp_disp32_rax(base + (i + 1) * 8)

                        # Marshal args (rcx, rdx, r8, r9, then stack at rsp+0x20).
                        if total >= 1:
                            a.mov_r64_membase_disp("rcx", "rsp", base + 0 * 8)
                        if total >= 2:
                            a.mov_r64_membase_disp("rdx", "rsp", base + 1 * 8)
                        if total >= 3:
                            a.mov_r64_membase_disp("r8", "rsp", base + 2 * 8)
                        if total >= 4:
                            a.mov_r64_membase_disp("r9", "rsp", base + 3 * 8)
                        # Arguments beyond the preallocated outgoing slots may
                        # overlap a caller's live stack arguments. Match the
                        # native backend's save/restore before using that space.
                        dyn_stack_save_count = max(0, total - 8)
                        dyn_stack_save_off = 0
                        dyn_stack_save_alloc = False
                        if dyn_stack_save_count:
                            dyn_stack_save_off = self.alloc_expr_temps(dyn_stack_save_count * 8)
                            if isinstance(dyn_stack_save_off, int) and dyn_stack_save_off > 0:
                                dyn_stack_save_alloc = True
                                for i in range(dyn_stack_save_count):
                                    a.mov_r64_membase_disp("r10", "rsp", 0x40 + i * 8)
                                    a.mov_membase_disp_r64("rsp", dyn_stack_save_off + i * 8, "r10")
                            else:
                                dyn_stack_save_count = 0
                        if total > 4:
                            for i in range(4, total):
                                a.mov_r64_membase_disp("r10", "rsp", base + i * 8)
                                disp = 0x20 + (i - 4) * 8
                                a.mov_membase_disp_r64("rsp", disp, "r10")

                        # Load receiver into r11 and validate it's a struct; load struct_id into r10d.
                        a.mov_r64_membase_disp("r11", "rsp", base)
                        a.mov_r64_r64("r10", "r11")
                        a.and_r64_imm("r10", 7)
                        a.cmp_r64_imm("r10", TAG_PTR)
                        a.jcc("ne", l_fail)

                        a.mov_r32_membase_disp("r10d", "r11", 0)
                        a.cmp_r32_imm("r10d", OBJ_STRUCT)
                        a.jcc("ne", l_fail)

                        a.mov_r32_membase_disp("r10d", "r11", 4)  # struct_id

                        if dynamic_dispatch:
                            l_static = f'mcall_static_{fid}'
                            a.cmp_r32_imm('r10d', shared_runtime.DYNAMIC_TYPE_FIRST)
                            a.jcc('b', l_static)
                            a.cmp_r32_imm('r10d', shared_runtime.DYNAMIC_TYPE_LIMIT)
                            a.jcc('ae', l_static)
                            shared_runtime.emit_dynamic_lookup(self, f's:method:{mname}:{len(args)}', 'r10')
                            a.test_r64_r64('rax', 'rax')
                            a.jcc('e', l_fail)
                            for i, register in enumerate(('rcx', 'rdx', 'r8', 'r9')[:total]):
                                a.mov_r64_membase_disp(register, 'rsp', base + i * 8)
                            a.mov_r64_imm64('r10', enc_void())
                            a.call_rax()
                            a.jmp(l_done)
                            a.mark(l_static)

                        # Native module type IDs are relocated at attach time.
                        # Their runtime order need not match the compile-time
                        # ordering used by the balanced search below.
                        if len(candidates) <= 2 or self.native_module_mode:
                            for index, (sid, fn_qn) in enumerate(candidates):
                                last = index == len(candidates) - 1
                                next_label = (l_fail if last else f"mcall_small_next_{fid}_{index}")
                                native_semantics.type_cmp(self, 'r10d', 'struct', sid)
                                a.jcc("ne", next_label)
                                a.mov_r64_imm64("r10", enc_void())
                                a.call(f"fn_user_{fn_qn}")
                                a.jmp(l_done)
                                if not last:
                                    a.mark(next_label)
                        else:
                            # Small polymorphic inline cache: primary + secondary struct_id/code pair.
                            a.mov_eax_rip_dword(cache_sid0_lbl)
                            a.cmp_r32_r32("r10d", "eax")
                            a.jcc("ne", l_ic_try1)
                            a.mov_rax_rip_qword(cache_code0_lbl)
                            a.test_r64_r64("rax", "rax")
                            a.jcc("e", l_ic_try1)
                            a.mov_r64_imm64("r10", enc_void())
                            a.call_rax()
                            a.jmp(l_done)

                            a.mark(l_ic_try1)
                            a.mov_eax_rip_dword(cache_sid1_lbl)
                            a.cmp_r32_r32("r10d", "eax")
                            a.jcc("ne", l_ic_miss)
                            a.mov_rax_rip_qword(cache_code1_lbl)
                            a.test_r64_r64("rax", "rax")
                            a.jcc("e", l_ic_miss)
                            a.mov_r64_imm64("r10", enc_void())
                            a.call_rax()
                            a.jmp(l_done)

                            a.mark(l_ic_miss)
                            # Keep the two hot receiver types in the inline cache;
                            # use a balanced search for all remaining class IDs.
                            def emit_candidate_search(entries):
                                if not entries:
                                    a.jmp(l_fail)
                                    return
                                middle = len(entries) // 2
                                sid = entries[middle][0]
                                native_semantics.type_cmp(self, 'r10d', 'struct', sid)
                                a.jcc("e", f"mcall_case_{fid}_{sid}")
                                left = entries[:middle]
                                right = entries[middle + 1:]
                                left_label = f"mcall_left_{fid}_{sid}" if left else l_fail
                                a.jcc("l", left_label)
                                emit_candidate_search(right)
                                if left:
                                    a.mark(left_label)
                                    emit_candidate_search(left)

                            emit_candidate_search(candidates)

                            for sid, fn_qn in candidates:
                                l_case = f"mcall_case_{fid}_{sid}"
                                a.mark(l_case)
                                a.mov_eax_rip_dword(cache_sid0_lbl)
                                a.mov_rip_dword_eax(cache_sid1_lbl)
                                a.mov_rax_rip_qword(cache_code0_lbl)
                                a.mov_rip_qword_rax(cache_code1_lbl)
                                a.mov_r32_r32("eax", "r10d")
                                a.mov_rip_dword_eax(cache_sid0_lbl)
                                a.lea_rax_rip(f"fn_user_{fn_qn}")
                                a.mov_rip_qword_rax(cache_code0_lbl)
                                a.mov_r64_imm64("r10", enc_void())  # closure env (top-level methods)
                                a.call(f"fn_user_{fn_qn}")
                                a.jmp(l_done)

                        a.mark(l_fail)
                        self._emit_make_error_const(ERR_METHOD_NOT_FOUND,
                                                    f"No matching method '{mname}' for receiver")

                        a.mark(l_done)
                        self._emit_auto_errprop()

                        # --- GC safety: clear temps + outgoing stack args ---
                        if dyn_stack_save_count:
                            for i in range(dyn_stack_save_count):
                                a.mov_r64_membase_disp("r10", "rsp", dyn_stack_save_off + i * 8)
                                a.mov_membase_disp_r64("rsp", 0x40 + i * 8, "r10")
                            if dyn_stack_save_alloc:
                                self.free_expr_temps(dyn_stack_save_count * 8)
                        self.free_expr_temps(total * 8)

                        void_imm = enc_void()
                        if total > 4:
                            for i in range(4, total):
                                disp = 0x20 + (i - 4) * 8
                                a.mov_membase_disp_imm32("rsp", disp, void_imm, qword=True)

                        return

            callee_name = self._qname_of(callee_expr, len(e.args)) if callee_expr is not None else None
            if callee_name is not None:
                callee_name = self._apply_import_alias(str(callee_name))
                if (callee_name in self.struct_fields
                        or callee_name == 'toFloat'):
                    binding = self.resolve_binding(callee_name)
                    if binding is not None and getattr(binding, 'kind', None) != 'global':
                        # The lexical value selects the call, including when
                        # it shares a spelling with a builtin or constructor.
                        callee_name = None

            # --- Type-qualified helper calls for struct instance methods (no `this` usage) ---
            # Allow calling an instance method through the struct type name without passing a
            # receiver, *if* the method body never references `this`. Example:
            #   struct S
            #     function helper(x) return x+1 end function
            #     static function f(x) return S.helper(x) end function
            #   end struct
            # This is compiled by injecting a dummy receiver value as the implicit first arg.
            # We use `void` (not a null pointer) so that if a `this` access slips through,
            # runtime errors are safer than a null dereference.
            call_args = list(getattr(e, 'args', []) or [])
            raw_class_constructor = (list(getattr(e, 'arg_names', []) or [])[:1] == ['__ml_raw_ctor$'])
            if raw_class_constructor:
                e.arg_names = [None] * len(call_args)

            # Normalize the extended call syntax before any direct-call fast
            # path sees it. The physical ABI remains fixed-arity; a variadic
            # tail is passed as one ordinary MiniLang array.
            if callee_name is not None and callee_name in (getattr(self, 'user_functions', {}) or {}):
                binding = None
                try:
                    binding = self.resolve_binding(callee_name)
                except Exception:
                    binding = None
                if ((binding is None or getattr(binding, 'kind', None) == 'global')
                        and not self._is_declared_instance_method(str(callee_name))):
                    declared_fn = self.user_functions.get(callee_name)
                    call_args = self._normalize_declared_call_args(e, declared_fn)
                    if callee_name not in self.mutable_user_functions:
                        self._strict_check_call(e, declared_fn, call_args, 0)
                    setattr(e, 'args', call_args)
                    if hasattr(e, 'arg_names'):
                        setattr(e, 'arg_names', [None] * len(call_args))

            elif any(name is not None for name in list(getattr(e, 'arg_names', []) or [])):
                # Struct constructors can use field names directly. Dynamic
                # functions and native builtins have no stable parameter names.
                if callee_name in (getattr(self, 'class_constructor_arities', {}) or {}):
                    pass  # The class constructor signature is normalized below.
                elif callee_name is not None and callee_name in (getattr(self, 'struct_fields', {}) or {}):
                    fields = list(self.struct_fields.get(callee_name) or [])
                    values = [None] * len(fields)
                    names = list(getattr(e, 'arg_names', []) or [])
                    next_pos = 0
                    for value, name in zip(call_args, names):
                        if name is None:
                            while next_pos < len(values) and values[next_pos] is not None:
                                next_pos += 1
                            if next_pos >= len(values):
                                raise self.error(f"Struct {callee_name} received too many arguments", e)
                            values[next_pos] = value
                            next_pos += 1
                        else:
                            if name not in fields:
                                raise self.error(f"Unknown field argument '{name}' for struct {callee_name}", e)
                            index = fields.index(name)
                            if values[index] is not None:
                                raise self.error(f"Field argument '{name}' was supplied more than once", e)
                            values[index] = value
                    defaults = list((getattr(self, 'struct_field_defaults', {}) or {}).get(callee_name, []) or [])
                    for i, value in enumerate(values):
                        if value is None and i < len(defaults) and defaults[i] is not None:
                            values[i] = self._declared_default_expr(defaults[i], callee_name + '.__default__')
                    missing = [fields[i] for i, value in enumerate(values) if value is None]
                    if missing:
                        raise self.error(f"Missing field argument '{missing[0]}' for struct {callee_name}", e)
                    call_args = values
                    setattr(e, 'args', call_args)
                    setattr(e, 'arg_names', [None] * len(call_args))
                else:
                    raise self.error("Named arguments require a directly resolved MiniLang function or struct", e)

            # Thread(function[, logicalId]): real OS thread over the shared heap.
            # Entry points are capture-free and accept zero or one parameter.
            if callee_name == 'Thread':
                if len(call_args) not in (1, 2):
                    raise self.error(f"Thread expects 1 function and an optional logical id, got {len(call_args)} arguments", e)
                fn_qn = self._qname_of(call_args[0])
                fn_def = (getattr(self, 'user_functions', {}) or {}).get(str(fn_qn)) if fn_qn else None
                if fn_def is None:
                    raise self.error('Thread expects a top-level function name', call_args[0])
                entry_arity = len(getattr(fn_def, 'params', []) or [])
                if entry_arity > 1:
                    raise self.error(f"Thread entry function '{fn_qn}' must have zero or one parameter", call_args[0])
                if getattr(fn_def, '_ml_captures', set()):
                    raise self.error(f"Thread entry function '{fn_qn}' must not capture local variables", call_args[0])
                code_name = getattr(fn_def, '_ml_codegen_name', fn_qn)
                if len(call_args) == 2:
                    self.emit_expr(call_args[1])
                    a.mov_r64_r64('r8', 'rax')
                else:
                    a.mov_r64_imm64('r8', enc_void())
                a.lea_rax_rip(f'fn_user_{code_name}')
                a.mov_r64_r64('rcx', 'rax')
                a.mov_r32_imm32('edx', entry_arity)
                a.call('fn_thread_new')
                return

            if callee_name == 'threadStopRequested':
                if call_args:
                    raise self.error('threadStopRequested expects no arguments', e)
                a.call('fn_thread_stop_requested')
                return

            if callee_name == 'threadLogicalId':
                if call_args:
                    raise self.error('threadLogicalId expects no arguments', e)
                a.call('fn_thread_current_logical_id')
                return

            if callee_name == 'threadSleep':
                if len(call_args) != 1:
                    raise self.error(f"threadSleep expects 1 argument, got {len(call_args)}", e)
                self.emit_expr(call_args[0])
                lid = self.new_label_id()
                l_type_ok = f'thsleep_type_ok_{lid}'
                l_bad_range = f'thsleep_bad_range_{lid}'
                l_done = f'thsleep_done_{lid}'
                a.mov_r64_r64('r11', 'rax')
                a.and_r64_imm('r11', 7)
                a.cmp_r64_imm('r11', TAG_INT)
                a.jcc('e', l_type_ok)
                self._emit_make_error_const(ERR_CALL_NOT_CALLABLE, 'threadSleep expects an integer millisecond value')
                self._emit_auto_errprop()
                a.jmp(l_done)
                a.mark(l_type_ok)
                a.sar_rax_imm8(3)
                a.cmp_r64_imm('rax', 0)
                a.jcc('l', l_bad_range)
                a.cmp_r64_imm('rax', 0x7FFFFFFF)
                a.jcc('g', l_bad_range)
                a.mov_r32_r32('r12d', 'eax')
                self.emit_gc_release_handoffs()
                threaded_native = bool(getattr(self, 'native_threads_possible', True))
                if threaded_native:
                    self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
                    a.call('fn_gc_native_enter')
                a.mov_r32_r32('ecx', 'r12d')
                a.mov_rax_rip_qword('iat_Sleep')
                a.call_rax()
                if threaded_native:
                    a.call('fn_gc_native_leave')
                a.mov_rax_imm64(enc_void())
                a.jmp(l_done)
                a.mark(l_bad_range)
                self._emit_make_error_const(
                    ERR_CALL_NOT_CALLABLE,
                    'threadSleep milliseconds must be in range 0..2147483647')
                self._emit_auto_errprop()
                a.mark(l_done)
                return

            def _fn_uses_this(fn_node) -> bool:
                # Conservative AST scan for Var('this') in the function body. Cached on node.
                try:
                    v = getattr(fn_node, '_ml_uses_this', None)
                    if v is not None:
                        return bool(v)
                except Exception:
                    pass

                ml = self.ml

                def _expr_has_this(x) -> bool:
                    if x is None:
                        return False
                    if isinstance(x, ml.Var):
                        return str(getattr(x, 'name', '')) == 'this'
                    if isinstance(x, (ml.Num, ml.Str, ml.Bool, getattr(ml, 'VoidLit', ()) )):
                        return False
                    if isinstance(x, ml.Unary):
                        return _expr_has_this(getattr(x, 'right', None))
                    if isinstance(x, ml.Bin):
                        return _expr_has_this(getattr(x, 'left', None)) or _expr_has_this(getattr(x, 'right', None))
                    if isinstance(x, ml.IsType):
                        return _expr_has_this(getattr(x, 'expr', None))
                    if isinstance(x, ml.Call):
                        if _expr_has_this(getattr(x, 'callee', None)):
                            return True
                        for aa in list(getattr(x, 'args', []) or []):
                            if _expr_has_this(aa):
                                return True
                        return False
                    if isinstance(x, ml.Index):
                        return _expr_has_this(getattr(x, 'target', None)) or _expr_has_this(getattr(x, 'index', None))
                    if hasattr(ml, 'Member') and isinstance(x, ml.Member):
                        return _expr_has_this(getattr(x, 'target', None))
                    if isinstance(x, ml.ArrayLit):
                        for it in list(getattr(x, 'items', []) or []):
                            if _expr_has_this(it):
                                return True
                        return False
                    # Unknown expression node: be conservative and assume it may use `this`.
                    return True

                def _stmt_has_this(st) -> bool:
                    if st is None:
                        return False
                    # Expressions inside statements
                    for attr in ('expr', 'cond', 'value', 'target', 'index', 'start', 'end', 'iterable'):
                        if hasattr(st, attr):
                            if _expr_has_this(getattr(st, attr, None)):
                                return True
                    # Assignments
                    if hasattr(ml, 'Assign') and isinstance(st, ml.Assign):
                        if _expr_has_this(getattr(st, 'target', None)) or _expr_has_this(getattr(st, 'value', None)):
                            return True
                    # If/While/For bodies
                    if isinstance(st, ml.If):
                        if _expr_has_this(getattr(st, 'cond', None)):
                            return True
                        for bb in list(getattr(st, 'then_body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        for _c, _b in list(getattr(st, 'elifs', []) or []):
                            if _expr_has_this(_c):
                                return True
                            for bb in list(_b or []):
                                if _stmt_has_this(bb):
                                    return True
                        for bb in list(getattr(st, 'else_body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        return False
                    if isinstance(st, ml.While) or isinstance(st, getattr(ml, 'DoWhile', ())):
                        if _expr_has_this(getattr(st, 'cond', None)):
                            return True
                        for bb in list(getattr(st, 'body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        return False
                    if isinstance(st, ml.For):
                        if _expr_has_this(getattr(st, 'start', None)) or _expr_has_this(getattr(st, 'end', None)):
                            return True
                        for bb in list(getattr(st, 'body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        return False
                    if isinstance(st, getattr(ml, 'ForEach', ())):
                        if _expr_has_this(getattr(st, 'iterable', None)):
                            return True
                        for bb in list(getattr(st, 'body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        return False
                    if isinstance(st, ml.Switch):
                        if _expr_has_this(getattr(st, 'expr', None)):
                            return True
                        for cs in list(getattr(st, 'cases', []) or []):
                            for vv in list(getattr(cs, 'values', []) or []):
                                if _expr_has_this(vv):
                                    return True
                            if _expr_has_this(getattr(cs, 'range_start', None)) or _expr_has_this(getattr(cs, 'range_end', None)):
                                return True
                            for bb in list(getattr(cs, 'body', []) or []):
                                if _stmt_has_this(bb):
                                    return True
                        for bb in list(getattr(st, 'default_body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        return False
                    # Nested function defs: scan them too (conservative).
                    if isinstance(st, ml.FunctionDef):
                        for bb in list(getattr(st, 'body', []) or []):
                            if _stmt_has_this(bb):
                                return True
                        return False
                    # Generic: walk common body-like attributes
                    for attr in ('body',):
                        if hasattr(st, attr):
                            for bb in list(getattr(st, attr, []) or []):
                                if _stmt_has_this(bb):
                                    return True
                    return False

                uses = False
                try:
                    for st in list(getattr(fn_node, 'body', []) or []):
                        if _stmt_has_this(st):
                            uses = True
                            break
                except Exception:
                    uses = True

                try:
                    setattr(fn_node, '_ml_uses_this', bool(uses))
                except Exception:
                    pass
                return bool(uses)

            if callee_name is not None and self._is_declared_instance_method(str(callee_name)):
                fn_def = (getattr(self, 'user_functions', {}) or {}).get(str(callee_name))
                if fn_def is not None:
                    expected = len(getattr(fn_def, 'params', []) or [])

                    # For type-qualified references to instance methods we can enforce arity at compile time:
                    # - `S.m(obj, ...)`  -> explicit receiver (expects `expected` args)
                    # - `S.m(...)`      -> implicit/dummy receiver (only allowed when method never uses `this`)
                    if len(call_args) == expected - 1:
                        if not _fn_uses_this(fn_def):
                            # Placeholder: emitted as `void` during argument materialization.
                            call_args = [None] + call_args
                        else:
                            raise self.error(
                                f"Cannot call instance method '{callee_name}' without receiver because it uses 'this'. "
                                f"Call it on an instance (obj.method(...)) or pass the receiver explicitly "
                                f"({callee_name}(... with receiver as first arg)) or make it static.",
                                e,
                            )
                    elif len(call_args) != expected:
                        exp_implicit = expected - 1 if expected > 0 else 0
                        raise self.error(
                            f"Method {callee_name} expects either {exp_implicit} args (implicit receiver) "
                            f"or {expected} args (explicit receiver), got {len(call_args)}",
                            e,
                        )

            # Native-only heap debug builtins (no args):
            #   heap_bytes_committed() = heap_end - heap_base
            #   heap_bytes_reserved()  = heap_reserve_end - heap_base
            if callee_name in ('heap_bytes_committed', 'heap_bytes_reserved') and len(e.args) == 0:
                a.call(f'fn_{callee_name}')
                return

            # Builtin input() / input(prompt)
            if callee_name == 'input':
                if len(e.args) == 1:
                    # prompt: only supports string objects for now
                    self.emit_expr(e.args[0])
                    # tag check: r10 = rax & 7
                    a.mov_r10_rax()
                    a.and_r64_imm("r10", 7)
                    lbl_prompt_done = f"in_prompt_done_{a.pos}"
                    # if tag != PTR -> skip
                    a.cmp_r64_imm("r10", 0)
                    a.jcc('ne', lbl_prompt_done)
                    # if type != OBJ_STRING -> skip
                    a.mov_r32_membase_disp("edx", "rax", 0)  # mov edx,[rax]
                    a.cmp_r32_imm("edx", OBJ_STRING)
                    a.jcc('ne', lbl_prompt_done)
                    # r8d=len, rdx=ptr
                    a.mov_r32_membase_disp("r8d", "rax", 4)  # mov r8d,[rax+4]
                    a.lea_r64_membase_disp("rdx", "rax", 8)  # lea rdx,[rax+8]
                    self.emit_writefile_ptr_len()
                    a.mark(lbl_prompt_done)
                    a.call('fn_input')
                    return
                if len(e.args) == 0:
                    a.call('fn_input')
                    return
                raise self.error('input() nimmt 0 oder 1 Argument', e)

            # Builtin len(x)
            if callee_name == 'len' and len(e.args) == 1:
                arg = e.args[0]
                const_len = None
                v = self._opt_try_const_value(arg)
                if isinstance(v, str):
                    # Native strings expose UTF-8 bytes, matching their runtime
                    # length, indexing and byte-copy operations.
                    const_len = len(v.encode('utf-8'))
                else:
                    const_len = self._opt_try_pure_const_array_len(arg)
                if isinstance(const_len, int):
                    a.mov_rax_imm64(enc_int(const_len))
                    return

                self.emit_expr(arg)

                # Strict-void: len(void) must raise an error, not silently return 0.
                lid = self.new_label_id()
                l_ok = f"len_ok_{lid}"
                l_done = f"len_done_{lid}"
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_VOID)
                a.jcc('ne', l_ok)
                self._emit_make_error_const(ERR_VOID_OP, "Cannot apply 'len' to void")
                self._emit_auto_errprop()
                a.jmp(l_done)

                a.mark(l_ok)
                a.mov_r64_r64("rcx", "rax")  # arg
                a.call('fn_builtin_len')

                a.mark(l_done)

                return

            # Builtin decode(bytes[, encoding]) -> string
            if callee_name == 'decode':
                inner = call_args[0] if len(call_args) == 1 else None
                if (type(inner).__name__ == 'Call'
                        and type(inner.callee).__name__ == 'Var' and inner.callee.name == 'slice'
                        and len(inner.args) == 3
                        and not any(getattr(inner, 'arg_names', []) or [])
                        and (self.resolve_binding('slice') is None or
                             (self.resolve_binding('slice').kind == 'global' and
                              self.resolve_binding('slice').label ==
                              self.builtin_global_labels.get('slice', '')))
                        and 'slice' not in self.user_functions):
                    tmp_slice = self.alloc_expr_temps(24)
                    for i, arg in enumerate(inner.args):
                        self.emit_expr(arg)
                        a.mov_membase_disp_r64('rsp', tmp_slice + i * 8, 'rax')
                    a.mov_r64_membase_disp('rcx', 'rsp', tmp_slice)
                    a.mov_r64_membase_disp('rdx', 'rsp', tmp_slice + 8)
                    a.mov_r64_membase_disp('r8', 'rsp', tmp_slice + 16)
                    a.call('fn_decode_slice')
                    self.free_expr_temps(24)
                    return
                if len(e.args) not in (1, 2):
                    raise self.error('decode() expects 1 or 2 arguments', e)

                nargs = len(call_args)
                tmp_off = self.alloc_expr_temps(16 if nargs == 2 else 8)

                # eval bytes arg
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)

                # eval encoding arg (optional)
                if nargs == 2:
                    self.emit_expr(e.args[1])
                    a.mov_rsp_disp32_rax(tmp_off + 8)

                lid = self.new_label_id()
                l_fail = f'decode_fail_{lid}'
                l_done = f'decode_done_{lid}'

                # If encoding provided: must be a string (content currently ignored)
                if nargs == 2:
                    a.mov_r64_membase_disp('rax', 'rsp', tmp_off + 8)
                    a.mov_r64_r64('r10', 'rax')
                    a.and_r64_imm('r10', 7)
                    a.cmp_r64_imm('r10', TAG_PTR)
                    a.jcc('ne', l_fail)
                    a.mov_r32_membase_disp('edx', 'rax', 0)
                    a.cmp_r32_imm('edx', OBJ_STRING)
                    a.jcc('ne', l_fail)

                # call fn_decode(bytes)
                a.mov_r64_membase_disp('rax', 'rsp', tmp_off)
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_decode')
                a.jmp(l_done)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())

                a.mark(l_done)
                self.free_expr_temps(16 if nargs == 2 else 8)
                return

            # Builtin hex(bytes) -> string
            if callee_name == 'hex' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_hex')
                return

            # Builtin fromHex(string) -> bytes
            if callee_name == 'fromHex' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_fromHex')
                return

            # Builtin str(x) -> string
            if callee_name == 'str' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_value_to_string')
                return

            # Native string helpers
            if callee_name == 'stringSlice' and len(e.args) == 3:
                tmp_off = self.alloc_expr_temps(24)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                self.emit_expr(e.args[2])
                a.mov_rsp_disp32_rax(tmp_off + 16)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.mov_r64_membase_disp('r8', 'rsp', tmp_off + 16)
                a.call('fn_string_slice')
                self.free_expr_temps(24)
                return

            if callee_name == 'bytesStartsWith' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_bytes_startswith')
                self.free_expr_temps(16)
                return

            if callee_name == 'bytesHash' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_bytes_hash')
                return

            if callee_name == 'stringHash' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_hash')
                return

            if callee_name == 'bytesEndsWith' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_bytes_endswith')
                self.free_expr_temps(16)
                return

            if callee_name == 'bytesIndexOf' and len(e.args) == 3:
                tmp_off = self.alloc_expr_temps(24)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                self.emit_expr(e.args[2])
                a.mov_rsp_disp32_rax(tmp_off + 16)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.mov_r64_membase_disp('r8', 'rsp', tmp_off + 16)
                a.call('fn_bytes_indexof')
                self.free_expr_temps(24)
                return

            if callee_name == 'bytesLastIndexOf' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_bytes_lastindexof')
                self.free_expr_temps(16)
                return

            if callee_name == 'bytesCompare' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_bytes_compare')
                self.free_expr_temps(16)
                return

            if callee_name == 'stringIndexOf' and len(e.args) == 3:
                tmp_off = self.alloc_expr_temps(24)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                self.emit_expr(e.args[2])
                a.mov_rsp_disp32_rax(tmp_off + 16)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.mov_r64_membase_disp('r8', 'rsp', tmp_off + 16)
                a.call('fn_string_indexof')
                self.free_expr_temps(24)
                return

            if callee_name == 'stringLastIndexOf' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_string_lastindexof')
                self.free_expr_temps(16)
                return

            if callee_name == 'stringStartsWith' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_string_startswith')
                self.free_expr_temps(16)
                return

            if callee_name == 'stringEndsWith' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_string_endswith')
                self.free_expr_temps(16)
                return

            # Native checksum, constant-time comparison and CPU-dispatch hooks.
            # These are special forms rather than first-class builtins so
            # programs that do not use them do not pull their runtime helpers
            # or lookup tables into the final PE.
            if callee_name in ('nativeCrc32c', 'nativeCrc32'):
                if len(e.args) != 4:
                    raise self.error(f'{callee_name}() expects exactly 4 arguments', e)
                tmp_off = self.alloc_expr_temps(32)
                for i, arg in enumerate(e.args):
                    self.emit_expr(arg)
                    a.mov_rsp_disp32_rax(tmp_off + i * 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.mov_r64_membase_disp('r8', 'rsp', tmp_off + 16)
                a.mov_r64_membase_disp('r9', 'rsp', tmp_off + 24)
                a.call('fn_native_crc32c' if callee_name == 'nativeCrc32c' else 'fn_native_crc32')
                self.free_expr_temps(32)
                return

            if callee_name == 'bytesConstantTimeEquals':
                if len(e.args) != 2:
                    raise self.error('bytesConstantTimeEquals() expects exactly 2 arguments', e)
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_bytes_constant_time_eq')
                self.free_expr_temps(16)
                return

            if callee_name == 'runtimeCpuFeatures':
                if len(e.args) != 0:
                    raise self.error('runtimeCpuFeatures() expects no arguments', e)
                a.call('fn_runtime_cpu_features')
                return

            if callee_name == 'runtimeCpuActiveFeatures':
                if len(e.args) != 0:
                    raise self.error('runtimeCpuActiveFeatures() expects no arguments', e)
                a.call('fn_runtime_cpu_active_features')
                return

            if callee_name == 'runtimeCpuSetMask':
                if len(e.args) != 1:
                    raise self.error('runtimeCpuSetMask() expects exactly 1 argument', e)
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_runtime_cpu_set_mask')
                return

            if callee_name == 'stringRepeat' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_string_repeat')
                self.free_expr_temps(16)
                return

            if callee_name == 'stringTrimLeftAscii' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_ltrim_ascii')
                return

            if callee_name == 'stringTrimRightAscii' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_rtrim_ascii')
                return

            if callee_name == 'stringTrimAscii' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_trim_ascii')
                return

            if callee_name == 'stringIsBlankAscii' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_is_blank_ascii')
                return

            if callee_name == 'stringReverse' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_reverse')
                return

            if callee_name == 'stringToLowerAscii' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_to_lower_ascii')
                return

            if callee_name == 'stringToUpperAscii' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_string_to_upper_ascii')
                return

            if callee_name == 'stringEqualsIgnoreCaseAscii' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_string_eq_ignore_case_ascii')
                self.free_expr_temps(16)
                return

            if callee_name == 'stringJoin' and len(e.args) == 2:
                tmp_off = self.alloc_expr_temps(16)
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.call('fn_string_join')
                self.free_expr_temps(16)
                return

            if callee_name in ('__ml_packed_i32_get', '__ml_packed_i32_set'):
                store = callee_name == '__ml_packed_i32_set'
                if len(call_args) != (3 if store else 2):
                    raise self.error(f"{callee_name} received the wrong number of arguments", e)
                self._emit_packed_i32_access(call_args, store)
                return

            # Builtin slice(bytes, off, len) -> bytes (copy)
            if callee_name == 'slice':
                if len(e.args) != 3:
                    raise self.error('slice() expects exactly 3 arguments', e)

                tmp_off = self.alloc_expr_temps(24)

                # eval args left-to-right and spill
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)
                self.emit_expr(e.args[1])
                a.mov_rsp_disp32_rax(tmp_off + 8)
                self.emit_expr(e.args[2])
                a.mov_rsp_disp32_rax(tmp_off + 16)

                # load into ABI regs
                a.mov_r64_membase_disp('rcx', 'rsp', tmp_off)
                a.mov_r64_membase_disp('rdx', 'rsp', tmp_off + 8)
                a.mov_r64_membase_disp('r8', 'rsp', tmp_off + 16)

                a.call('fn_slice')

                self.free_expr_temps(24)
                return

            # Builtin copyBytes(dst, dstOff, src, srcOff, len) -> void
            if callee_name == 'copyBytes':
                if len(e.args) != 5:
                    raise self.error('copyBytes() expects exactly 5 arguments', e)

                tmp_off = self.alloc_expr_temps(40)

                for i, arg in enumerate(e.args):
                    self.emit_expr(arg)
                    a.mov_rsp_disp32_rax(tmp_off + i * 8)

                lid = self.new_label_id()
                l_done = f"copybytes_done_{lid}"
                l_fail = f"copybytes_fail_{lid}"
                l_min_dst = f"copybytes_min_dst_{lid}"
                l_min_src = f"copybytes_min_src_{lid}"

                # dst: must be OBJ_BYTES
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                a.mov_r64_r64("rax", "r11")
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_PTR)
                a.jcc("ne", l_fail)
                a.mov_r32_membase_disp("edx", "r11", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc("ne", l_fail)

                # dstOff: tagged int >= 0, <= i32 max
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "rax")

                # src: must be OBJ_BYTES
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 16)
                a.mov_r64_r64("rax", "r10")
                a.mov_r64_r64("r9", "rax")
                a.and_r64_imm("r9", 7)
                a.cmp_r64_imm("r9", TAG_PTR)
                a.jcc("ne", l_fail)
                a.mov_r32_membase_disp("edx", "r10", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc("ne", l_fail)

                # srcOff: tagged int >= 0, <= i32 max
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 24)
                a.mov_r64_r64("r9", "rax")
                a.and_r64_imm("r9", 7)
                a.cmp_r64_imm("r9", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)
                a.mov_membase_disp_r64("rsp", tmp_off + 24, "rax")

                # len: tagged int >= 0, <= i32 max
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 32)
                a.mov_r64_r64("r9", "rax")
                a.and_r64_imm("r9", 7)
                a.cmp_r64_imm("r9", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)
                a.mov_membase_disp_r64("rsp", tmp_off + 32, "rax")

                # Clamp len to dst/src tail room and move safely across overlaps.
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 16)

                a.mov_r32_membase_disp("r9d", "r11", 4)
                a.mov_r32_membase_disp("eax", "rsp", tmp_off + 8)
                a.cmp_r32_r32("eax", "r9d")
                a.jcc("ge", l_done)
                a.sub_r32_r32("r9d", "eax")

                a.mov_r32_membase_disp("r8d", "r10", 4)
                a.mov_r32_membase_disp("edx", "rsp", tmp_off + 24)
                a.cmp_r32_r32("edx", "r8d")
                a.jcc("ge", l_done)
                a.sub_r32_r32("r8d", "edx")

                a.mov_r32_membase_disp("ecx", "rsp", tmp_off + 32)
                a.cmp_r32_r32("ecx", "r9d")
                a.jcc("le", l_min_dst)
                a.mov_r32_r32("ecx", "r9d")
                a.mark(l_min_dst)
                a.cmp_r32_r32("ecx", "r8d")
                a.jcc("le", l_min_src)
                a.mov_r32_r32("ecx", "r8d")
                a.mark(l_min_src)
                a.test_r32_r32("ecx", "ecx")
                a.jcc("le", l_done)

                a.mov_r32_r32("r9d", "ecx")
                a.lea_r64_membase_disp("rcx", "r11", 8)
                a.mov_r32_membase_disp("eax", "rsp", tmp_off + 8)
                a.add_r64_r64("rcx", "rax")
                a.lea_r64_membase_disp("rdx", "r10", 8)
                a.mov_r32_membase_disp("eax", "rsp", tmp_off + 24)
                a.add_r64_r64("rdx", "rax")
                a.mov_r32_r32("r8d", "r9d")
                a.call("fn_move_bytes")
                a.jmp(l_done)

                a.mark(l_fail)

                a.mark(l_done)
                a.mov_rax_imm64(enc_void())
                self.free_expr_temps(40)
                return

            # Builtin fillBytes(dst, off, len, fill) -> void
            if callee_name == 'fillBytes':
                if len(e.args) != 4:
                    raise self.error('fillBytes() expects exactly 4 arguments', e)

                tmp_off = self.alloc_expr_temps(32)

                for i, arg in enumerate(e.args):
                    self.emit_expr(arg)
                    a.mov_rsp_disp32_rax(tmp_off + i * 8)

                lid = self.new_label_id()
                l_done = f"fillbytes_done_{lid}"
                l_fail = f"fillbytes_fail_{lid}"
                l_len_ok = f"fillbytes_len_ok_{lid}"

                # dst: must be OBJ_BYTES
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                a.mov_r64_r64("rax", "r11")
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_PTR)
                a.jcc("ne", l_fail)
                a.mov_r32_membase_disp("edx", "r11", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc("ne", l_fail)

                # off: tagged int >= 0, <= i32 max
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "rax")

                # len: tagged int >= 0, <= i32 max
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 16)
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)
                a.mov_membase_disp_r64("rsp", tmp_off + 16, "rax")

                # fill: tagged int 0..255
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 24)
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 255)
                a.jcc("g", l_fail)
                a.mov_membase_disp_r64("rsp", tmp_off + 24, "rax")

                # Clamp len to remaining bytes and dispatch to fn_fill_bytes.
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                a.mov_r32_membase_disp("r9d", "r11", 4)
                a.mov_r32_membase_disp("eax", "rsp", tmp_off + 8)
                a.cmp_r32_r32("eax", "r9d")
                a.jcc("ge", l_done)
                a.sub_r32_r32("r9d", "eax")

                a.mov_r32_membase_disp("edx", "rsp", tmp_off + 16)
                a.cmp_r32_r32("edx", "r9d")
                a.jcc("le", l_len_ok)
                a.mov_r32_r32("edx", "r9d")
                a.mark(l_len_ok)
                a.test_r32_r32("edx", "edx")
                a.jcc("le", l_done)

                a.lea_r64_membase_disp("rcx", "r11", 8)
                a.mov_r32_membase_disp("eax", "rsp", tmp_off + 8)
                a.add_r64_r64("rcx", "rax")
                a.mov_r32_membase_disp("r8d", "rsp", tmp_off + 24)
                a.call("fn_fill_bytes")
                a.jmp(l_done)

                a.mark(l_fail)

                a.mark(l_done)
                a.mov_rax_imm64(enc_void())
                self.free_expr_temps(32)
                return

            # Builtin array(size[, fill]) -> array
            #
            # Mirrors the bytes(size[, fill]) initializer style:
            # - array(size)         -> size elements filled with void
            # - array(size, value)  -> size elements filled with value
            if callee_name == 'array':
                nargs = len(e.args)
                if nargs not in (1, 2):
                    raise self.error("array() expects 1 or 2 arguments", e)

                tmp_off = self.alloc_expr_temps(16 if nargs == 2 else 8)

                # eval size
                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)

                # eval fill (optional)
                if nargs == 2:
                    self.emit_expr(e.args[1])
                    a.mov_rsp_disp32_rax(tmp_off + 8)

                # We use gc_tmp0 to keep the optional fill value alive across fn_alloc
                # (fn_alloc may trigger GC and stack temps are not root-scanned).
                self.ensure_gc_data()

                lid = self.new_label_id()
                l_fail = f"array_init_fail_{lid}"
                l_done = f"array_init_done_{lid}"

                # validate + decode size (tagged int >= 0)
                a.mov_r64_membase_disp("rax", "rsp", tmp_off)
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_INT)
                a.jcc("ne", l_fail)
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)

                # optional fill root across fn_alloc
                if nargs == 2:
                    a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                    a.mov_rip_qword_rax("gc_tmp0")

                # allocate payload bytes = 8 + len*8
                a.mov_r64_membase_disp("rax", "rsp", tmp_off)
                a.sar_r64_imm8("rax", 3)
                a.mov_r64_r64("rcx", "rax")
                a.shl_r64_imm8("rcx", 3)
                a.add_r64_imm("rcx", 8)
                a.call('fn_alloc')

                # r11 = array base
                a.mov_r11_rax()
                if nargs == 2:
                    lidt = self.new_label_id()
                    l_arr_imm = f"array_init_imm_{lidt}"
                    l_arr_type_done = f"array_init_type_done_{lidt}"
                    a.mov_rax_rip_qword("gc_tmp0")
                    a.mov_r64_r64("r10", "rax")
                    a.and_r64_imm("r10", 7)
                    a.cmp_r64_imm("r10", TAG_PTR)
                    a.jcc("ne", l_arr_imm)
                    a.mov_membase_disp_imm32("r11", 0, OBJ_ARRAY, qword=False)
                    a.jmp(l_arr_type_done)
                    a.mark(l_arr_imm)
                    a.mov_membase_disp_imm32("r11", 0, OBJ_ARRAY_IMM, qword=False)
                    a.mark(l_arr_type_done)
                else:
                    a.mov_membase_disp_imm32("r11", 0, OBJ_ARRAY_IMM, qword=False)

                # header len (u32)
                a.mov_r64_membase_disp("rax", "rsp", tmp_off)
                a.sar_r64_imm8("rax", 3)
                a.mov_r32_r32("edx", "eax")
                a.mov_membase_disp_r32("r11", 4, "edx")

                # fill value in rdx
                if nargs == 2:
                    a.mov_rdx_rip_qword("gc_tmp0")
                else:
                    a.mov_r64_imm64("rdx", enc_void())

                a.mov_membase_disp_r64("rsp", tmp_off, "r11")
                a.lea_r64_membase_disp("rcx", "r11", 8)
                a.mov_r64_r64("r8", "rdx")
                a.mov_r32_membase_disp("edx", "r11", 4)
                a.call('fn_fill_qwords')
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)

                # clear temporary root
                if nargs == 2:
                    a.mov_rax_imm64(enc_void())
                    a.mov_rip_qword_rax("gc_tmp0")

                a.mov_rax_r11()
                a.jmp(l_done)

                a.mark(l_fail)
                if nargs == 2:
                    a.mov_rax_imm64(enc_void())
                    a.mov_rip_qword_rax("gc_tmp0")
                self._emit_make_error_const(
                    ERR_ARRAY_INIT_SIZE,
                    "array() size must be an int in range 0..2147483647",
                )
                self._emit_auto_errprop()

                a.mark(l_done)
                self.free_expr_temps(16 if nargs == 2 else 8)
                return

            # Builtin bytes(...) / byteBuffer(...)
            #
            # Interpreter supports: bytes(), bytes(size[, fill]), bytes(string), bytes(bytes).
            # Native backend historically only supported bytes(size[, fill]); this extends it to
            # bytes() / bytes(string) / bytes(bytes) as well (UTF-8 payload copy).
            if callee_name in ('bytes', 'byteBuffer'):
                nargs = len(e.args)
                if nargs > 2:
                    raise self.error("bytes()/byteBuffer() expects 0, 1 or 2 arguments", e)

                # bytes() -> empty buffer
                if nargs == 0:
                    a.xor_r32_r32("ecx", "ecx")
                    a.xor_r32_r32("edx", "edx")
                    a.call('fn_bytes_alloc')
                    return

                # bytes(size, fill) -> filled buffer
                if nargs == 2:
                    tmp_off = self.alloc_expr_temps(16)

                    # eval size
                    self.emit_expr(e.args[0])
                    a.mov_rsp_disp32_rax(tmp_off)

                    # eval fill
                    self.emit_expr(e.args[1])
                    a.mov_rsp_disp32_rax(tmp_off + 8)

                    lid = self.new_label_id()
                    l_fail = f"bytes_fail_{lid}"
                    l_done = f"bytes_done_{lid}"

                    # load + validate size (tagged int >= 0, fits i32)
                    a.mov_r64_membase_disp("rax", "rsp", tmp_off)
                    a.mov_r64_r64("r10", "rax")
                    a.and_r64_imm("r10", 7)
                    a.cmp_r64_imm("r10", TAG_INT)
                    a.jcc("ne", l_fail)
                    a.sar_r64_imm8("rax", 3)  # decoded size
                    a.cmp_r64_imm("rax", 0)
                    a.jcc("l", l_fail)
                    a.cmp_r64_imm("rax", 0x7FFFFFFF)
                    a.jcc("g", l_fail)
                    a.mov_r32_r32("ecx", "eax")  # len u32

                    # validate fill (tagged int 0..255)
                    a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                    a.mov_r64_r64("r10", "rax")
                    a.and_r64_imm("r10", 7)
                    a.cmp_r64_imm("r10", TAG_INT)
                    a.jcc("ne", l_fail)
                    a.sar_r64_imm8("rax", 3)  # decoded fill
                    a.cmp_r64_imm("rax", 0)
                    a.jcc("l", l_fail)
                    a.cmp_r64_imm("rax", 255)
                    a.jcc("g", l_fail)
                    a.mov_r32_r32("edx", "eax")

                    a.call('fn_bytes_alloc')
                    a.jmp(l_done)

                    a.mark(l_fail)
                    a.mov_rax_imm64(enc_void())

                    a.mark(l_done)
                    self.free_expr_temps(16)
                    return

                # bytes(x) where x is: size(int) | string | bytes
                tmp_off = self.alloc_expr_temps(16)  # [0]=arg, [8]=dest (for copies)

                self.emit_expr(e.args[0])
                a.mov_rsp_disp32_rax(tmp_off)

                lid = self.new_label_id()
                l_fail = f"bytes1_fail_{lid}"
                l_done = f"bytes1_done_{lid}"
                l_int = f"bytes1_int_{lid}"
                l_ptr = f"bytes1_ptr_{lid}"
                l_str = f"bytes1_str_{lid}"
                l_bcopy = f"bytes1_bcopy_{lid}"
                l_arr = f"bytes1_arr_{lid}"

                # rax = arg0
                a.mov_r64_membase_disp("rax", "rsp", tmp_off)
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)

                # int? -> bytes(size)
                a.cmp_r64_imm("r10", TAG_INT)
                a.jcc("e", l_int)
                # ptr? -> string/bytes
                a.cmp_r64_imm("r10", TAG_PTR)
                a.jcc("e", l_ptr)
                a.jmp(l_fail)

                a.mark(l_int)
                a.sar_r64_imm8("rax", 3)  # decoded size
                a.cmp_r64_imm("rax", 0)
                a.jcc("l", l_fail)
                a.cmp_r64_imm("rax", 0x7FFFFFFF)
                a.jcc("g", l_fail)
                a.mov_r32_r32("ecx", "eax")  # len u32
                a.xor_r32_r32("edx", "edx")  # fill=0
                a.call('fn_bytes_alloc')
                a.jmp(l_done)

                a.mark(l_ptr)
                # dispatch on obj type
                a.movzx_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_STRING)
                a.jcc("e", l_str)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc("e", l_bcopy)
                a.cmp_r32_imm("edx", OBJ_ARRAY)
                a.jcc("e", l_arr)
                a.cmp_r32_imm("edx", OBJ_ARRAY_IMM)
                a.jcc("e", l_arr)
                a.jmp(l_fail)

                a.mark(l_str)
                # len = [str+4]
                a.mov_r32_membase_disp("ecx", "rax", 4)
                a.xor_r32_r32("edx", "edx")
                a.call('fn_bytes_alloc')  # rax = dest bytes
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "rax")  # stash dest

                # src -> r11
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                # len -> ecx
                a.mov_r32_membase_disp("ecx", "r11", 4)
                # dest -> r10
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 8)

                a.lea_r64_membase_disp("rcx", "r10", 8)
                a.lea_r64_membase_disp("rdx", "r11", 8)
                a.mov_r32_membase_disp("r8d", "r11", 4)
                a.call('fn_copy_bytes')

                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                a.jmp(l_done)

                a.mark(l_arr)
                # bytes(array<int>) -> copy elements to bytes payload.
                # - requires every element to be a TAG_INT in range 0..255
                # - otherwise returns void (keeps legacy behavior: "soft" failure)

                # len = [arr+4]
                a.mov_r32_membase_disp("ecx", "rax", 4)
                a.xor_r32_r32("edx", "edx")
                a.call('fn_bytes_alloc')  # rax = dest bytes
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "rax")

                # src -> r11, dest -> r10
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 8)

                # r8d = len, r9d = i
                a.mov_r32_membase_disp("r8d", "r11", 4)
                a.xor_r32_r32("r9d", "r9d")

                l_loop_arr = f"bytes1_arr_loop_{lid}"
                l_done_arr = f"bytes1_arr_done_{lid}"
                l_fail_arr = f"bytes1_arr_fail_{lid}"

                a.mark(l_loop_arr)
                a.cmp_r32_r32("r9d", "r8d")
                a.jcc('ge', l_done_arr)

                # load element: rax = [src + 8 + i*8]
                a.mov_r64_mem_bis("rax", "r11", "r9", 8, 8)

                # element must be TAG_INT
                a.mov_r64_r64("rdx", "rax")
                a.and_r64_imm("rdx", 7)
                a.cmp_r64_imm("rdx", TAG_INT)
                a.jcc('ne', l_fail_arr)

                # decode and range check 0..255
                a.sar_r64_imm8("rax", 3)
                a.cmp_r64_imm("rax", 0)
                a.jcc('l', l_fail_arr)
                a.cmp_r64_imm("rax", 255)
                a.jcc('g', l_fail_arr)

                # store low byte to dest payload: [dest + 8 + i]
                a.lea_r64_mem_bis("rdx", "r10", "r9", 1, 8)
                a.mov_membase_disp_r8("rdx", 0, "al")

                a.inc_r32("r9d")
                a.jmp(l_loop_arr)

                a.mark(l_fail_arr)
                a.mov_rax_imm64(enc_void())
                a.jmp(l_done)

                a.mark(l_done_arr)
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                a.jmp(l_done)

                a.mark(l_bcopy)
                # len = [bytes+4]
                a.mov_r32_membase_disp("ecx", "rax", 4)
                a.xor_r32_r32("edx", "edx")
                a.call('fn_bytes_alloc')  # rax = dest bytes
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "rax")  # stash dest

                # src -> r11
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)
                # len -> ecx
                a.mov_r32_membase_disp("ecx", "r11", 4)
                # dest -> r10
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 8)

                a.lea_r64_membase_disp("rcx", "r10", 8)
                a.lea_r64_membase_disp("rdx", "r11", 8)
                a.mov_r32_membase_disp("r8d", "r11", 4)
                a.call('fn_copy_bytes')

                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 8)
                a.jmp(l_done)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())

                a.mark(l_done)
                self.free_expr_temps(16)
                return

            # Builtin decodeZ(bytes) -> string (scan until NUL or end)
            if callee_name == 'decodeZ' and len(e.args) == 1:
                tmp_off = self.alloc_expr_temps(16)

                self.emit_expr(e.args[0])  # -> RAX
                lid = self.new_label_id()
                l_fail = f"decodeZ_fail_{lid}"
                l_done = f"decodeZ_done_{lid}"
                l_after = f"decodeZ_after_{lid}"

                # type check: bytes
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_PTR)
                a.jcc("ne", l_fail)
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc("ne", l_fail)

                # stash bytes obj (GC root)
                a.mov_membase_disp_r64("rsp", tmp_off, "rax")

                a.mov_r32_membase_disp("edx", "rax", 4)
                a.lea_r64_membase_disp("rcx", "rax", 8)
                a.call("fn_scan_nul_bytes")
                a.mov_r32_r32("r8d", "edx")

                a.mark(l_done)

                # stash len as TAG_INT
                a.mov_r64_r64("r11", "r8")
                a.shl_r64_imm8("r11", 3)
                a.or_r64_imm8("r11", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "r11")

                # alloc size = 8 + len + 1
                a.mov_r32_r32("ecx", "r8d")
                a.add_r32_imm("ecx", 9)
                a.call("fn_alloc")

                a.mov_r11_rax()
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)

                # reload len -> r8d
                a.mov_r64_membase_disp("r8", "rsp", tmp_off + 8)
                a.sar_r64_imm8("r8", 3)
                a.mov_r32_r32("r8d", "r8d")
                a.mov_membase_disp_r32("r11", 4, "r8d")

                # reload bytes obj -> r10
                a.mov_r64_membase_disp("r10", "rsp", tmp_off)

                a.mov_membase_disp_r64("rsp", tmp_off, "r11")
                a.lea_r64_membase_disp("rcx", "r11", 8)
                a.lea_r64_membase_disp("rdx", "r10", 8)
                a.mov_r32_r32("r8d", "r8d")
                a.call("fn_copy_bytes")
                a.mov_r64_membase_disp("r11", "rsp", tmp_off)

                # NUL at [base+8+len]
                a.mov_r64_r64("rax", "r11")
                a.add_r64_r64("rax", "r8")
                a.add_rax_imm8(8)
                a.mov_membase_disp_imm8("rax", 0, 0)

                a.mov_rax_r11()
                a.jmp(l_after)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())

                a.mark(l_after)
                self.free_expr_temps(16)
                return

            # Builtin decode16Z(bytes) -> string (UTF-16LE, scan until 0x0000 or end)
            if callee_name == 'decode16Z' and len(e.args) == 1:
                tmp_off = self.alloc_expr_temps(32)  # bytes_obj, wlen, out_len, out_base

                self.emit_expr(e.args[0])  # -> RAX
                lid = self.new_label_id()
                l_fail = f"decode16Z_fail_{lid}"
                l_done = f"decode16Z_done_{lid}"
                l_after = f"decode16Z_after_{lid}"

                # type check: bytes
                a.mov_r64_r64("r10", "rax")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_PTR)
                a.jcc("ne", l_fail)
                a.mov_r32_membase_disp("edx", "rax", 0)
                a.cmp_r32_imm("edx", OBJ_BYTES)
                a.jcc("ne", l_fail)

                # stash bytes obj (GC root)
                a.mov_membase_disp_r64("rsp", tmp_off, "rax")

                # r9d = cap bytes; wcap = cap/2
                a.mov_r32_membase_disp("edx", "rax", 4)
                a.shr_r32_imm8("edx", 1)
                a.lea_r64_membase_disp("rcx", "rax", 8)
                a.call("fn_scan_nul_wchars")
                a.mov_r32_r32("r8d", "edx")

                a.mark(l_done)

                # stash wlen as TAG_INT
                a.mov_r64_r64("r11", "r8")
                a.shl_r64_imm8("r11", 3)
                a.or_r64_imm8("r11", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp_off + 8, "r11")

                # Query required UTF-8 bytes: WideCharToMultiByte(CP_UTF8, 0, src, wlen, NULL, 0, NULL, NULL)
                a.mov_rcx_imm32(65001)
                a.xor_r32_r32("edx", "edx")
                a.mov_r64_membase_disp("r8", "rsp", tmp_off)
                a.lea_r64_membase_disp("r8", "r8", 8)
                a.mov_r64_membase_disp("r9", "rsp", tmp_off + 8)
                a.sar_r64_imm8("r9", 3)
                a.mov_r32_r32("r9d", "r9d")
                a.mov_membase_disp_imm32("rsp", 0x20, 0, qword=True)
                a.mov_membase_disp_imm32("rsp", 0x28, 0, qword=True)
                a.mov_membase_disp_imm32("rsp", 0x30, 0, qword=True)
                a.mov_membase_disp_imm32("rsp", 0x38, 0, qword=True)
                a.call_rip_qword("iat_WideCharToMultiByte")

                a.cmp_rax_imm8(0)
                a.je(l_fail)

                # stash out_len as TAG_INT
                a.mov_r64_r64("r10", "rax")
                a.shl_r64_imm8("r10", 3)
                a.or_r64_imm8("r10", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp_off + 16, "r10")

                # alloc size = 8 + out_len + 1
                a.mov_r32_r32("ecx", "eax")
                a.add_r32_imm("ecx", 9)
                a.call("fn_alloc")

                a.mov_r11_rax()
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRING, qword=False)

                # reload out_len -> r10d
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 16)
                a.sar_r64_imm8("r10", 3)
                a.mov_r32_r32("r10d", "r10d")
                a.mov_membase_disp_r32("r11", 4, "r10d")

                # preserve base across API call (GC root)
                a.mov_membase_disp_r64("rsp", tmp_off + 24, "r11")

                # Convert into payload: WideCharToMultiByte(CP_UTF8, 0, src, wlen, dst, out_len, NULL, NULL)
                a.mov_rcx_imm32(65001)
                a.xor_r32_r32("edx", "edx")
                a.mov_r64_membase_disp("r8", "rsp", tmp_off)
                a.lea_r64_membase_disp("r8", "r8", 8)
                a.mov_r64_membase_disp("r9", "rsp", tmp_off + 8)
                a.sar_r64_imm8("r9", 3)
                a.mov_r32_r32("r9d", "r9d")

                a.mov_r64_membase_disp("r11", "rsp", tmp_off + 24)
                a.lea_r64_membase_disp("rax", "r11", 8)
                a.mov_membase_disp_r64("rsp", 0x20, "rax")
                a.mov_r64_membase_disp("rax", "rsp", tmp_off + 16)
                a.sar_r64_imm8("rax", 3)
                a.mov_membase_disp_r64("rsp", 0x28, "rax")
                a.mov_membase_disp_imm32("rsp", 0x30, 0, qword=True)
                a.mov_membase_disp_imm32("rsp", 0x38, 0, qword=True)
                a.call_rip_qword("iat_WideCharToMultiByte")

                a.cmp_rax_imm8(0)
                a.je(l_fail)

                # NUL at [base+8+out_len]
                a.mov_r64_membase_disp("r11", "rsp", tmp_off + 24)
                a.mov_r64_membase_disp("r10", "rsp", tmp_off + 16)
                a.sar_r64_imm8("r10", 3)
                a.mov_r64_r64("rax", "r11")
                a.add_r64_r64("rax", "r10")
                a.add_rax_imm8(8)
                a.mov_membase_disp_imm8("rax", 0, 0)

                a.mov_rax_r11()
                a.jmp(l_after)

                a.mark(l_fail)
                a.mov_rax_imm64(enc_void())

                a.mark(l_after)
                self.free_expr_temps(32)
                return

            # std.math floor/ceil/trunc/round: lower directly to scalar SSE code.
            if callee_name in ('std.math.floor', 'std.math.ceil', 'std.math.trunc', 'std.math.round') and len(e.args) == 1:
                if self._emit_std_math_roundlike_intrinsic(callee_name, e.args[0]):
                    return

            # Special form: try(expr) suppresses automatic error propagation for calls inside expr
            if callee_name == 'try' and len(e.args) == 1:
                old_sup = int(getattr(self, '_errprop_suppression', 0) or 0)
                setattr(self, '_errprop_suppression', old_sup + 1)
                self.emit_expr(e.args[0])
                setattr(self, '_errprop_suppression', old_sup)
                return

            if callee_name in ('nativeIsBinaryStruct', 'nativeBinaryPtr',
                               'nativeBinarySize', 'nativeBinaryOffset', 'nativeBinaryRefOffset'):
                is_offset = callee_name == 'nativeBinaryOffset'
                is_ref_offset = callee_name == 'nativeBinaryRefOffset'
                two_args = is_offset or is_ref_offset
                if len(e.args) != (2 if two_args else 1):
                    raise self.error(f'{callee_name}() expects {2 if two_args else 1} argument(s)', e)
                field_name = None
                if is_offset:
                    if not isinstance(e.args[1], ml.Str):
                        raise self.error('nativeBinaryOffset() requires a literal field name', e)
                    field_name = e.args[1].value
                if native_semantics.active(self):
                    if is_offset:
                        if native_semantics._member_name(field_name):
                            self._emit_native_semantic_call('binary:offset:' + field_name, [e.args[0]], e)
                            return
                    else:
                        operation = next(key for key, name in native_semantics.BINARY_BUILTINS.items()
                                         if name == callee_name)
                        self._emit_native_semantic_call('binary:' + operation, list(e.args), e)
                        return
                self.emit_expr(e.args[0])
                if is_ref_offset:
                    obj_off = self.alloc_expr_temps(8)
                    a.mov_rsp_disp32_rax(obj_off)
                    self.emit_expr(e.args[1])
                    a.mov_r64_r64('r13', 'rax')
                    a.mov_r64_membase_disp('rax', 'rsp', obj_off)
                    self.free_expr_temps(8)
                lid = self.new_label_id()
                miss = f'binary_native_miss_{lid}'
                done = f'binary_native_done_{lid}'
                if is_ref_offset:
                    a.mov_r64_r64('r10', 'r13')
                    a.and_r64_imm('r10', 7)
                    a.cmp_r64_imm('r10', TAG_INT)
                    a.jcc('ne', miss)
                    a.sar_r64_imm8('r13', 3)
                a.mov_r64_r64('r11', 'rax')
                a.and_r64_imm('r11', 7)
                a.cmp_r64_imm('r11', TAG_PTR)
                a.jcc('ne', miss)
                a.test_r64_r64('rax', 'rax')
                a.jcc('e', miss)
                a.mov_r32_membase_disp('r11d', 'rax', 0)
                a.cmp_r32_imm('r11d', OBJ_STRUCT)
                a.jcc('ne', miss)
                a.mov_r32_membase_disp('r11d', 'rax', 4)
                for name, layout in (getattr(self, 'extern_structs', {}) or {}).items():
                    if not layout.get('binary') or (is_offset and field_name not in layout['fields']):
                        continue
                    sid = self.struct_id.get(name)
                    if sid is None:
                        continue
                    native_semantics.type_cmp(self, 'r11d', 'struct', sid)
                    arm = f'binary_native_arm_{lid}_{sid}'
                    a.jcc('e', arm)
                    # The matched arm follows a jump over its body.
                    skip = f'binary_native_next_{lid}_{sid}'
                    a.jmp(skip)
                    a.mark(arm)
                    if callee_name == 'nativeIsBinaryStruct':
                        a.mov_rax_imm64(enc_bool(True))
                    elif callee_name == 'nativeBinaryPtr':
                        a.add_rax_imm8(8)
                        a.shl_rax_imm8(3)
                        a.or_rax_imm8(TAG_INT)
                    elif is_ref_offset:
                        ref_offsets = [offset for field_type, offset in zip(layout['types'], layout['offsets'])
                                       if str(field_type).lower() in ('bytes', 'string', 'array') or str(field_type).lower().startswith('array<')]
                        for ref_index, offset in enumerate(ref_offsets):
                            a.cmp_r64_imm('r13', ref_index)
                            a.jcc('ne', f'binary_native_ref_next_{lid}_{sid}_{ref_index}')
                            a.mov_rax_imm64(enc_int(int(offset)))
                            a.jmp(done)
                            a.mark(f'binary_native_ref_next_{lid}_{sid}_{ref_index}')
                        a.jmp(miss)
                    else:
                        result = int(layout['size']) if not is_offset else int(layout['offsets'][layout['fields'].index(field_name)])
                        a.mov_rax_imm64(enc_int(result))
                    a.jmp(done)
                    a.mark(skip)
                a.mark(miss)
                a.mov_rax_imm64(enc_bool(False) if callee_name == 'nativeIsBinaryStruct' else enc_int(-1 if two_args else 0))
                a.mark(done)
                return

            if callee_name in ('nativePointerRead', 'nativePointerWrite'):
                write = callee_name == 'nativePointerWrite'
                if self.target != 'macos-arm64':
                    raise self.error(f'{callee_name}() requires the macos-arm64 target', e)
                if len(e.args) != (2 if write else 1):
                    raise self.error(f'{callee_name}() expects {2 if write else 1} arguments', e)
                lid = self.new_label_id()
                fail, done = f'ptr_access_fail_{lid}', f'ptr_access_done_{lid}'
                slots = self.alloc_expr_temps(16 if write else 8)
                self.emit_expr(e.args[0])
                a.mov_membase_disp_r64('rsp', slots, 'rax')
                if write:
                    self.emit_expr(e.args[1])
                    a.mov_membase_disp_r64('rsp', slots + 8, 'rax')
                a.mov_r64_membase_disp('rax', 'rsp', slots)
                self._emit_native_pointer_value(fail)
                a.test_r64_r64('rax', 'rax')
                a.jcc('e', fail)
                if write:
                    # Preserve the raw destination only across leaf decoding.
                    a.mov_r64_r64('r11', 'rax')
                    a.mov_r64_membase_disp('rax', 'rsp', slots + 8)
                    self._emit_native_pointer_value(fail)
                    a.mov_membase_disp_r64('r11', 0, 'rax')
                    a.mov_rax_imm64(enc_void())
                else:
                    a.mov_r64_membase_disp('rax', 'rax', 0)
                    a.call('fn_box_native_pointer')
                a.jmp(done)
                a.mark(fail)
                self._emit_make_error_const(ERR_EXTERN_CONVERSION,
                                           f'{callee_name}: expected native pointers and a non-null address')
                a.mark(done)
                self.free_expr_temps(16 if write else 8)
                return

            if callee_name == '__ml_native_shared':
                operation = self._opt_try_const_value(e.args[0]) if e.args else None
                if len(e.args) != 4 or operation not in ('dependency', 'bind', 'initialize', 'factory', 'type', 'method'):
                    raise self.error("__ml_native_shared requires a literal operation and three operands", e)
                if self.heap_config.get('library_mode') or not getattr(self, 'native_imports', None):
                    self._emit_make_error_const(ERR_EXTERN_CONVERSION, "Shared plugin loading requires a host with compiled native imports")
                    self._emit_auto_errprop()
                    return
                if 'ml_dynamic_managed_seen' not in self.data.labels:
                    self.data.add_u64('ml_dynamic_managed_seen', 0)
                offset = self.alloc_expr_temps(24)
                for index, arg in enumerate(e.args[1:]):
                    self.emit_expr(arg)
                    a.mov_membase_disp_r64('rsp', offset + index * 8, 'rax')
                lid = self.new_label_id()
                invalid = f'native_shared_invalid_{lid}'
                finished = f'native_shared_done_{lid}'
                registers = ('rcx', 'rdx') if operation == 'method' else ('rcx', 'rdx', 'r9')
                for index, reg in enumerate(registers):
                    a.mov_r64_membase_disp(reg, 'rsp', offset + index * 8)
                    a.mov_r64_r64('r11', reg)
                    a.and_r64_imm('r11', 7)
                    a.cmp_r64_imm('r11', TAG_INT)
                    a.jcc('ne', invalid)
                    a.sar_r64_imm8(reg, 3)
                a.test_r64_r64('rcx', 'rcx')
                a.jcc('le', invalid)
                if operation == 'dependency':
                    a.mov_r64_r64('rdx', 'rcx')
                    a.lea_r64_rip('rcx', 'ml_native_host_symbols')
                    a.call('ml_native_lookup_symbol')
                    a.shl_rax_imm8(3)
                    a.or_rax_imm8(TAG_INT)
                elif operation == 'bind':
                    a.mov_r64_r64('r8', 'rdx')
                    a.lea_r64_rip('rdx', 'ml_native_host_symbols')
                    a.call('ml_native_bind_dynamic_descriptor')
                elif operation == 'initialize':
                    a.mov_r64_membase_disp('rax', 'rcx', 64)
                    a.call_rax()
                else:
                    a.mov_r64_membase_disp('rcx', 'rcx', 48)
                    a.call('ml_native_lookup_symbol')
                    a.test_r64_r64('rax', 'rax')
                    a.jcc('e', invalid)
                    if operation == 'type':
                        a.mov_r64_membase_disp('rax', 'rax', 0)
                        a.shl_rax_imm8(3)
                        a.or_rax_imm8(TAG_INT)
                    else:
                        if operation == 'method':
                            a.mov_r64_membase_disp('rcx', 'rsp', offset + 16)
                        a.mov_r64_imm64('r10', enc_void())
                        a.call_rax()
                a.jmp(finished)
                a.mark(invalid)
                self._emit_make_error_const(ERR_EXTERN_CONVERSION, "Invalid shared native plugin operation or missing entry point")
                a.mark(finished)
                self.free_expr_temps(24)
                self._emit_auto_errprop()
                return

            if callee_name == 'nativeCall' and self.target != 'macos-arm64':
                self._emit_native_call(e)
                return

            if callee_name == '__ml_native_call0':
                if len(e.args) != 1 or self.target not in ('windows-x64', 'linux-x64'):
                    raise self.error("__ml_native_call0 requires one address on Windows or Linux x64", e)
                slot = self.alloc_expr_temps(8)
                self.emit_expr(e.args[0])
                lid = self.new_label_id()
                invalid = f'native_call0_invalid_{lid}'
                finished = f'native_call0_done_{lid}'
                a.mov_r64_r64('r11', 'rax')
                a.and_r64_imm('r11', 7)
                a.cmp_r64_imm('r11', TAG_INT)
                a.jcc('ne', invalid)
                a.cmp_r64_imm('rax', TAG_INT)
                a.jcc('le', invalid)
                a.mov_membase_disp_r64('rsp', slot, 'rax')
                threaded = bool(getattr(self, 'native_threads_possible', True))
                if threaded:
                    self.used_helpers.update({'fn_gc_native_enter', 'fn_gc_native_leave'})
                    self.emit_gc_release_handoffs()
                    a.call('fn_gc_native_enter')
                a.mov_r64_membase_disp('rax', 'rsp', slot)
                a.sar_rax_imm8(3)
                # SysV callees may overwrite these Win64 nonvolatile registers.
                if self.is_elf_target:
                    a.sub_rsp_imm32(176)
                    for index, reg in enumerate(('rdi', 'rsi')):
                        a.mov_membase_disp_r64('rsp', index * 8, reg)
                    for index in range(10):
                        a.movdqu_membase_disp_xmm('rsp', 16 + index * 16, f'xmm{index + 6}')
                a.call_rax()
                if self.is_elf_target:
                    for index, reg in enumerate(('rdi', 'rsi')):
                        a.mov_r64_membase_disp(reg, 'rsp', index * 8)
                    for index in range(10):
                        a.movdqu_xmm_membase_disp(f'xmm{index + 6}', 'rsp', 16 + index * 16)
                    a.add_rsp_imm32(176)
                if threaded:
                    a.call('fn_gc_native_leave')
                a.mov_r64_r64('r11', 'rax')
                a.shl_rax_imm8(3)
                a.mov_r64_r64('r10', 'rax')
                a.sar_r64_imm8('r10', 3)
                a.cmp_r64_r64('r10', 'r11')
                a.jcc('ne', invalid)
                a.or_rax_imm8(TAG_INT)
                a.jmp(finished)
                a.mark(invalid)
                self._emit_make_error_const(ERR_EXTERN_CONVERSION, "Invalid native call address or result")
                a.mark(finished)
                self.free_expr_temps(8)
                self._emit_auto_errprop()
                return

            # Builtin nativeBytesPtr(bytes) -> native pointer to the bytes payload.
            if callee_name == 'nativeBytesPtr':
                if len(e.args) != 1:
                    raise self.error("nativeBytesPtr() expects 1 argument", e)
                self.emit_expr(e.args[0])
                lid_nb = self.new_label_id()
                l_ok_nb = f"native_bytes_ptr_ok_{lid_nb}"
                l_null_nb = f"native_bytes_ptr_null_{lid_nb}"
                a.mov_r64_r64("r11", "rax")
                a.and_r64_imm("r11", 7)
                a.cmp_r64_imm("r11", TAG_PTR)
                a.jcc("ne", l_null_nb)
                a.mov_r32_membase_disp("r11d", "rax", 0)
                a.cmp_r32_imm("r11d", OBJ_BYTES)
                a.jcc("ne", l_null_nb)
                a.lea_r64_membase_disp("rax", "rax", 8)
                a.jmp(l_ok_nb)
                a.mark(l_null_nb)
                a.xor_eax_eax()
                a.mark(l_ok_nb)
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
                return

            # Builtin nativeRawValue(value) -> MiniLang int containing the raw tagged value.
            if callee_name == 'nativeRawValue':
                if len(e.args) != 1:
                    raise self.error("nativeRawValue() expects 1 argument", e)
                self.emit_expr(e.args[0])
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
                return

            # Builtin nativeValueFromRaw(int) -> MiniLang value represented by that raw word.
            if callee_name == 'nativeValueFromRaw':
                if len(e.args) != 1:
                    raise self.error("nativeValueFromRaw() expects 1 argument", e)
                self.emit_expr(e.args[0])
                lid_nv = self.new_label_id()
                l_ok_nv = f"native_value_from_raw_ok_{lid_nv}"
                l_done_nv = f"native_value_from_raw_done_{lid_nv}"
                a.mov_r64_r64("r11", "rax")
                a.and_r64_imm("r11", 7)
                a.cmp_r64_imm("r11", TAG_INT)
                a.jcc("e", l_ok_nv)
                a.mov_rax_imm64(enc_void())
                a.jmp(l_done_nv)
                a.mark(l_ok_nv)
                a.sar_r64_imm8("rax", 3)
                a.mark(l_done_nv)
                return

            if callee_name == 'nativeCallbackWithContext':
                if self.target != 'macos-arm64':
                    raise self.error('nativeCallbackWithContext currently requires macos-arm64', e)
                from ..darwin_callbacks import emit_context_callback
                emit_context_callback(self, e)
                return

            if callee_name == 'nativeCall':
                if self.target != 'macos-arm64':
                    raise self.error('nativeCall currently requires macos-arm64', e)
                from ..darwin_callbacks import emit_indirect_call
                emit_indirect_call(self, e)
                return

            # Builtin nativeCallback(fn, "wndproc") -> native function pointer.
            if callee_name == 'nativeCallback':
                if len(e.args) != 2:
                    raise self.error("nativeCallback() expects 2 arguments", e)
                fn_qn = self._native_callback_resolve_user_fn(e.args[0])
                if not fn_qn:
                    raise self.error("nativeCallback: first argument must be a top-level MiniLang function", e)
                mode_cv = self._opt_try_const_value(e.args[1])
                mode = str(mode_cv).lower() if isinstance(mode_cv, str) else ""
                if self.target == "macos-arm64" and mode.startswith("c:"):
                    from ..darwin_callbacks import emit_callback
                    emit_callback(self, fn_qn, mode, e)
                    return
                if mode == "wndproc" and self.target == "windows-x64":
                    self._emit_native_callback_wndproc(fn_qn, e)
                    return
                if self._native_signature(e.args[1], callback=True):
                    self._emit_typed_native_callback(fn_qn, e.args[1], e)
                    return
                raise self.error(f"nativeCallback: unsupported callback ABI '{mode}'", e)

            # Builtin toNumber(x)
            if callee_name == 'toNumber' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64("rcx", "rax")  # mov rcx,rax
                a.call('fn_toNumber')
                return

            # Builtin toFloat(x): parse/coerce numerics but preserve exact
            # integer-valued floats as floats instead of normalizing to TAG_INT.
            if callee_name == 'toFloat' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64("rcx", "rax")
                a.call('fn_toFloat')
                return

            # Builtin typeof(x)
            if callee_name == 'typeof' and len(e.args) == 1:
                arg = e.args[0]
                known_lbl = self._opt_try_known_type_label(arg, detailed=False)
                if isinstance(known_lbl, str) and known_lbl:
                    if not self._opt_type_query_can_elide_evaluation(arg):
                        self.emit_expr(arg)
                    a.mark(f'known_type_label_fast_{self.new_label_id()}')
                    a.lea_rax_rip(known_lbl)
                    return
                arg_name = self._type_query_qname(arg)
                if arg_name is not None:
                    arg_name = self._apply_import_alias(str(arg_name))
                # Special case: typeof(<struct_name>) should be "struct".
                if arg_name is not None and arg_name in self.struct_fields:
                    a.lea_rax_rip('obj_type_struct')
                    return
                # Special case: typeof(<enum_name>) or typeof(<enum_name.variant>) should be "enum".
                if arg_name is not None:
                    if hasattr(self, "enum_id") and arg_name in getattr(self, "enum_id", {}):
                        a.lea_rax_rip('obj_type_enum')
                        return
                    if "." in arg_name and hasattr(self, "enum_variants"):
                        base, var = self._apply_import_alias(arg_name).rsplit(".", 1)
                        if base in getattr(self, "enum_id", {}) and var in getattr(self, "enum_variants", {}).get(base,
                                                                                                                  []):
                            a.lea_rax_rip('obj_type_enum')
                            return

                self.emit_expr(arg)
                a.mov_r64_r64("rcx", "rax")  # mov rcx,rax
                a.call('fn_typeof')
                return

            # Builtin typeName(x)
            if callee_name == 'typeName' and len(e.args) == 1:
                arg = e.args[0]
                known_lbl = self._opt_try_known_type_label(arg, detailed=True)
                if isinstance(known_lbl, str) and known_lbl:
                    if not self._opt_type_query_can_elide_evaluation(arg):
                        self.emit_expr(arg)
                    a.mark(f'known_type_label_fast_{self.new_label_id()}')
                    a.lea_rax_rip(known_lbl)
                    return
                arg_name = self._type_query_qname(arg)
                if arg_name is not None:
                    arg_name = self._apply_import_alias(str(arg_name))

                # Special case: typeName(<struct_name>) -> "<struct_name>".
                if arg_name is not None and arg_name in self.struct_fields:
                    lbl = None
                    try:
                        lbl = getattr(self, 'typename_struct_by_qname', {}).get(arg_name)
                    except Exception:
                        lbl = None
                    if isinstance(lbl, str) and lbl:
                        a.lea_rax_rip(lbl)
                    else:
                        # fallback
                        a.lea_rax_rip('obj_type_struct')
                    return

                # Special case: typeName(<enum_name>) or typeName(<enum_name.variant>) -> "<enum_name>".
                if arg_name is not None:
                    try:
                        if hasattr(self, 'enum_id') and arg_name in getattr(self, 'enum_id', {}):
                            lbl = getattr(self, 'typename_enum_by_qname', {}).get(arg_name)
                            if isinstance(lbl, str) and lbl:
                                a.lea_rax_rip(lbl)
                            else:
                                a.lea_rax_rip('obj_type_enum')
                            return

                        if "." in arg_name and hasattr(self, 'enum_variants'):
                            base, var = arg_name.rsplit(".", 1)
                            base = self._apply_import_alias(base)
                            if base in getattr(self, 'enum_id', {}) and var in getattr(self, 'enum_variants', {}).get(base, []):
                                lbl = getattr(self, 'typename_enum_by_qname', {}).get(base)
                                if isinstance(lbl, str) and lbl:
                                    a.lea_rax_rip(lbl)
                                else:
                                    a.lea_rax_rip('obj_type_enum')
                                return
                    except Exception:
                        pass

                # General case: evaluate expression and dispatch in runtime helper.
                self.emit_expr(arg)
                a.mov_r64_r64('rcx', 'rax')
                a.call('fn_typeName')
                return

            # Allocation-free scalar GC diagnostics.
            if callee_name == 'gc_stat' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64("rcx", "rax")
                a.call('fn_gc_stat')
                return
            if callee_name == 'gc_lock_stat' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64("rcx", "rax")
                a.call('fn_gc_lock_stat')
                return

            # Builtin heap_count()
            if callee_name == 'heap_count' and len(e.args) == 0:
                a.call('fn_heap_count')
                return

            # Builtin heap_bytes_used()
            if callee_name == 'heap_bytes_used' and len(e.args) == 0:
                a.call('fn_heap_bytes_used')
                return

            # Internal region-copy bounds for managed object pointers.
            if callee_name in ('nativeHeapBase', 'nativeHeapFrontier'):
                if len(e.args) != 0:
                    raise self.error(f'{callee_name}() expects 0 arguments', e)
                a.mov_rax_rip_qword('heap_base' if callee_name == 'nativeHeapBase' else 'heap_ptr')
                a.shl_rax_imm8(3)
                a.or_rax_imm8(TAG_INT)
                return

            # Builtin heap_free_bytes()
            if callee_name == 'heap_free_bytes' and len(e.args) == 0:
                a.call('fn_heap_free_bytes')
                return

            # Builtin heap_free_blocks()
            if callee_name == 'heap_free_blocks' and len(e.args) == 0:
                a.call('fn_heap_free_blocks')
                return

            # Async is a nonblocking request only in explicitly concurrent images.
            if callee_name == 'gc_collect_async':
                if len(e.args) != 0:
                    raise self.error('gc_collect_async() expects 0 arguments', e)
                self.emit_gc_release_handoffs()
                a.call('fn_gc_concurrent_request' if self.heap_config.get('gc_concurrent') else 'fn_gc_collect')
                a.mov_rax_imm64(enc_void())
                return

            if callee_name == 'gc_frame_step':
                if len(e.args) != 1:
                    raise self.error('gc_frame_step() expects 1 argument', e)
                self.emit_expr(e.args[0])
                a.mov_r64_r64('rcx', 'rax')
                a.mov_r32_imm32('r10d', 1)
                a.call('fn_builtin_gc_frame_step')
                return

            # Builtin gc_collect()
            if callee_name == 'gc_collect' and len(e.args) == 0:
                self.emit_gc_release_handoffs()
                a.call('fn_gc_collect')
                a.mov_rax_imm64(enc_void())
                return

            # Builtin gc_set_limit(limitBytes)
            if callee_name == 'gc_set_limit' and len(e.args) == 1:
                self.emit_expr(e.args[0])
                a.mov_r64_r64("rcx", "rax")
                a.mov_r32_imm32("r10d", 1)
                a.call('fn_builtin_gc_set_limit')
                return

            # Builtin heap_bytes_committed()
            if callee_name == "heap_bytes_committed":
                a.call('fn_heap_bytes_committed')
                return

            # Builtin heap_bytes_reserved()
            if callee_name == "heap_bytes_reserved":
                a.call('fn_heap_bytes_reserved')
                return

            # Builtin callStats() -> array<callStat> (enabled only with --profile-calls)
            if callee_name == 'callStats' and len(e.args) == 0:
                if bool(getattr(self, 'call_profile', False)):
                    a.call('fn_callStats')
                    return

            # Inline function expansion (direct calls only).
            inline_used = (int((getattr(self, '_inline_emitted_bytes', {}) or {}).get(callee_name, 0) or 0)
                           if callee_name is not None else 0)
            if (callee_name is not None
                    and not self.debug_info
                    and callee_name not in getattr(self, 'mutable_user_functions', set())
                    and inline_used < self._pgo_inline_budget(callee_name)
                    and not any(bool(getattr(arg, 'stack_variadic', False)) for arg in list(getattr(e, 'args', []) or []))
                    and callee_name in (getattr(self, 'inline_functions', {}) or {})):
                b = None
                try:
                    b = self.resolve_binding(callee_name)
                except Exception:
                    b = None
                # Only inline if the identifier refers to the global function binding.
                if b is None or getattr(b, 'kind', None) == 'global':
                    self._emit_inline_call(e, callee_name)
                    self._emit_auto_errprop()
                    return

            # Extern calls are handled via stub-only OBJ_BUILTIN values.
            # Extern identifiers are hoisted as global bindings and initialized to
            # OBJ_BUILTIN stubs in CodegenStmt.

            # Struct constructor call: StructName(arg0, arg1, ...)
            if callee_name is not None and callee_name in self.struct_fields:
                sname = callee_name
                if sname in (getattr(self, 'abstract_classes', set()) or set()) and not raw_class_constructor:
                    raise self.error(f"Cannot instantiate abstract class '{sname}'", e)
                ctor_arity = (getattr(self, 'class_constructor_arities', {}) or {}).get(sname)
                if ctor_arity is not None and not raw_class_constructor:
                    full_name = f'__ml_ctor${sname}${ctor_arity[1]}'
                    if ctor_arity[2]:
                        owner = (self.current_qname_prefix or "").rstrip(".").removesuffix(".__static__")
                        scope = 2 if owner == sname else int(sname in self.class_ancestors.get(owner, []))
                        target, message = ml.resolve_constructor(ctor_arity[2], e, scope)
                        if message:
                            raise self.error(f"{message} for {sname}", e)
                        if target:
                            full_name = f'__ml_ctor${sname}${target.name}'
                        else:
                            scope = max((ml._ctor_access(m) for m in ctor_arity[2]
                                         if ml._ctor_access(m) <= scope), default=0)
                            suffix = f"access{scope}$" if scope else ""
                            full_name = f'__ml_ctor${sname}${suffix}{len(e.args)}'
                    full_fn = (getattr(self, 'user_functions', {}) or {}).get(full_name)
                    if full_fn is None:
                        raise self.error(f"Missing constructor for class '{sname}'", e)
                    normalized = self._normalize_declared_call_args(e, full_fn)
                    nargs = len(normalized)
                    base = self.alloc_expr_temps(nargs * 8) if nargs else 0
                    for i, arg in enumerate(normalized):
                        self.emit_expr(arg)
                        a.mov_membase_disp_r64('rsp', base + i * 8, 'rax')
                    for i, reg in enumerate(('rcx', 'rdx', 'r8', 'r9')[:nargs]):
                        a.mov_r64_membase_disp(reg, 'rsp', base + i * 8)
                    for i in range(4, nargs):
                        a.mov_r64_membase_disp('r10', 'rsp', base + i * 8)
                        a.mov_membase_disp_r64('rsp', 0x20 + (i - 4) * 8, 'r10')
                    a.mov_r64_imm64('r10', enc_void())
                    a.call(f'fn_user_{full_name}')
                    self._emit_auto_errprop()
                    if nargs:
                        self.free_expr_temps(nargs * 8)
                    return
                fields = self.struct_fields[sname]
                n = len(fields)

                # Built-in `error(code, message)` constructor:
                # even though the underlying struct has more fields, we keep the
                # surface API at 2 args and auto-fill script/func/line.
                if sname == 'error':
                    if len(e.args) != 2:
                        raise self.error(f"Struct {sname} expects 2 args, got {len(e.args)}", e)
                    n = 5
                else:
                    if len(e.args) > n:
                        raise self.error(f"Struct {sname} expects at most {n} args, got {len(e.args)}", e)
                    completed = list(e.args)
                    defaults = list((getattr(self, 'struct_field_defaults', {}) or {}).get(sname, []) or [])
                    while len(completed) < n:
                        index = len(completed)
                        default = defaults[index] if index < len(defaults) else None
                        if default is None:
                            raise self.error(f"Missing field argument '{fields[index]}' for struct {sname}", e)
                        completed.append(self._declared_default_expr(default, sname + '.__default__'))
                    e.args = completed

                binary_layout = (getattr(self, 'extern_structs', {}) or {}).get(sname)
                if binary_layout and not binary_layout.get('binary'):
                    binary_layout = None
                size = 8 + (int(binary_layout['size']) if binary_layout else n * 8)
                a.mov_rcx_imm32(size)
                a.call('fn_alloc')

                # spill base pointer (rax) into expression-temp area
                base_off = self.alloc_expr_temps(8)
                a.mov_rsp_disp32_rax(base_off)
                a.mov_r11_rax()

                # header: type / struct_id
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRUCT, qword=False)
                sid = self.struct_id.get(sname, 0)
                native_semantics.type_store(self, 'r11', 4, 'struct', sid)
                if binary_layout:
                    self._emit_binary_zero_payload('r11', int(binary_layout['size']))

                field_contracts = self.struct_field_types.get(sname, [])
                field_failure = (f"struct_fields_done_{self.new_label_id()}"
                                 if binary_layout or any(ty for ty, _ in field_contracts) else '')
                # fill fields in order
                for i, arg in enumerate(e.args):
                    if binary_layout:
                        self.emit_expr(arg)
                        a.mov_r64_membase_disp('r11', 'rsp', base_off)
                        self._emit_binary_field_store(str(binary_layout['types'][i]).lower(),
                                                      'r11', 8 + int(binary_layout['offsets'][i]), field_failure)
                        continue
                    if raw_class_constructor and isinstance(arg, ml.TypeGuard) and arg.binding_write == 4:
                        a.mov_rax_imm64(enc_void())
                    elif i < len(field_contracts) and field_contracts[i][0]:
                        field_ty, field_optional = field_contracts[i]
                        guarded_arg = ml.TypeGuard(arg, str(field_ty), bool(field_optional), 2)
                        for attr in ('_pos', '_filename'):
                            if hasattr(arg, attr):
                                setattr(guarded_arg, attr, getattr(arg, attr))
                        self._emit_type_guard(guarded_arg, field_failure)
                    else:
                        self.emit_expr(arg)
                    # restore base pointer into r11 (do NOT clobber rax)
                    a.mov_r64_membase_disp("r11", "rsp", base_off)
                    disp = 8 + i * 8
                    a.mov_membase_disp_r64("r11", disp, "rax")

                # Auto-fill error origin fields: script, func, line
                if sname == 'error':
                    a.mov_r64_membase_disp("r11", "rsp", base_off)
                    a.mov_rax_rip_qword('dbg_loc_script')
                    a.mov_membase_disp_r64('r11', 8 + 2 * 8, 'rax')
                    a.mov_rax_rip_qword('dbg_loc_func')
                    a.mov_membase_disp_r64('r11', 8 + 3 * 8, 'rax')
                    a.mov_rax_rip_qword('dbg_loc_line')
                    a.mov_membase_disp_r64('r11', 8 + 4 * 8, 'rax')

                # return ptr in rax
                init_method = ((getattr(self, 'struct_methods', {}) or {}).get(sname, {}) or {}).get('init') if sname in (getattr(self, 'class_names', set()) or set()) and not raw_class_constructor else None
                if init_method:
                    a.mov_r64_membase_disp('rcx', 'rsp', base_off)
                    a.mov_r64_imm64('r10', enc_void())
                    a.call(f'fn_user_{init_method}')
                    self._emit_auto_errprop()
                a.mov_rax_rsp_disp32(base_off)
                if field_failure:
                    a.mark(field_failure)
                self.free_expr_temps(8)
                if field_failure:
                    self._emit_auto_errprop()
                return
            # If the callee is a known user function (by qualified name), enforce arity at compile time.
            # This keeps "foo expects N args" as a compile-time error for direct calls like foo(...),
            # while still allowing function values of unknown provenance to be called (runtime-checked).
            if callee_name is not None and callee_name in self.user_functions:
                # Only enforce arity if this identifier currently resolves to the *global* function binding.
                # If it is shadowed by a local (e.g. nested function statement `function foo`), we must not
                # treat it as the top-level function.
                b = None
                try:
                    b = self.resolve_binding(callee_name)
                except Exception:
                    b = None
                if b is None or getattr(b, "kind", None) == "global":
                    fn = self.user_functions.get(callee_name)
                    expected = len(getattr(fn, "params", []) or []) if fn is not None else 0
                    if len(call_args) != expected:
                        raise self.error(f"Function {callee_name} expects {expected} args, got {len(call_args)}", e)

            # If the callee is a known extern (by qualified name), enforce arity at compile time for
            # direct calls like `MessageBoxA(...)`. This keeps "expects N args" as a compile-time error
            # even though externs are stub-only values (OBJ_BUILTIN), while still allowing calls through
            # unknown function values (e.g. `f = MessageBoxA; f(...)`) to be runtime-checked.
            if callee_name is not None and callee_name in self.extern_sigs:
                b = None
                try:
                    b = self.resolve_binding(callee_name)
                except Exception:
                    b = None
                if b is None or getattr(b, "kind", None) == "global":
                    sig = self.extern_sigs.get(callee_name) or {}
                    ext_params = list(sig.get("params", []) or [])
                    expected = len(ext_params)
                    required = expected
                    while required > 0:
                        p = ext_params[required - 1]
                        if not (isinstance(p, dict) and bool(p.get('out', False))):
                            break
                        required -= 1
                    if not (required <= len(call_args) <= expected):
                        want = str(expected) if required == expected else f"{required}..{expected}"
                        raise self.error(f"Extern {callee_name} expects {want} args, got {len(call_args)}", e)
                    if len(call_args) < expected:
                        self._emit_extern_call(e, callee_name)
                        self._emit_auto_errprop()
                        return

            # Indirect call: evaluate callee expression to a function value and call via code_ptr.
            #
            # This implements first-class functions:
            #   f = add
            #   f(1,2)
            if callee_expr is None:
                raise self.error("Invalid call node (missing callee)", e)

            nargs = len(call_args)

            # Only method-style calls (obj.member(...)) should produce a runtime error when
            # the member is missing / not callable. Plain indirect calls keep the historical
            # behavior of evaluating to void on type mismatch.
            callee_is_member = hasattr(ml, 'Member') and isinstance(callee_expr, ml.Member)
            direct_guard_obj_lbl = None
            direct_guard_call_lbl = None
            direct_guard_builtin_nargs = False
            if not callee_is_member and callee_name is not None:
                b = None
                try:
                    b = self.resolve_binding(callee_name)
                except Exception:
                    b = None
                if b is None or getattr(b, 'kind', None) == 'global':
                    if callee_name in (getattr(self, 'user_functions', {}) or {}):
                        obj_lbl = (getattr(self, 'function_static_obj_labels', {}) or {}).get(callee_name)
                        if isinstance(obj_lbl, str) and obj_lbl:
                            direct_guard_obj_lbl = obj_lbl
                            direct_guard_call_lbl = f"fn_user_{callee_name}"
                            direct_guard_builtin_nargs = False
                    elif callee_name in (getattr(self, 'builtin_specs', {}) or {}):
                        spec = (getattr(self, 'builtin_specs', {}) or {}).get(callee_name)
                        obj_lbl = (getattr(self, 'builtin_static_obj_labels', {}) or {}).get(callee_name)
                        try:
                            min_a, max_a, code_lbl = spec
                        except Exception:
                            min_a = max_a = code_lbl = None
                        if isinstance(obj_lbl, str) and obj_lbl and isinstance(code_lbl, str) and int(min_a) <= nargs <= int(max_a):
                            direct_guard_obj_lbl = obj_lbl
                            direct_guard_call_lbl = str(code_lbl)
                            direct_guard_builtin_nargs = True
                    elif callee_name in (getattr(self, 'extern_sigs', {}) or {}):
                        obj_lbl = (getattr(self, 'extern_static_obj_labels', {}) or {}).get(callee_name)
                        stub_lbl = (getattr(self, 'extern_stub_labels', {}) or {}).get(callee_name)
                        if isinstance(obj_lbl, str) and obj_lbl and isinstance(stub_lbl, str) and stub_lbl:
                            direct_guard_obj_lbl = obj_lbl
                            direct_guard_call_lbl = stub_lbl
                            direct_guard_builtin_nargs = True
            callee_desc = None
            if callee_is_member:
                def _qname_parts_any(x: Any) -> Optional[List[str]]:
                    if isinstance(x, ml.Var):
                        nm = str(getattr(x, 'name', ''))
                        return nm.split('.') if nm else None
                    if hasattr(ml, 'Member') and isinstance(x, ml.Member):
                        tgt2 = getattr(x, 'target', None)
                        if tgt2 is None:
                            tgt2 = getattr(x, 'obj', None)
                        base2 = _qname_parts_any(tgt2)
                        if base2 is None:
                            return None
                        nm2 = getattr(x, 'name', None)
                        if nm2 is None:
                            nm2 = getattr(x, 'field', None)
                        if nm2 is None:
                            return None
                        return base2 + [str(nm2)]
                    return None

                try:
                    p = _qname_parts_any(callee_expr)
                    if p is not None and len(p) > 0:
                        callee_desc = ".".join(p)
                except Exception:
                    callee_desc = None
                if not callee_desc:
                    # fall back to the immediate member name
                    try:
                        nm = getattr(callee_expr, 'name', None)
                        if nm is None:
                            nm = getattr(callee_expr, 'field', None)
                        callee_desc = str(nm) if nm is not None else None
                    except Exception:
                        callee_desc = None

            # Evaluate callee + args into a nested-safe temp area: [callee, arg0, arg1, ...]
            # Member-call diagnostics need a few extra temp roots for assembled error strings;
            # plain indirect calls do not.
            diag_extra = 24 if callee_is_member else 0
            stack_varargs: dict[int, tuple[Any, int]] = {}
            stack_vararg_bytes = 0
            for index, arg in enumerate(call_args):
                if (isinstance(arg, getattr(ml, 'ArrayLit', ()))
                        and bool(getattr(arg, 'stack_variadic', False))):
                    stack_varargs[index] = (arg, stack_vararg_bytes)
                    stack_vararg_bytes += 8 + len(list(getattr(arg, 'items', []) or [])) * 8
            temp_bytes = (nargs + 1) * 8 + diag_extra + stack_vararg_bytes
            base = self.alloc_expr_temps(temp_bytes)
            void_imm = enc_void()
            if callee_is_member:
                # Init diag temp slots to void (GC-safe even on first use)
                a.mov_membase_disp_imm32("rsp", base + (nargs + 1) * 8 + 0, void_imm, qword=True)
                a.mov_membase_disp_imm32("rsp", base + (nargs + 1) * 8 + 8, void_imm, qword=True)
                a.mov_membase_disp_imm32("rsp", base + (nargs + 1) * 8 + 16, void_imm, qword=True)


            self.emit_expr(callee_expr)
            a.mov_rsp_disp32_rax(base)

            stack_region = base + (nargs + 1) * 8 + diag_extra
            for stack_array, relative in stack_varargs.values():
                item_count = len(list(getattr(stack_array, 'items', []) or []))
                a.mov_membase_disp_imm32('rsp', stack_region + relative, OBJ_ARRAY_IMM, qword=False)
                a.mov_membase_disp_imm32('rsp', stack_region + relative + 4, item_count, qword=False)
                for item_index in range(item_count):
                    a.mov_membase_disp_imm32('rsp', stack_region + relative + 8 + item_index * 8,
                                             void_imm, qword=True)

            for i, arg in enumerate(call_args):
                if arg is None:
                    # injected dummy receiver for type-qualified helper instance method calls
                    a.mov_rax_imm64(enc_void())
                elif i in stack_varargs:
                    stack_array, relative = stack_varargs[i]
                    for item_index, item in enumerate(list(getattr(stack_array, 'items', []) or [])):
                        self.emit_expr(item)
                        a.mov_rsp_disp32_rax(stack_region + relative + 8 + item_index * 8)
                    a.lea_r64_membase_disp('rax', 'rsp', stack_region + relative)
                else:
                    self.emit_expr(arg)
                a.mov_rsp_disp32_rax(base + (i + 1) * 8)

            devirt_done_lbl = None
            if direct_guard_obj_lbl and direct_guard_call_lbl:
                l_devirt_indirect = f"icall_devirt_indirect_{self.new_label_id()}"
                devirt_done_lbl = f"icall_devirt_done_{self.new_label_id()}"

                # Compare the already-evaluated callee value against the expected immutable
                # top-level function object. If the global binding was rebound while still
                # preserving call semantics, we fall back to the generic indirect path.
                a.mov_r64_membase_disp("r11", "rsp", base)
                a.lea_rax_rip(direct_guard_obj_lbl)
                a.cmp_r64_r64("r11", "rax")
                a.jcc("ne", l_devirt_indirect)

                if nargs >= 1:
                    a.mov_r64_membase_disp("rcx", "rsp", base + 8)
                if nargs >= 2:
                    a.mov_r64_membase_disp("rdx", "rsp", base + 16)
                if nargs >= 3:
                    a.mov_r64_membase_disp("r8", "rsp", base + 24)
                if nargs >= 4:
                    a.mov_r64_membase_disp("r9", "rsp", base + 32)
                if nargs > 4:
                    for i in range(4, nargs):
                        a.mov_r64_membase_disp("r10", "rsp", base + (i + 1) * 8)
                        a.mov_membase_disp_r64("rsp", 0x20 + (i - 4) * 8, "r10")

                if direct_guard_builtin_nargs:
                    a.mov_r32_imm32("r10d", nargs)
                else:
                    a.mov_r64_imm64("r10", enc_void())
                a.call(direct_guard_call_lbl)
                self._emit_auto_errprop()
                a.jmp(devirt_done_lbl)
                a.mark(l_devirt_indirect)

            # Load register args (Windows x64): RCX,RDX,R8,R9
            if nargs >= 1:
                a.mov_r64_membase_disp("rcx", "rsp", base + 8)
            if nargs >= 2:
                a.mov_r64_membase_disp("rdx", "rsp", base + 16)
            if nargs >= 3:
                a.mov_r64_membase_disp("r8", "rsp", base + 24)
            if nargs >= 4:
                a.mov_r64_membase_disp("r9", "rsp", base + 32)

            # Stack args (arg5+): placed right above caller shadow space at [rsp+0x20]...
            if nargs > 4:
                for i in range(4, nargs):
                    a.mov_r64_membase_disp("r10", "rsp", base + (i + 1) * 8)
                    a.mov_membase_disp_r64("rsp", 0x20 + (i - 4) * 8, "r10")

            # r11 = callee value
            a.mov_r64_membase_disp("r11", "rsp", base)

            fid = self.new_label_id()
            l_fail = f"icall_fail_{fid}"
            l_done = f"icall_done_{fid}"

            # Tag check: must be pointer
            a.mov_r64_r64("r10", "r11")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_PTR)
            a.jcc("ne", l_fail)

            # Type check: must be OBJ_FUNCTION / OBJ_CLOSURE / OBJ_STRUCTTYPE / OBJ_BUILTIN
            a.mov_r32_membase_disp("r10d", "r11", 0)
            l_fun = f"icall_fun_{fid}"
            l_clo = f"icall_clo_{fid}"
            l_stt = f"icall_stt_{fid}"
            l_blt = f"icall_blt_{fid}"

            a.cmp_r32_imm("r10d", OBJ_FUNCTION)
            a.jcc("e", l_fun)
            a.cmp_r32_imm("r10d", OBJ_CLOSURE)
            a.jcc("e", l_clo)
            a.cmp_r32_imm("r10d", OBJ_STRUCTTYPE)
            a.jcc("e", l_stt)
            a.cmp_r32_imm("r10d", OBJ_BUILTIN)
            a.jcc("e", l_blt)
            a.jmp(l_fail)

            a.mark(l_fun)
            # Arity check
            a.mov_r32_membase_disp("r10d", "r11", 4)
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("ne", l_fail)

            a.mov_r64_imm64("r10", enc_void())
            a.call_membase_disp("r11", 8)
            a.jmp(l_done)

            a.mark(l_clo)
            # Arity check
            a.mov_r32_membase_disp("r10d", "r11", 4)
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("ne", l_fail)

            a.mov_r64_membase_disp("r10", "r11", 16)
            a.call_membase_disp("r11", 8)
            a.jmp(l_done)

            a.mark(l_blt)
            # Arity range check: min <= nargs <= max
            a.mov_r32_membase_disp("r10d", "r11", 4)  # min
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("g", l_fail)
            a.mov_r32_membase_disp("r10d", "r11", 8)  # max
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("l", l_fail)

            # Pass nargs in r10d for builtin stubs (internal convention)
            a.mov_r32_imm32("r10d", nargs)

            a.call_membase_disp("r11", 16)
            a.jmp(l_done)

            a.mark(l_stt)
            if native_semantics.active(self):
                # Host helpers know binary layouts and contracts of types that
                # were not visible when this library was built. Arguments and
                # the type object are already rooted and evaluated exactly once.
                self._emit_native_semantic_call(
                    f'call:{nargs}',
                    [ml.DeferredCapture(base + i * 8) for i in range(nargs + 1)], e)
                a.jmp(l_done)
            # Structtype flags: bit 0 forbids abstract construction; bit 1
            # points to a legacy initializer; bit 2 selects class factories.
            lid_class = self.new_label_id()
            l_stt_concrete = f"icall_stt_concrete_{lid_class}"
            l_stt_fields = f"icall_stt_fields_{lid_class}"
            a.mov_r32_membase_disp("r10d", "r11", 12)
            a.and_r32_imm("r10d", 1)
            a.test_r32_r32("r10d", "r10d")
            a.jcc("e", l_stt_concrete)
            self._emit_make_error_const(ERR_CALL_NOT_CALLABLE, "Cannot instantiate abstract class")
            a.jmp(l_done)
            a.mark(l_stt_concrete)
            a.mov_r32_membase_disp("r10d", "r11", 12)
            a.and_r32_imm("r10d", 4)
            a.test_r32_r32("r10d", "r10d")
            a.jcc("e", l_stt_fields)
            a.mov_r32_membase_disp("r10d", "r11", 24)
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("g", l_fail)
            a.mov_r32_membase_disp("r10d", "r11", 28)
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("l", l_fail)
            a.mov_r64_imm64("r10", enc_void())
            a.call_membase_disp("r11", 32 + nargs * 8)
            a.jmp(l_done)
            a.mark(l_stt_fields)
            a.mov_r32_membase_disp("r10d", "r11", 4)
            a.cmp_r32_imm("r10d", nargs)
            a.jcc("ne", l_fail)

            # Special-case: built-in `error(code, message)` constructor.
            # The surface API keeps 2 args, but the underlying struct has 5 fields:
            #   error(code, message, script, func, line)
            # We auto-fill script/func/line from the current debug-loc globals so
            # runtime/builtin-generated errors still report the correct callsite.
            if nargs == 2:
                lid_err = self.new_label_id()
                l_stt_normal = f"icall_stt_normal_{lid_err}"

                # if struct_id != ERROR_STRUCT_ID -> normal struct construction
                a.mov_r32_membase_disp("r10d", "r11", 8)  # struct_id (u32)
                a.cmp_r32_imm("r10d", ERROR_STRUCT_ID)
                a.jcc("ne", l_stt_normal)

                # Allocate 5-field error struct: 8-byte header + 5*8 = 48 bytes
                a.mov_rcx_imm32(48)
                a.call("fn_alloc")

                # keep struct base pointer in r11 so we can freely use rax as scratch
                a.mov_r11_rax()

                # header: type / struct_id
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRUCT, qword=False)
                a.mov_membase_disp_imm32("r11", 4, ERROR_STRUCT_ID, qword=False)

                # field0/1 from temp args (code, message)
                a.mov_r64_membase_disp("r10", "rsp", base + 8)
                a.mov_membase_disp_r64("r11", 8, "r10")
                a.mov_r64_membase_disp("r10", "rsp", base + 16)
                a.mov_membase_disp_r64("r11", 16, "r10")

                # field2/3/4 from debug-loc globals
                a.mov_rax_rip_qword('dbg_loc_script')
                a.mov_membase_disp_r64('r11', 24, 'rax')
                a.mov_rax_rip_qword('dbg_loc_func')
                a.mov_membase_disp_r64('r11', 32, 'rax')
                a.mov_rax_rip_qword('dbg_loc_line')
                a.mov_membase_disp_r64('r11', 40, 'rax')

                # return ptr in rax
                a.mov_rax_r11()

                a.jmp(l_done)

                a.mark(l_stt_normal)

            # The type object selected at runtime owns the field contracts.
            self._emit_indirect_struct_guards(nargs, base, l_done, e)
            binary_indirect = [(self.struct_id.get(name), layout)
                               for name, layout in (getattr(self, 'extern_structs', {}) or {}).items()
                               if layout.get('binary') and len(layout['fields']) == nargs
                               and name in self.struct_id]
            if binary_indirect:
                regular_indirect = f'icall_stt_regular_{self.new_label_id()}'
                a.mov_r64_membase_disp('r11', 'rsp', base)
                a.mov_r32_membase_disp('r10d', 'r11', 8)
                for sid, _ in binary_indirect:
                    native_semantics.type_cmp(self, 'r10d', 'struct', sid)
                    a.jcc('e', f'icall_binary_{sid}_{regular_indirect}')
                a.jmp(regular_indirect)
                for sid, layout in binary_indirect:
                    a.mark(f'icall_binary_{sid}_{regular_indirect}')
                    a.mov_rcx_imm32(8 + int(layout['size']))
                    a.call('fn_alloc')
                    a.mov_r64_r64('r12', 'rax')
                    a.mov_membase_disp_imm32('r12', 0, OBJ_STRUCT, qword=False)
                    native_semantics.type_store(self, 'r12', 4, 'struct', sid)
                    self._emit_binary_zero_payload('r12', int(layout['size']))
                    for i, typ in enumerate(layout['types']):
                        a.mov_r64_membase_disp('rax', 'rsp', base + (i + 1) * 8)
                        self._emit_binary_field_store(str(typ).lower(), 'r12', 8 + int(layout['offsets'][i]), l_done)
                    a.mov_r64_r64('rax', 'r12')
                    a.jmp(l_done)
                a.mark(regular_indirect)
            # Allocate struct instance (payload 8 + nargs * 8 bytes)
            a.mov_rcx_imm32(8 + nargs * 8)
            a.call("fn_alloc")

            # reload callee in r11 (fn_alloc clobbers r10/r11)
            a.mov_r64_membase_disp("r11", "rsp", base)

            # header: type / struct_id
            a.mov_membase_disp_imm32("rax", 0, OBJ_STRUCT, qword=False)
            a.mov_r32_membase_disp("r10d", "r11", 8)  # struct_id (u32)
            a.mov_membase_disp_r32("rax", 4, "r10d")

            # fill fields in order from temp args
            for i in range(nargs):
                a.mov_r64_membase_disp("r10", "rsp", base + (i + 1) * 8)
                a.mov_membase_disp_r64("rax", 8 + i * 8, "r10")

            l_stt_no_init = f"icall_stt_no_init_{lid_class}"
            a.mov_r64_membase_disp("r11", "rsp", base)
            a.mov_r32_membase_disp("r10d", "r11", 12)
            a.and_r32_imm("r10d", 2)
            a.test_r32_r32("r10d", "r10d")
            a.jcc("e", l_stt_no_init)
            a.mov_rsp_disp32_rax(base)
            a.mov_r64_r64("rcx", "rax")
            a.mov_r64_imm64("r10", enc_void())
            a.call_membase_disp("r11", 16)
            self._emit_auto_errprop()
            a.mov_rax_rsp_disp32(base)
            a.mark(l_stt_no_init)

            a.jmp(l_done)
            a.mark(l_fail)
            # Strict void:
            # - calling void() must raise an error
            # - calling a missing member (member lookup returned void) should report "no such function"
            # Keep legacy behavior for other non-callables (return void) for non-member calls.
            lidv = self.new_label_id()
            l_not_void = f"icall_not_void_{lidv}"
            a.mov_r64_r64("r10", "r11")
            a.and_r64_imm("r10", 7)
            a.cmp_r64_imm("r10", TAG_VOID)
            a.jcc("ne", l_not_void)

            if callee_is_member:
                recv = "receiver"
                meth = None
                if isinstance(callee_desc, str) and "." in callee_desc:
                    recv, meth = callee_desc.rsplit(".", 1)
                if not meth:
                    meth = callee_desc or "member"
                self._emit_make_error_const(ERR_CALL_NOT_CALLABLE, f"'{recv}' has no function '{meth}'")
            else:
                self._emit_make_error_const(ERR_CALL_NOT_CALLABLE, "Cannot call void")

            a.jmp(l_done)

            a.mark(l_not_void)
            if callee_is_member:
                # Improve diagnostics for member-call failures (wrong arity / non-callable).
                # When the callee is a function/builtin/structtype value, we can read the expected arity
                # from the object header and format a helpful error string at runtime.
                desc_s = str(callee_desc or "member")

                # Constant string fragments in .rdata
                lbl_pref = f"objstr_{len(self.rdata.labels)}"
                self.rdata.add_obj_string(lbl_pref, f"Cannot call '{desc_s}' with {nargs} args (expected ")
                lbl_p3 = f"objstr_{len(self.rdata.labels)}"
                self.rdata.add_obj_string(lbl_p3, "..")
                lbl_p4 = f"objstr_{len(self.rdata.labels)}"
                self.rdata.add_obj_string(lbl_p4, ")")

                # temp slots: msg_ptr, min, max (all tagged values / pointers)
                tmp = base + (nargs + 1) * 8  # diag temp slots (reserved with base)

                lidm = self.new_label_id()
                l_simple = f"icall_mdiag_simple_{lidm}"
                l_fun = f"icall_mdiag_fun_{lidm}"
                l_blt = f"icall_mdiag_blt_{lidm}"
                l_stt = f"icall_mdiag_stt_{lidm}"
                l_done_msg = f"icall_mdiag_done_{lidm}"

                # if not ptr -> simple message
                a.mov_r64_r64("r10", "r11")
                a.and_r64_imm("r10", 7)
                a.cmp_r64_imm("r10", TAG_PTR)
                a.jcc("ne", l_simple)

                # type dispatch
                a.mov_r32_membase_disp("r10d", "r11", 0)
                a.cmp_r32_imm("r10d", OBJ_FUNCTION)
                a.jcc("e", l_fun)
                a.cmp_r32_imm("r10d", OBJ_CLOSURE)
                a.jcc("e", l_fun)
                a.cmp_r32_imm("r10d", OBJ_BUILTIN)
                a.jcc("e", l_blt)
                a.cmp_r32_imm("r10d", OBJ_STRUCTTYPE)
                a.jcc("e", l_stt)
                a.jmp(l_simple)

                # -------- function: expected exact arity --------
                a.mark(l_fun)
                a.mov_r32_membase_disp("r10d", "r11", 4)  # expected (u32)
                a.mov_r64_r64("r10", "r10")               # zero-extend
                a.shl_r64_imm8("r10", 3)
                a.or_r64_imm("r10", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp + 8, "r10")  # tmp+8 = expected

                a.lea_rax_rip(lbl_pref)
                a.mov_r64_r64("rcx", "rax")
                a.mov_r64_membase_disp("rdx", "rsp", tmp + 8)  # expected
                a.call("fn_add_string")

                a.mov_r64_r64("rcx", "rax")
                a.lea_rax_rip(lbl_p4)
                a.mov_r64_r64("rdx", "rax")
                a.call("fn_add_string")
                a.mov_membase_disp_r64("rsp", tmp, "rax")  # tmp+0 = msg_ptr

                # Allocate error(code,msg,script,func,line) into RAX
                a.mov_rcx_imm32(48)
                a.call("fn_alloc")
                a.mov_r11_rax()
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRUCT, qword=False)
                a.mov_membase_disp_imm32("r11", 4, ERROR_STRUCT_ID, qword=False)
                a.mov_rax_imm64(enc_int(int(ERR_CALL_NOT_CALLABLE)))
                a.mov_membase_disp_r64("r11", 8, "rax")
                a.mov_r64_membase_disp("r10", "rsp", tmp)  # msg_ptr
                a.mov_membase_disp_r64("r11", 16, "r10")
                a.mov_rax_rip_qword("dbg_loc_script")
                a.mov_membase_disp_r64("r11", 24, "rax")
                a.mov_rax_rip_qword("dbg_loc_func")
                a.mov_membase_disp_r64("r11", 32, "rax")
                a.mov_rax_rip_qword("dbg_loc_line")
                a.mov_membase_disp_r64("r11", 40, "rax")
                a.mov_rax_r11()
                a.jmp(l_done_msg)

                # -------- builtin: expected min..max --------
                a.mark(l_blt)
                # min
                a.mov_r32_membase_disp("r10d", "r11", 4)
                a.mov_r64_r64("r10", "r10")
                a.shl_r64_imm8("r10", 3)
                a.or_r64_imm("r10", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp + 8, "r10")
                # max
                a.mov_r32_membase_disp("r10d", "r11", 8)
                a.mov_r64_r64("r10", "r10")
                a.shl_r64_imm8("r10", 3)
                a.or_r64_imm("r10", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp + 16, "r10")

                a.lea_rax_rip(lbl_pref)
                a.mov_r64_r64("rcx", "rax")
                a.mov_r64_membase_disp("rdx", "rsp", tmp + 8)  # min
                a.call("fn_add_string")

                a.mov_r64_r64("rcx", "rax")
                a.lea_rax_rip(lbl_p3)
                a.mov_r64_r64("rdx", "rax")
                a.call("fn_add_string")

                a.mov_r64_r64("rcx", "rax")
                a.mov_r64_membase_disp("rdx", "rsp", tmp + 16)  # max
                a.call("fn_add_string")

                a.mov_r64_r64("rcx", "rax")
                a.lea_rax_rip(lbl_p4)
                a.mov_r64_r64("rdx", "rax")
                a.call("fn_add_string")
                a.mov_membase_disp_r64("rsp", tmp, "rax")  # msg_ptr

                a.mov_rcx_imm32(48)
                a.call("fn_alloc")
                a.mov_r11_rax()
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRUCT, qword=False)
                a.mov_membase_disp_imm32("r11", 4, ERROR_STRUCT_ID, qword=False)
                a.mov_rax_imm64(enc_int(int(ERR_CALL_NOT_CALLABLE)))
                a.mov_membase_disp_r64("r11", 8, "rax")
                a.mov_r64_membase_disp("r10", "rsp", tmp)
                a.mov_membase_disp_r64("r11", 16, "r10")
                a.mov_rax_rip_qword("dbg_loc_script")
                a.mov_membase_disp_r64("r11", 24, "rax")
                a.mov_rax_rip_qword("dbg_loc_func")
                a.mov_membase_disp_r64("r11", 32, "rax")
                a.mov_rax_rip_qword("dbg_loc_line")
                a.mov_membase_disp_r64("r11", 40, "rax")
                a.mov_rax_r11()
                a.jmp(l_done_msg)

                # -------- structtype: expected exact field count --------
                a.mark(l_stt)
                a.mov_r32_membase_disp("r10d", "r11", 4)  # expected (u32)
                a.mov_r64_r64("r10", "r10")
                a.shl_r64_imm8("r10", 3)
                a.or_r64_imm("r10", TAG_INT)
                a.mov_membase_disp_r64("rsp", tmp + 8, "r10")

                a.lea_rax_rip(lbl_pref)
                a.mov_r64_r64("rcx", "rax")
                a.mov_r64_membase_disp("rdx", "rsp", tmp + 8)  # expected
                a.call("fn_add_string")

                a.mov_r64_r64("rcx", "rax")
                a.lea_rax_rip(lbl_p4)
                a.mov_r64_r64("rdx", "rax")
                a.call("fn_add_string")
                a.mov_membase_disp_r64("rsp", tmp, "rax")

                a.mov_rcx_imm32(48)
                a.call("fn_alloc")
                a.mov_r11_rax()
                a.mov_membase_disp_imm32("r11", 0, OBJ_STRUCT, qword=False)
                a.mov_membase_disp_imm32("r11", 4, ERROR_STRUCT_ID, qword=False)
                a.mov_rax_imm64(enc_int(int(ERR_CALL_NOT_CALLABLE)))
                a.mov_membase_disp_r64("r11", 8, "rax")
                a.mov_r64_membase_disp("r10", "rsp", tmp)
                a.mov_membase_disp_r64("r11", 16, "r10")
                a.mov_rax_rip_qword("dbg_loc_script")
                a.mov_membase_disp_r64("r11", 24, "rax")
                a.mov_rax_rip_qword("dbg_loc_func")
                a.mov_membase_disp_r64("r11", 32, "rax")
                a.mov_rax_rip_qword("dbg_loc_line")
                a.mov_membase_disp_r64("r11", 40, "rax")
                a.mov_rax_r11()
                a.jmp(l_done_msg)

                # -------- fallback: old constant message --------
                a.mark(l_simple)
                msg = f"Cannot call '{desc_s}' with {nargs} args"
                self._emit_make_error_const(ERR_CALL_NOT_CALLABLE, msg)

                a.mark(l_done_msg)
            else:
                a.mov_rax_imm64(enc_void())

            a.mark(l_done)
            self._emit_auto_errprop()
            if devirt_done_lbl:
                a.mark(devirt_done_lbl)

            # --- GC safety: clear temps + outgoing stack args ---
            self.free_expr_temps(temp_bytes)

            void_imm = enc_void()
            if nargs > 4:
                for i in range(4, nargs):
                    disp = 0x20 + (i - 4) * 8
                    a.mov_membase_disp_imm32("rsp", disp, void_imm, qword=True)

            return

        if isinstance(e, self.ml.Str):
            # boxed string value in .rdata
            lbl = f"objstr_{len(self.rdata.labels)}"
            self.rdata.add_obj_string(lbl, e.value)
            a.lea_rax_rip(lbl)
            return

        raise self.error(f"Unsupported expression type: {type(e).__name__}", e)
