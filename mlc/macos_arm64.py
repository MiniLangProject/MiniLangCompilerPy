"""Direct native macOS/ARM64 backend for the experimental scalar profile.

The existing frontends and module loader feed this backend. It generates A64
instructions and a signed Mach-O image itself, without invoking a toolchain.
Unsupported language constructs fail explicitly before an output is published.
See docs/MACOS.md for the current supported profile and validation boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import struct
from typing import Any

from .arm64 import Arm64
from .errors import CompileError
from .tools import wrap_i61


VOID = -(1 << 63)  # Outside the signed 61-bit MiniLang integer domain.
IMPORTS = ["write", "exit", "memcmp"]
KINDS = {"int", "bool", "string", "void"}


@dataclass
class Function:
    node: Any
    name: str
    prefix: str
    params: list[str]
    kinds: list[str]
    returns: str
    label: str
    inferred: bool = False


@dataclass
class Frame:
    prefix: str
    local_types: dict[str, str] = field(default_factory=dict)
    slots: dict[str, int] = field(default_factory=dict)
    global_names: set[str] = field(default_factory=set)
    constants: set[str] = field(default_factory=set)
    loops: list[tuple[str, str | None]] = field(default_factory=list)
    return_label: str = ""
    returns: str = "void"
    top_level: bool = False
    aliases: dict[str, str] = field(default_factory=dict)


def _kind(node: Any) -> str:
    return type(node).__name__


def _path(node: Any) -> str | None:
    if _kind(node) == "Var":
        return node.name
    if _kind(node) == "Member":
        parent = _path(node.target)
        return parent + "." + node.name if parent else None
    return None


def _children(st: Any):
    for attr in ("body", "then_body", "else_body", "default_body"):
        yield from getattr(st, attr, []) or []
    for _, body in getattr(st, "elifs", []) or []:
        yield from body
    for case in getattr(st, "cases", []) or []:
        yield from case.body


class MacOSCodegen:
    """Statically checked scalar lowering with the same arithmetic as x64."""

    def __init__(self, ml, program, aliases=None, packages=None, filename=""):
        self.ml = ml
        self.program = program
        self.aliases = aliases or {}
        self.packages = packages or {}
        self.entry_root = os.path.dirname(os.path.realpath(filename)) if filename else ""
        self.a = Arm64()
        self.rodata = bytearray()
        self.strings: dict[str, str] = {}
        self.ro_labels: dict[str, int] = {}
        self.functions: dict[str, Function] = {}
        self.globals: dict[str, tuple[str, int]] = {}
        self.global_constants: set[str] = set()
        self.pending: list[Function] = []
        self.emitted: set[str] = set()
        self.serial = 0
        self.frame = Frame("")
        self.top: list[tuple[Any, str]] = []
        self.failures: dict[tuple[int, str, int], str] = {}
        self.loop_serial = 0

    def error(self, node, message):
        raise CompileError("macos-arm64: " + message,
                           pos=getattr(node, "_pos", getattr(node, "pos", None)),
                           filename=getattr(node, "_filename", None))

    def label(self, stem="L"):
        self.serial += 1
        return f"{stem}_{self.serial}"

    def failure(self, message, number=1200, node=None):
        key = (number, message, getattr(node, "_line", 0) or 0)
        if key not in self.failures:
            self.failures[key] = "failure_" + str(len(self.failures))
        return self.failures[key]

    def debug_line(self, node):
        line = getattr(node, "_line", 0) or 0
        if line > 0:
            self.a.mov_imm(17, line)
            self.a.address(16, "context")
            self.a.str(17, 16, 16)

    def pretty_script(self, filename):
        path = os.path.realpath(filename)
        if self.entry_root:
            relative = os.path.relpath(path, self.entry_root)
            if relative != ".." and not relative.startswith(".." + os.sep):
                path = relative
        path = path.replace("\\", "/")
        if "/std/" in path: path = path[path.rfind("/std/") + 1:]
        return path

    def string(self, value):
        if value not in self.strings:
            data = value.encode("utf-8")
            self.rodata.extend(b"\0" * (-len(self.rodata) % 8))
            label = f"str_{len(self.strings)}"
            self.ro_labels[label] = len(self.rodata)
            self.rodata.extend(struct.pack("<Q", len(data)))
            self.rodata.extend(data)
            self.strings[value] = label
        return self.strings[value]

    def typed(self, value, node, default="int"):
        if not value:
            return default
        value = value.lower()
        if value not in KINDS:
            self.error(node, f"type {value!r} is not implemented in the scalar profile")
        return value

    def collect(self):
        def walk(body, namespace=""):
            for st in body:
                kind = _kind(st)
                filename = getattr(st, "_filename", "")
                package = self.packages.get(os.path.realpath(filename), "") or ""
                prefix = ".".join(p for p in (package, namespace) if p)
                if kind == "NamespaceDef":
                    walk(st.body, ".".join(p for p in (namespace, st.name) if p))
                elif kind == "FunctionDef":
                    name = ".".join(p for p in (prefix, st.name) if p)
                    if name in self.functions:
                        self.error(st, f"duplicate function {name}")
                    kinds = [(st.param_types + [None] * len(st.params))[i] or "int"
                             for i in range(len(st.params))]
                    if st.name == "main" and st.params == ["args"] and not any(st.param_types):
                        kinds = ["argv"]
                    self.functions[name] = Function(st, name, prefix, st.params, kinds,
                        st.return_type or "int", f"fn_{len(self.functions)}")
                elif kind in ("Import", "ImportStmt", "NamespaceDecl"):
                    continue
                elif kind in ("StructDef", "InterfaceDef", "EnumDef", "ExternFunctionDef"):
                    # Declarations are allowed in imported modules. A use is
                    # rejected by name/type resolution until implemented.
                    continue
                else:
                    self.top.append((st, prefix))
        walk(self.program)
        # Infer function return shapes before code generation; recursive calls
        # retain the declared/default integer shape until a body proves otherwise.
        for _ in range(max(2, len(self.functions) + 2)):
            # A global initialized by a forward function call must be replanned
            # when the inferred return changes from its initial integer shape.
            self.globals = {}
            self.global_constants = set()
            for st, prefix in self.top:
                self.frame = Frame(prefix, top_level=True)
                self.scan([st])
            changed = False
            for fn in self.functions.values():
                if fn.node.return_type:
                    continue
                try:
                    frame = self.function_frame(fn)
                    saved, self.frame = self.frame, frame
                    try:
                        result = self.return_kinds(fn.node.body)
                    finally:
                        self.frame = saved
                except CompileError:
                    continue  # Diagnose only if this function is reachable.
                concrete = result - {"void"}
                if len(concrete) > 1:
                    continue
                ret = next(iter(concrete), "void")
                if ret != fn.returns:
                    fn.returns = ret
                    changed = True
            if not changed:
                break
        else:
            self.error(None, "cyclic scalar return inference did not converge")

    def qualify(self, name, table):
        bits = name.split(".")
        if bits[0] in self.aliases:
            name = ".".join([self.aliases[bits[0]], *bits[1:]])
        parts = self.frame.prefix.split(".") if self.frame.prefix else []
        while parts:
            qualified = ".".join(parts + [name])
            if qualified in table:
                return qualified
            parts.pop()
        return name

    def global_key(self, name):
        return ".".join(p for p in (self.frame.prefix, name) if p)

    def binding(self, name, node):
        name = self.frame.aliases.get(name, name)
        if name in self.frame.local_types and name not in self.frame.global_names:
            return self.frame.local_types[name], self.frame.slots.get(name), None
        key = self.qualify(name, self.globals)
        if key in self.globals:
            ty, off = self.globals[key]
            return ty, off, key
        self.error(node, f"unknown scalar binding {name!r}")

    def expression_type(self, e):
        k = _kind(e)
        if k == "Num":
            if not isinstance(e.value, int):
                self.error(e, "floating-point expressions are not implemented yet")
            return "int"
        if k == "Str": return "string"
        if k == "Bool": return "bool"
        if k == "VoidLit": return "void"
        if k in ("Var", "Member"):
            path = _path(e)
            if path:
                ty = self.binding(path, e)[0]
                if ty == "argv": self.error(e, "reading main(args) is not implemented yet")
                return ty
        if k == "TypeGuard":
            got = self.expression_type(e.expr)
            expected = self.typed(e.type_name, e)
            if got != expected and not (got == "void" and e.optional):
                self.error(e, f"expected {expected}, found {got}")
            return expected
        if k == "IsType":
            self.expression_type(e.expr)
            self.typed(e.type_name, e)
            return "bool"
        if k == "Unary":
            ty = self.expression_type(e.right)
            if e.op == "not": return "bool"
            if e.op == "+": return "int" if ty == "int" else "void"
            if e.op in ("+", "-", "~") and ty in ("int", "void"): return "int"
        if k == "Bin":
            lt, rt = self.expression_type(e.left), self.expression_type(e.right)
            if e.op in ("and", "or", "==", "!="): return "bool"
            if e.op in ("<", "<=", ">", ">=") and (lt == rt or "void" in (lt, rt)):
                return "bool"
            if e.op in ("+", "-", "*", "div", "%", "&", "|", "^", "<<", ">>"):
                if lt in ("int", "void") and rt in ("int", "void"): return "int"
            if e.op == "+" and lt == rt == "string" and self.literal_string(e) is not None:
                return "string"
            if e.op == "/": self.error(e, "'/' requires floating-point support; use 'div' for floor division")
            self.error(e, f"operator {e.op!r} for {lt}/{rt} is not implemented yet")
        if k == "Coalesce":
            lt, rt = self.expression_type(e.left), self.expression_type(e.right)
            if lt == rt or lt == "void": return rt
            if rt == "void": return lt
        if k == "Call":
            name = _path(e.callee)
            if name is None: self.error(e, "indirect/closure calls are not implemented yet")
            qn = self.qualify(name, self.functions)
            if qn in self.functions:
                return self.functions[qn].returns
            if name == "len" and len(e.args) == 1:
                if self.expression_type(e.args[0]) not in ("string", "void"): self.error(e, "len currently requires a string")
                return "int"
            if name == "typeof" and len(e.args) == 1:
                self.expression_type(e.args[0])
                return "string"
            self.error(e, f"call {name!r} is not implemented in the scalar profile")
        self.error(e, f"expression {k} is not implemented in the scalar profile")

    def literal_string(self, e):
        if _kind(e) == "Str": return e.value
        if _kind(e) == "Bin" and e.op == "+":
            left, right = self.literal_string(e.left), self.literal_string(e.right)
            if left is not None and right is not None: return left + right
        return None

    def literal_default(self, e):
        if _kind(e) in ("Num", "Str", "Bool", "VoidLit"):
            return True
        return (_kind(e) == "Unary" and e.op in ("+", "-", "~", "not")
                and self.literal_default(e.right))

    def declare(self, name, ty, node, constant=False):
        name = self.frame.aliases.get(name, name)
        if self.frame.top_level or name in self.frame.global_names:
            key = self.global_key(name) if self.frame.top_level else self.qualify(name, self.globals)
            if key not in self.globals:
                if not self.frame.top_level: self.error(node, f"unknown global {name}")
                self.globals[key] = (ty, len(self.globals) * 8)
            elif self.globals[key][0] != ty and ty != "void":
                self.error(node, f"binding {name} changes type in the scalar profile")
            if constant: self.global_constants.add(key)
        else:
            prev = self.frame.local_types.get(name)
            if prev is not None and prev != ty and ty != "void":
                self.error(node, f"binding {name} changes type in the scalar profile")
            if name not in self.frame.local_types:
                self.frame.local_types[name] = ty
            if constant: self.frame.constants.add(name)

    def scan(self, body):
        for st in body:
            k = _kind(st)
            if k == "GlobalDecl": self.frame.global_names.update(st.names)
            elif k in ("Assign", "ConstDecl"):
                ty = self.expression_type(st.expr)
                decl = getattr(st, "declared_type", None)
                if decl:
                    expected = self.typed(decl, st)
                    if ty != expected and not (ty == "void" and st.declared_optional):
                        self.error(st, f"expected {expected}, found {ty}")
                    ty = expected
                self.declare(st.name, ty, st, k == "ConstDecl")
            elif k == "For":
                if not hasattr(st, "_arm64_index"):
                    self.loop_serial += 1
                    st._arm64_index = f"#for_{self.loop_serial}_{st.var}"
                saved = dict(self.frame.aliases)
                self.frame.aliases[st.var] = st._arm64_index
                self.declare(st.var, "int", st)
                self.scan(st.body)
                self.frame.aliases = saved
                continue
            if k != "FunctionDef": self.scan(list(_children(st)))

    def function_frame(self, fn):
        frame = Frame(fn.prefix, dict(zip(fn.params, fn.kinds)), returns=fn.returns)
        saved, self.frame = self.frame, frame
        try:
            self.scan(fn.node.body)
            frame.slots = {name: 8 * (i + 1) for i, name in enumerate(frame.local_types)}
        finally:
            self.frame = saved
        return frame

    def return_kinds(self, body):
        result = set()
        for st in body:
            if _kind(st) == "Return": result.add(self.expression_type(st.expr) if st.expr else "void")
            if _kind(st) != "FunctionDef": result.update(self.return_kinds(list(_children(st))))
        return result or {"void"}

    def adjust_sp(self, count, allocate=True):
        while count:
            chunk = min(count, 4080)
            (self.a.sub_imm if allocate else self.a.add_imm)(31, 31, chunk)
            count -= chunk

    def prologue(self, local_size=0):
        self.a.stp_pre(29, 30, 31, -16)
        self.a.mov_reg(29, 31)
        self.adjust_sp((local_size + 15) & -16)

    def epilogue(self):
        self.a.mov_reg(31, 29)
        self.a.ldp_post(29, 30, 31, 16)
        self.a.ret()

    def push(self, reg=0): self.a.stp_pre(reg, 31, 31, -16)
    def pop(self, reg=1): self.a.ldp_post(reg, 31, 31, 16)

    def slot(self, off, reg=0, store=False):
        a = self.a
        if off <= 256:
            (a.str if store else a.ldr)(reg, 29, -off)
        else:
            a.mov_imm(17, off)
            a.sub_reg(17, 29, 17)
            (a.str if store else a.ldr)(reg, 17)

    def read(self, name, node):
        _, off, key = self.binding(name, node)
        if key is None: self.slot(off)
        else:
            self.a.address(17, "globals", off)
            self.a.ldr(0, 17)

    def write(self, name, node):
        _, off, key = self.binding(name, node)
        if key is None: self.slot(off, store=True)
        else:
            self.a.address(17, "globals", off)
            self.a.str(0, 17)

    def external(self, name):
        self.a.load_address(16, "got_" + name)
        self.a.blr(16)

    def normalize(self):
        self.a.lsl_imm(0, 0, 3)
        self.a.asr_imm(0, 0, 3)

    def void_branch(self, reg, label):
        self.a.mov_imm(17, VOID)
        self.a.cmp_reg(reg, 17)
        self.a.b_cond("eq", label)

    def truth(self, ty, message="Cannot use void as condition", node=None):
        a = self.a
        self.void_branch(0, self.failure(message, node=node))
        if ty == "string": a.ldr(0, 0)
        a.cmp_imm(0, 0)
        a.cset(0, "ne")

    def expression(self, e):
        ty, k, a = self.expression_type(e), _kind(e), self.a
        if k == "Num": a.mov_imm(0, wrap_i61(e.value))
        elif k == "Bool": a.mov_imm(0, int(e.value))
        elif k == "VoidLit": a.mov_imm(0, VOID)
        elif k == "Str": a.address(0, self.string(e.value))
        elif k in ("Var", "Member"): self.read(_path(e), e)
        elif k == "TypeGuard":
            self.expression(e.expr)
            if not e.optional and e.type_name != "void":
                self.void_branch(0, self.failure(f"Expected value of type {e.type_name}", 1308))
        elif k == "IsType":
            source_type = self.expression(e.expr)
            a.mov_imm(17, VOID); a.cmp_reg(0, 17)
            if e.type_name == "void": a.cset(0, "eq")
            elif source_type == e.type_name: a.cset(0, "ne")
            else: a.mov_imm(0, 0)
            if e.negated: a.mov_imm(1, 1); a.eor_reg(0, 0, 1)
        elif k == "Unary":
            source_type = self.expression(e.right)
            if e.op == "+":
                if source_type != "int": a.mov_imm(0, VOID)
            elif e.op == "not":
                self.truth(source_type, "Cannot apply unary 'not' to void", e); a.mov_imm(1, 1); a.eor_reg(0, 0, 1)
            else:
                self.void_branch(0, self.failure(f"Cannot apply unary '{e.op}' to void", node=e))
                if e.op == "-": a.sub_reg(0, 31, 0)
                if e.op == "~": a.mov_imm(1, -1); a.eor_reg(0, 0, 1)
                self.normalize()
        elif k == "Coalesce":
            done = self.label("coalesce")
            self.expression(e.left)
            a.mov_imm(17, VOID); a.cmp_reg(0, 17); a.b_cond("ne", done)
            self.expression(e.right); a.mark(done)
        elif k == "Bin": self.binary(e)
        elif k == "Call": self.call(e)
        else: self.error(e, f"expression {k} has no ARM64 lowering")
        return ty

    def binary(self, e):
        a, op = self.a, e.op
        if op in ("and", "or"):
            done = self.label("shortcircuit")
            self.truth(self.expression(e.left), f"Cannot apply '{op}' to void", e)
            a.cmp_imm(0, 0); a.b_cond("eq" if op == "and" else "ne", done)
            self.truth(self.expression(e.right), f"Cannot apply '{op}' to void", e); a.mark(done)
            return
        literal = self.literal_string(e)
        if literal is not None:
            a.address(0, self.string(literal)); return
        lt = self.expression(e.left); self.push()
        rt = self.expression(e.right); self.pop(1)  # lhs x1, rhs x0
        if op in ("==", "!="):
            done, raw = self.label("equal"), self.label("equalraw")
            self.void_branch(0, raw); self.void_branch(1, raw)
            if lt == rt == "string":
                a.bl("runtime_string_compare")
                a.cmp_imm(0, 0); a.cset(0, "eq" if op == "==" else "ne")
                a.b(done)
            elif lt != rt and not ({lt, rt} <= {"int", "bool"}):
                a.mov_imm(0, int(op == "!=")); a.b(done)
            a.mark(raw); a.cmp_reg(1, 0); a.cset(0, "eq" if op == "==" else "ne")
            a.mark(done); return
        bad, done = self.label("voidresult"), self.label("binary")
        failure = self.failure(f"Cannot apply '{op}' to void", node=e)
        self.void_branch(0, failure); self.void_branch(1, failure)
        if op in ("<", "<=", ">", ">="):
            if lt != "int" or rt != "int":
                a.b(self.failure(f"Cannot apply '{op}' to non-numeric values", node=e))
            else:
                a.cmp_reg(1, 0)
                a.cset(0, {"<": "lt", "<=": "le", ">": "gt", ">=": "ge"}[op])
        elif op in ("div", "%"):
            a.cmp_imm(0, 0); a.b_cond("eq", bad)
            a.sdiv(2, 1, 0); a.msub(3, 2, 0, 1)
            corrected = self.label("division")
            a.cmp_imm(3, 0); a.b_cond("eq", corrected)
            a.eor_reg(4, 3, 0); a.cmp_imm(4, 0); a.b_cond("ge", corrected)
            a.sub_imm(2, 2, 1); a.add_reg(3, 3, 0)
            a.mark(corrected); a.mov_reg(0, 2 if op == "div" else 3); self.normalize()
        elif op in ("<<", ">>"):
            a.cmp_imm(0, 0); a.b_cond("lt", bad)
            (a.lslv if op == "<<" else a.asrv)(0, 1, 0); self.normalize()
        else:
            method = {"+": a.add_reg, "-": a.sub_reg, "*": a.mul,
                      "&": a.and_reg, "|": a.orr_reg, "^": a.eor_reg}.get(op)
            if method is None: self.error(e, f"operator {op} has no ARM64 lowering")
            method(0, 1, 0); self.normalize()
        a.b(done); a.mark(bad); a.mov_imm(0, VOID); a.mark(done)

    def call(self, e):
        a, name = self.a, _path(e.callee)
        self.debug_line(e)
        qualified = self.qualify(name, self.functions)
        if qualified not in self.functions:
            if any(getattr(e, "arg_names", [])): self.error(e, "named builtin arguments are not implemented")
            ty = self.expression(e.args[0])
            if name == "typeof":
                missing, done = self.label("typeofvoid"), self.label("typeofdone")
                self.void_branch(0, missing)
                a.address(0, self.string(ty)); a.b(done)
                a.mark(missing); a.address(0, self.string("void")); a.mark(done)
                return
            self.void_branch(0, self.failure("Cannot apply 'len' to void"))
            a.ldr(0, 0)
            return
        fn = self.functions[qualified]
        if fn.node.variadic_index >= 0:
            self.error(e, "variadic calls are not implemented yet")
        frame_size = (len(fn.params) * 8 + 15) & -16
        if frame_size > 4080:
            self.error(e, "argument frame exceeds the scalar profile's 4080-byte limit")
        supplied = []
        assigned = set()
        names = list(getattr(e, "arg_names", [])) + [None] * len(e.args)
        if len(e.args) > len(fn.params): self.error(e, f"too many arguments to {name}")
        for position, arg in enumerate(e.args):
            param = names[position]
            if param:
                if param not in fn.params: self.error(e, f"unknown parameter {param!r} of {name}")
                index = fn.params.index(param)
            else:
                index = position
            if index in assigned: self.error(e, f"argument {fn.params[index]!r} supplied twice")
            assigned.add(index)
            supplied.append((index, arg))
        defaults = fn.node.param_defaults + [None] * len(fn.params)
        for index in range(len(fn.params)):
            if index in assigned: continue
            value = defaults[index]
            if value is None: self.error(e, f"missing argument {fn.params[index]!r} to {name}")
            # Declaration-context defaults need context-aware binding; literals
            # are unambiguous in the initial scalar profile.
            if not self.literal_default(value):
                self.error(e, "nonliteral default arguments are not implemented yet")
            supplied.append((index, value))
        # The existing call normalizer evaluates normalized parameter slots in
        # declaration order, including named arguments and omitted defaults.
        supplied.sort(key=lambda item: item[0])
        # Stack arguments precede the register staging area. Evaluating each
        # expression at a stable aligned SP keeps nested calls from overwriting
        # already evaluated arguments.
        stack_count = max(0, len(fn.params) - 8)
        self.adjust_sp(frame_size)
        for i, arg in supplied:
            ty = self.expression(arg)
            optional = (fn.node.param_optional + [False] * len(fn.params))[i]
            if ty != fn.kinds[i] and not (ty == "void" and optional):
                self.error(arg, f"{name} argument {i+1} requires {fn.kinds[i]}, found {ty}")
            # The frontend places annotated parameter checks in the callee.
            # Perform them after every supplied argument has been evaluated.
            offset = 8 * (i - 8 if i >= 8 else stack_count + i)
            a.str(0, 31, offset)
        for i in range(min(8, len(fn.params))):
            a.ldr(i, 31, 8 * (stack_count + i))
        self.require(fn); a.bl(fn.label)
        self.adjust_sp(frame_size, allocate=False)

    def require(self, fn):
        if fn.name not in self.emitted:
            self.emitted.add(fn.name); self.pending.append(fn)

    def statement(self, st):
        k, a = _kind(st), self.a
        if k in ("Assign", "ConstDecl"):
            ty = self.expression(st.expr)
            if k == "Assign":
                key = self.qualify(st.name, self.globals)
                if st.name in self.frame.constants or (key in self.global_constants and (self.frame.top_level or st.name in self.frame.global_names)):
                    self.error(st, f"cannot assign to constant {st.name}")
                if getattr(st, "declared_type", None) not in (None, "void") and not st.declared_optional:
                    self.void_branch(0, self.failure(f"Expected value of type {st.declared_type}", 1308))
            self.write(st.name, st)
        elif k == "Print":
            ty = self.expression(st.expr)
            self.void_branch(0, self.failure("Cannot print void", 1304, st))
            a.bl("runtime_print_" + ty)
            a.address(0, self.string("\n")); a.bl("runtime_print_string")
        elif k == "ExprStmt": self.expression(st.expr)
        elif k == "Return":
            ty = self.expression(st.expr) if st.expr else "void"
            if not st.expr: a.mov_imm(0, VOID)
            if ty != self.frame.returns and ty != "void": self.error(st, "inconsistent function return types")
            a.b(self.frame.return_label)
        elif k == "If":
            end = self.label("endif")
            for cond, body in [(st.cond, st.then_body), *st.elifs]:
                nxt = self.label("elseif")
                self.truth(self.expression(cond)); a.cmp_imm(0, 0); a.b_cond("eq", nxt)
                self.block(body); a.b(end); a.mark(nxt)
            self.block(st.else_body); a.mark(end)
        elif k in ("While", "DoWhile"):
            start, test, end = self.label("loop"), self.label("test"), self.label("endloop")
            self.frame.loops.append((end, test))
            if k == "While": a.b(test)
            a.mark(start); self.block(st.body); a.mark(test)
            self.truth(self.expression(st.cond)); a.cmp_imm(0, 0); a.b_cond("ne", start)
            a.mark(end); self.frame.loops.pop()
        elif k == "For":
            for e in (st.start, st.end):
                if self.expression_type(e) != "int": self.error(st, "numeric for bounds must be integers")
            saved_aliases = dict(self.frame.aliases)
            self.expression(st.start)
            self.frame.aliases[st.var] = st._arm64_index
            self.write(st.var, st)
            start, step, end = self.label("for"), self.label("step"), self.label("endfor")
            # End expression is evaluated once; its value lives in an aligned
            # stack slot throughout the loop and all nested calls.
            self.expression(st.end)
            self.void_branch(0, self.failure("Cannot use void as for bound"))
            a.mov_reg(2, 0); self.read(st.var, st)
            self.void_branch(0, self.failure("Cannot use void as for bound"))
            a.mov_imm(3, 1); a.cmp_reg(0, 2)
            direction = self.label("fordirection")
            a.b_cond("le", direction); a.mov_imm(3, -1); a.mark(direction)
            a.stp_pre(2, 3, 31, -16)
            self.frame.loops.append((end, step)); a.mark(start)
            self.block(st.body); a.mark(step)
            self.read(st.var, st); a.ldr(1, 31); a.ldr(2, 31, 8)
            a.cmp_reg(0, 1); a.b_cond("eq", end)
            a.add_reg(0, 0, 2); self.normalize()
            self.write(st.var, st); a.b(start)
            a.mark(end); self.pop(1); self.frame.loops.pop()
            self.frame.aliases = saved_aliases
        elif k == "Break":
            count = getattr(st, "count", 1)
            if count != 1 or not self.frame.loops: self.error(st, "break currently supports the nearest loop only")
            a.b(self.frame.loops[-1][0])
        elif k == "Continue":
            if not self.frame.loops or not self.frame.loops[-1][1]: self.error(st, "continue outside loop")
            a.b(self.frame.loops[-1][1])
        elif k == "GlobalDecl": pass
        elif k in ("FunctionDef", "Import", "ImportStmt", "NamespaceDecl"): pass
        else: self.error(st, f"statement {k} is not implemented in the scalar profile")

    def block(self, body):
        for st in body: self.statement(st)

    def emit_function(self, fn):
        if fn.node.is_synchronized or fn.node.is_async or fn.node.is_iterator:
            self.error(fn.node, "synchronized/async/iterator functions are not implemented")
        for ty in fn.kinds:
            if ty != "argv": self.typed(ty, fn.node)
        self.typed(fn.returns, fn.node)
        self.frame = self.function_frame(fn)
        self.frame.return_label = self.label("return")
        context_base = (len(self.frame.slots) * 8 + 15) & -16
        self.a.mark(fn.label); self.prologue(context_base + 32)
        for i, name in enumerate(fn.params):
            if i < 8:
                self.slot(self.frame.slots[name], i, store=True)
            else:
                self.a.ldr(0, 29, 16 + 8 * (i - 8))
                self.slot(self.frame.slots[name], store=True)
        self.a.mov_imm(0, VOID)
        for name in self.frame.slots:
            if name not in fn.params: self.slot(self.frame.slots[name], store=True)
        for i in range(3):
            self.a.address(16, "context"); self.a.ldr(9, 16, i * 8)
            self.slot(context_base + 8 * (i + 1), 9, store=True)
        script = self.pretty_script(getattr(fn.node, "_filename", "") or self.entry_root)
        for i, value in enumerate((script, fn.name)):
            self.a.address(9, self.string(value)); self.a.address(16, "context")
            self.a.str(9, 16, i * 8)
        self.block(fn.node.body)
        self.a.mov_imm(0, VOID); self.a.mark(self.frame.return_label)
        for i in range(3):
            self.slot(context_base + 8 * (i + 1), 9)
            self.a.address(16, "context"); self.a.str(9, 16, i * 8)
        self.epilogue()

    def runtime(self):
        a = self.a
        # The write helper preserves caller-owned state and handles short writes.
        a.mark("runtime_write_all"); self.prologue()
        a.stp_pre(19, 20, 31, -16); a.mov_reg(19, 0); a.mov_reg(20, 1)
        a.mark("write_loop"); a.cmp_imm(20, 0); a.b_cond("eq", "write_done")
        a.mov_imm(0, 1); a.mov_reg(1, 19); a.mov_reg(2, 20); self.external("write")
        a.cmp_imm(0, 0); a.b_cond("le", "runtime_io_error")
        a.add_reg(19, 19, 0); a.sub_reg(20, 20, 0); a.b("write_loop")
        a.mark("write_done"); a.ldp_post(19, 20, 31, 16); self.epilogue()

        a.mark("runtime_print_string"); self.prologue()
        self.void_branch(0, "runtime_print_void")
        a.ldr(1, 0); a.add_imm(0, 0, 8); a.bl("runtime_write_all"); self.epilogue()
        a.mark("runtime_print_void"); a.b(self.failure("Cannot print void", 1304))
        a.mark("runtime_print_bool")
        self.void_branch(0, "runtime_print_void")
        a.cmp_imm(0, 0); a.b_cond("eq", "print_false")
        a.address(0, self.string("true")); a.b("runtime_print_string")
        a.mark("print_false"); a.address(0, self.string("false")); a.b("runtime_print_string")

        a.mark("runtime_print_int")
        self.void_branch(0, "runtime_print_void")
        self.prologue(48)
        a.add_imm(9, 31, 48); a.mov_imm(10, 0); a.mov_imm(13, 10)
        a.cmp_imm(0, 0); a.cset(12, "lt"); a.b_cond("ge", "print_digits")
        a.sub_reg(0, 31, 0)
        a.mark("print_digits")
        a.udiv(14, 0, 13); a.msub(15, 14, 13, 0); a.add_imm(15, 15, 48)
        a.sub_imm(9, 9, 1); a.str(15, 9, size=1); a.add_imm(10, 10, 1)
        a.mov_reg(0, 14); a.cmp_imm(0, 0); a.b_cond("ne", "print_digits")
        a.cmp_imm(12, 0); a.b_cond("eq", "print_integer_write")
        a.sub_imm(9, 9, 1); a.mov_imm(15, 45); a.str(15, 9, size=1); a.add_imm(10, 10, 1)
        a.mark("print_integer_write"); a.mov_reg(0, 9); a.mov_reg(1, 10)
        a.bl("runtime_write_all"); self.epilogue()

        # Lexicographic UTF-8 comparison; x1 left, x0 right; signed result.
        a.mark("runtime_string_compare"); self.prologue()
        a.ldr(9, 1); a.ldr(10, 0); a.stp_pre(9, 10, 31, -16)
        a.mov_reg(11, 0); a.add_imm(0, 1, 8); a.add_imm(1, 11, 8)
        a.mov_reg(2, 9); a.cmp_reg(9, 10); a.b_cond("le", "compare_prefix")
        a.mov_reg(2, 10); a.mark("compare_prefix"); self.external("memcmp")
        a.lsl_imm(0, 0, 32); a.asr_imm(0, 0, 32)
        a.ldp_post(9, 10, 31, 16); a.cmp_imm(0, 0); a.b_cond("ne", "compare_done")
        a.sub_reg(0, 9, 10); a.mark("compare_done"); self.epilogue()

        a.mark("runtime_io_error"); a.mov_imm(0, 74); self.external("exit"); a.b("runtime_io_error")
        a.mark("runtime_error_origin"); self.prologue()
        a.address(16, "context"); a.ldr(0, 16); a.cbz(0, "origin_done")
        a.ldr(9, 16, 16); a.cmp_imm(9, 0); a.b_cond("le", "origin_done")
        for prefix, field, printer in (("  at ", 0, "string"), (":", 16, "int"), (" in ", 8, "string")):
            a.address(0, self.string(prefix)); a.bl("runtime_print_string")
            a.address(16, "context"); a.ldr(0, 16, field); a.bl("runtime_print_" + printer)
        a.address(0, self.string("\n")); a.bl("runtime_print_string")
        a.mark("origin_done"); self.epilogue()

        for (number, message, line), label in self.failures.items():
            a.mark(label)
            if line:
                a.mov_imm(17, line); a.address(16, "context"); a.str(17, 16, 16)
            a.address(0, self.string(f"Error occured: no={number} message={message}\n"))
            a.bl("runtime_print_string"); a.bl("runtime_error_origin")
            a.mov_imm(0, 1); self.external("exit"); a.b(label)

    def compile(self):
        from .macho import build_macho_arm64, plan_macho_arm64
        self.collect()
        a = self.a
        a.mark("entry"); self.prologue()
        self.frame = Frame("", returns="int", top_level=True, return_label="entry_return")
        for st, prefix in self.top:
            self.frame.prefix = prefix; self.statement(st)
        self.frame.prefix = ""
        main = self.functions.get("main")
        if main:
            if len(main.params) != 1 or main.kinds != ["argv"]:
                self.error(main.node, "main requires one unused, untyped args parameter in the scalar profile")
            if main.params: a.mov_imm(0, VOID)
            self.require(main); a.bl(main.label)
            if main.returns != "int": a.mov_imm(0, 0)
        else: a.mov_imm(0, 0)
        a.mark("entry_return")
        valid = self.label("exit")
        a.mov_imm(17, VOID); a.cmp_reg(0, 17); a.b_cond("ne", valid); a.mov_imm(0, 0)
        a.mark(valid); self.external("exit"); a.b(valid)
        index = 0
        while index < len(self.pending):
            self.emit_function(self.pending[index]); index += 1
        self.runtime()
        context_offset = len(self.globals) * 8
        data = struct.pack("<Q", VOID & ((1 << 64)-1)) * len(self.globals) + bytes(24)
        layout = plan_macho_arm64(a.size, len(self.rodata), len(data), len(IMPORTS))
        symbols = {label: layout.rodata_va + off for label, off in self.ro_labels.items()}
        symbols["globals"] = layout.data_va
        symbols["context"] = layout.data_va + context_offset
        symbols.update({"got_" + name: layout.got_va + i * 8 for i, name in enumerate(IMPORTS)})
        code = a.finish(layout.text_va, symbols)
        return build_macho_arm64(code, bytes(self.rodata), data, a.labels["entry"], IMPORTS)


def compile_program(ml, program, aliases=None, packages=None, filename=""):
    """Compile an already parsed/lowered program, returning complete Mach-O bytes."""
    from .macos_scope import prepare
    program = prepare(program)
    return MacOSCodegen(ml, program, aliases, packages, filename).compile()
