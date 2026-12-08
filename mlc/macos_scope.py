"""Resolve scalar lexical bindings before flat ARM64 frame planning.

Source names are kept for globals, parameters and function declarations.
First writes to function locals or block-only variables get private names;
reads are resolved before an assignment installs its new binding.  Thus an
ordinary frame-size prepass cannot accidentally make a future local visible.
"""

from __future__ import annotations

from .errors import CompileError


def _kind(node):
    return type(node).__name__


def _qualified(prefix, name):
    return prefix + "." + name if prefix and "." not in name else name


def _statement_blocks(node):
    for attr in ("body", "then_body", "else_body", "default_body"):
        yield from getattr(node, attr, []) or []
    for _, body in getattr(node, "elifs", []) or []:
        yield from body


class _Resolver:
    def __init__(self):
        self.serial = 0
        self.scopes = []
        self.visible_globals = set()
        self.all_globals = set()
        self.functions = []
        self.prefix = ""
        self.in_function = False
        self.function_globals = set()

    def fail(self, node, message):
        raise CompileError("macos-arm64: " + message,
                           pos=getattr(node, "pos", getattr(node, "_pos", None)),
                           filename=getattr(node, "_filename", None))

    def fresh(self, name):
        self.serial += 1
        return f"#macscope_{self.serial}_{name}"

    def global_match(self, name, names):
        prefix = self.prefix
        while prefix:
            candidate = _qualified(prefix, name)
            if candidate in names:
                return candidate
            prefix = prefix.rpartition(".")[0]
        return name if name in names else None

    def local(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def read(self, name, node):
        if self.in_function and name in self.function_globals:
            return name
        local = self.local(name)
        if local is not None:
            return local
        if (not self.in_function
                and self.global_match(name, self.visible_globals) is None
                and self.global_match(name, self.all_globals) is not None):
            self.fail(node, f"undefined variable {name!r} before its declaration")
        # Unresolved names remain untouched. Normal backend resolution handles
        # global/package names, builtins, functions and unsupported expressions.
        return name

    def write(self, name):
        if self.in_function and (name in self.function_globals or "." in name):
            return name
        local = self.local(name)
        if local is not None:
            return local
        if not self.in_function:
            if not self.scopes:
                self.visible_globals.add(_qualified(self.prefix, name))
                return name
            if self.global_match(name, self.visible_globals) is not None:
                return name
        private = self.fresh(name)
        self.scopes[-1][name] = private
        return private

    def expression(self, node):
        kind = _kind(node)
        if kind == "Var":
            node.name = self.read(node.name, node)
        elif kind in ("Bin", "Coalesce"):
            self.expression(node.left)
            self.expression(node.right)
        elif kind == "Unary":
            self.expression(node.right)
        elif kind in ("TypeGuard", "IsType"):
            self.expression(node.expr)
        elif kind == "Call":
            self.expression(node.callee)
            for arg in node.args:
                self.expression(arg)
        elif kind in ("Member", "SafeMember"):
            self.expression(node.target)

    def references(self, node, name):
        kind = _kind(node)
        if kind == "Var":
            return node.name == name
        if kind in ("Bin", "Coalesce"):
            return self.references(node.left, name) or self.references(node.right, name)
        if kind == "Unary":
            return self.references(node.right, name)
        if kind in ("TypeGuard", "IsType"):
            return self.references(node.expr, name)
        if kind == "Call":
            return self.references(node.callee, name) or any(self.references(a, name) for a in node.args)
        if kind in ("Member", "SafeMember"):
            return self.references(node.target, name)
        return False

    def scoped(self, body):
        self.scopes.append({})
        try:
            self.block(body)
        finally:
            self.scopes.pop()

    def block(self, body):
        for node in body:
            kind = _kind(node)
            if kind in ("Assign", "ConstDecl"):
                self.expression(node.expr)
                node.name = self.write(node.name)
            elif kind in ("Print", "ExprStmt", "Return"):
                self.expression(node.expr)
            elif kind == "If":
                self.expression(node.cond)
                self.scoped(node.then_body)
                for condition, branch in node.elifs:
                    self.expression(condition)
                    self.scoped(branch)
                self.scoped(node.else_body)
            elif kind == "While":
                self.expression(node.cond)
                self.scoped(node.body)
            elif kind == "DoWhile":
                self.scoped(node.body)
                self.expression(node.cond)
            elif kind == "For":
                source_name = node.var
                if self.references(node.start, source_name):
                    self.fail(node, "for initializer references its fresh loop variable; not supported in the scalar profile")
                self.expression(node.start)
                self.scopes.append({source_name: self.fresh(source_name)})
                try:
                    node.var = self.scopes[-1][source_name]
                    self.expression(node.end)
                    self.scoped(node.body)
                finally:
                    self.scopes.pop()
            elif kind == "GlobalDecl" and not self.in_function:
                self.fail(node, "'global' is only allowed inside functions")

    def root(self, body, prefix="", *, discover=False):
        active = prefix
        previous_file = ""
        for node in body:
            filename = getattr(node, "_filename", "")
            if filename and previous_file and filename != previous_file:
                active = prefix
            if filename:
                previous_file = filename
            kind = _kind(node)
            if kind == "NamespaceDecl":
                active = _qualified(prefix, node.name)
            elif kind == "NamespaceDef":
                self.root(node.body, _qualified(active, node.name), discover=discover)
            elif discover:
                if kind in ("Assign", "ConstDecl"):
                    self.all_globals.add(_qualified(active, node.name))
            elif kind == "FunctionDef":
                self.functions.append((node, active))
            else:
                self.prefix = active
                self.block([node])

    def global_declarations(self, body):
        result = set()
        for node in body:
            if _kind(node) == "GlobalDecl":
                result.update(node.names)
            elif _kind(node) != "FunctionDef":
                result.update(self.global_declarations(list(_statement_blocks(node))))
        return result

    def function(self, node, prefix):
        self.prefix = prefix
        self.in_function = True
        self.function_globals = self.global_declarations(node.body)
        for name in node.params:
            if name in self.function_globals:
                self.fail(node, f"global {name!r} conflicts with a parameter")
        self.scopes = [dict((name, name) for name in node.params)]
        self.block(node.body)
        self.scopes = []
        self.function_globals = set()
        self.in_function = False


def prepare(program):
    """Alpha-rename scalar bindings once, preserving the original AST metadata."""
    resolver = _Resolver()
    resolver.root(program, discover=True)
    resolver.root(program)
    for function, prefix in resolver.functions:
        resolver.function(function, prefix)
    return program
