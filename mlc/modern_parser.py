"""MiniLang Modern parser producing the existing MiniLang AST directly.

The Classic expression parser, literal decoder, type guards and semantic
lowerers are reused. Only source grammar and original-source recovery differ.
"""
from __future__ import annotations

from typing import Optional
from . import minilang_parser as c
from .modern_lexer import tokenize, _token

ParseError = c.ParseError
_FUNCTION_MODIFIERS = {"inline", "synchronized", "async", "iterator", "lazy"}
_METHOD_MODIFIERS = {"public", "private", "protected", "static", "override",
                     "abstract", "final", "inline", "synchronized"}
_CLASS_MODIFIERS = {"binary", "abstract", "final"}


class Parser(c.Parser):
    """Parse .ml2 tokens into the same node instances used by Classic."""

    def __init__(self, tokens, source="", filename="<source>",
                 collect_errors=False, max_errors=50, *,
                 apply_function_contracts=True):
        super().__init__(tokens, source, filename, collect_errors, max_errors,
                         apply_function_contracts=apply_function_contracts)
        self._cfor_serial = 0

    def expect(self, kind, value=None):
        # A wrapper around an array contract can end with >>. Split only when
        # consuming a type delimiter, never while parsing an expression shift.
        token = self.peek()
        if kind == "OP" and value == ">" and token.kind == "OP" and token.value in (">>", ">="):
            first = _token("OP", ">", token.pos, token.pos + 1)
            self.tokens[self.i] = _token("OP", token.value[1:], token.pos + 1,
                                         getattr(token, "end", token.pos + 2))
            return first
        return super().expect(kind, value)

    def _word(self, value):
        token = self.peek()
        return token.value == value and not getattr(token, "escaped", False)

    def _take_word(self, value):
        if self._word(value):
            return self.advance()
        return None

    def _expect_word(self, value):
        if not self._word(value):
            raise ParseError(f"Expected '{value}'", self.peek().pos)
        return self.advance()

    def _semi(self):
        self.expect("SEMI")

    def skip_stmt_seps(self):
        while self.match("SEMI"):
            pass

    def _contract(self):
        if self.peek().kind == "MKW" and self._word("dynamic"):
            self.advance()
            return None, False
        return self.parse_type_ref()

    def _is_type_name_token(self, token):
        return token.kind == "IDENT" or token.kind == "KW" and token.value in ("void", "function", "struct", "enum")

    def _type_end(self, index):
        """Pure lookahead; no type-symbol table or feature-state mutation."""
        tokens = self.tokens
        if index >= len(tokens):
            return None
        first = tokens[index]
        if not self._is_type_name_token(first) and not (first.kind == "MKW" and first.value == "dynamic"):
            return None
        index += 1
        while index + 1 < len(tokens) and tokens[index].kind == "DOT" and tokens[index + 1].kind == "IDENT":
            index += 2
        if first.value.lower() == "array" and index < len(tokens) and tokens[index].value == "<":
            index += 1
            if index >= len(tokens) or tokens[index].kind not in ("IDENT", "KW"):
                return None
            index += 1
            if index < len(tokens) and tokens[index].kind == "QMARK":
                index += 1
            if index >= len(tokens) or tokens[index].value != ">":
                return None
            index += 1
        if index < len(tokens) and tokens[index].kind == "QMARK":
            index += 1
        return index

    def _lambda_header(self):
        start = self.i
        opening = start if self.peek().kind == "LPAREN" else self._type_end(start)
        if opening is None or opening >= len(self.tokens) or self.tokens[opening].kind != "LPAREN":
            return None
        depth = 1
        cursor = opening + 1
        while cursor < len(self.tokens):
            kind = self.tokens[cursor].kind
            if kind == "LPAREN":
                depth += 1
            elif kind == "RPAREN":
                depth -= 1
                if depth == 0:
                    return opening if cursor + 1 < len(self.tokens) and self.tokens[cursor + 1].value == "=>" else None
            elif kind in ("EOF", "SEMI", "LBRACE", "RBRACE"):
                return None
            cursor += 1
        return None

    def parse_parameter(self):
        ty, optional = self._contract()
        variadic = self.match("ELLIPSIS")
        name = self.expect("IDENT").value
        default = None
        if self.match("OP", "="):
            if variadic:
                raise ParseError("A variadic parameter cannot have a default value", self.peek().pos)
            default = self.parse_expr()
        return name, ty, optional, default, variadic

    def parse_call_arguments(self):
        args, names = [], []
        saw_named = False
        if self.match("RPAREN"):
            return args, names
        while True:
            name = None
            if self.peek().kind == "IDENT" and self.peek2().kind == "COLON":
                name = self.advance().value
                self.advance()
                saw_named = True
            elif saw_named:
                raise ParseError("Positional arguments cannot follow named arguments", self.peek().pos)
            args.append(self.parse_expr())
            names.append(name)
            if self.match("RPAREN"):
                break
            self.expect("COMMA")
            if self.match("RPAREN"):
                break
        return args, names

    def parse_unary(self):
        token = self.peek()
        if token.kind == "KW" and token.value == "not" and getattr(token, "modern_spelling", "") != "!":
            raise ParseError("Use '!' for unary negation in Modern syntax", token.pos)
        return super().parse_unary()

    def _parse_type_test_negation(self):
        token = self.peek()
        if token.kind == "KW" and token.value == "not" and token.modern_spelling == "!":
            raise ParseError("Use 'is not Type' for a negated type test", token.pos)
        return super()._parse_type_test_negation()

    def _decode_string_raw(self, raw, pos):
        # Classic source loading folds physical CRLF before decoding strings.
        # Retain that value semantics while keeping Modern source/token spans
        # untouched for diagnostics and formatting. Escaped \\r\\n stays intact.
        if "\r\n" not in raw:
            return super()._decode_string_raw(raw, pos)
        normalized = raw.replace("\r\n", "\n")
        try:
            return super()._decode_string_raw(normalized, pos)
        except ParseError as error:
            original_index = 0
            for _ in range(max(0, error.pos - pos)):
                original_index += 2 if raw.startswith("\r\n", original_index) else 1
            error.pos = pos + original_index
            raise

    def parse_primary(self):
        token = self.peek()
        if token.kind == "MKW" and token.value == "null":
            self.advance()
            return self._attach_pos(c.VoidLit(), token.pos)
        opening = self._lambda_header()
        if opening is not None:
            pos = token.pos
            rty, ropt = (None, False) if opening == self.i else self._contract()
            self.expect("LPAREN")
            params, types, optional, defaults, variadic = self.parse_parameters()
            if variadic >= 0 or any(item is not None for item in defaults):
                raise ParseError("Lambda parameters do not support default or variadic arguments", pos)
            self.expect("OP", "=>")
            value = self._guard_expr(self.parse_expr(), rty, ropt, pos)
            body = [self._attach_pos(c.Return(value), pos)]
            return self._attach_pos(c.Lambda(params, body, types, optional, defaults,
                                             variadic, rty, ropt), pos)
        if self._take_word("new"):
            pos = token.pos
            name_token = self.expect("IDENT")
            callee = self._attach_pos(c.Var(name_token.value), name_token.pos)
            while self.match("DOT"):
                member = self.expect("IDENT")
                callee = self._attach_pos(c.Member(callee, member.value), name_token.pos)
            self.expect("LPAREN")
            args, names = self.parse_call_arguments()
            node = self._attach_pos(c.Call(callee, args, names), pos)
            node._modern_new = True
            return node
        if token.kind == "KW" and token.value == "void":
            raise ParseError("Use 'null' for the no-value literal in Modern syntax", token.pos)
        # The Classic anonymous-function header is not a Modern expression.
        if token.kind == "KW" and token.value == "function":
            raise ParseError("Expected a Modern expression lambda", token.pos)
        return super().parse_primary()

    def _sync_stmt(self, *, stop_keywords=None, end_type=None):
        depth = 0
        while self.peek().kind != "EOF":
            token = self.peek()
            if token.kind == "RBRACE" and depth == 0:
                return
            if token.kind == "LBRACE":
                depth += 1
            elif token.kind == "RBRACE":
                depth -= 1
            self.advance()
            if token.kind == "SEMI" and depth == 0:
                return

    def parse_program(self):
        result = []
        self.skip_stmt_seps()
        while self.peek().kind != "EOF":
            node = self._parse_stmt_recover() if self.collect_errors else self.parse_stmt()
            if node is not None:
                result.append(node)
                if not isinstance(node, c.NamespaceDecl):
                    self._seen_nonpackage_toplevel_stmt = True
            if self.collect_errors and len(self.errors) >= self.max_errors:
                break
            self.skip_stmt_seps()
        return result

    def _block(self):
        pos = self.expect("LBRACE").pos
        result = []
        self.skip_stmt_seps()
        while not self.match("RBRACE"):
            if self.peek().kind == "EOF":
                raise ParseError(f"Missing '}}' for block at {self._fmt_pos(pos)}", self.peek().pos)
            node = self._parse_stmt_recover() if self.collect_errors else self.parse_stmt()
            if node is not None:
                result.append(node)
            if self.collect_errors and len(self.errors) >= self.max_errors:
                break
            self.skip_stmt_seps()
        return result

    def _function_body(self):
        self._func_depth += 1
        try:
            return self._block()
        finally:
            self._func_depth -= 1

    def _condition(self):
        self.expect("LPAREN")
        value = self.parse_expr()
        self.expect("RPAREN")
        return value

    def _condition_body_ahead(self):
        """Keep contextual match(...) calls distinct from match(...) {...}."""
        depth = 0
        for token_index in range(self.i + 1, len(self.tokens)):
            kind = self.tokens[token_index].kind
            if kind == "LPAREN":
                depth += 1
            elif kind == "RPAREN":
                depth -= 1
                if depth == 0:
                    return token_index + 1 < len(self.tokens) and self.tokens[token_index + 1].kind == "LBRACE"
            elif kind == "EOF":
                break
        return False

    def _modifiers(self, allowed):
        result = set()
        while self.peek().value in allowed and not getattr(self.peek(), "escaped", False):
            if self.peek().value == "lazy" and "iterator" not in result:
                cursor = self.i + 1
                iterator_ahead = False
                while cursor < len(self.tokens) and self.tokens[cursor].value in allowed and not self.tokens[cursor].escaped:
                    if self.tokens[cursor].value == "iterator":
                        iterator_ahead = True
                    cursor += 1
                if not iterator_ahead:
                    break
            token = self.advance()
            if token.value in result:
                raise ParseError(f"Duplicate modifier '{token.value}'", token.pos)
            result.add(token.value)
        return result

    def _function(self, pos, modifiers, rty, ropt, name,
                  *, owner=None, interface=False, constructor=False):
        self.expect("LPAREN")
        params, types, optional, defaults, variadic = self.parse_parameters()
        is_abstract = "abstract" in modifiers
        if "lazy" in modifiers and "iterator" not in modifiers:
            raise ParseError("'lazy' requires 'iterator'", pos)
        if "async" in modifiers and "iterator" in modifiers:
            raise ParseError("Async iterator functions are not supported", pos)
        if owner is not None and modifiers & {"async", "iterator", "lazy"}:
            raise ParseError("Async and iterator methods are not supported", pos)
        if owner is None and not interface and modifiers - _FUNCTION_MODIFIERS:
            raise ParseError("Invalid modifier on a top-level function", pos)
        if interface and any(default is not None for default in defaults):
            raise ParseError("Interface methods cannot declare default values", pos)
        if is_abstract and modifiers & {"final", "override", "static"}:
            raise ParseError("An abstract method cannot be final, override or static", pos)
        if "override" in modifiers and "static" in modifiers:
            raise ParseError("A static method cannot override an instance method", pos)
        chain = None
        if constructor:
            if modifiers - {"public", "private", "protected"} or variadic >= 0:
                raise ParseError("A constructor only accepts visibility modifiers and fixed parameters", pos)
            if self.match("COLON"):
                target = self.advance()
                if target.value not in ("this", "super"):
                    raise ParseError("Expected this(...) or super(...) after ':'", target.pos)
                self.expect("LPAREN")
                args, names = self.parse_call_arguments()
                chain = c.ExprStmt(c.Call(c.Var(target.value), args, names))
        if interface or is_abstract:
            self._semi()
            body = []
        else:
            body = self._function_body()
            if chain:
                body.insert(0, chain)
        node = self._attach_pos(c.FunctionDef(
            name, params, body, is_static="static" in modifiers,
            is_inline="inline" in modifiers, is_synchronized="synchronized" in modifiers,
            param_types=types, param_optional=optional,
            param_defaults=[] if interface else defaults, variadic_index=variadic,
            return_type=rty, return_optional=ropt, is_async="async" in modifiers,
            is_iterator=2 if "lazy" in modifiers else ("iterator" in modifiers)), pos)
        if owner is not None:
            if name.startswith("__operator_"):
                raise ParseError("Method names beginning with '__operator_' are reserved", pos)
            node.is_override = "override" in modifiers
            node.is_abstract = is_abstract
            node.is_final = "final" in modifiers
            node.visibility = next(iter(modifiers & {"public", "private", "protected"}), "public")
        return node if interface else self._apply_function_contracts(node)

    def parse_namespace_def(self):
        pos = self._expect_word("namespace").pos
        if self._func_depth:
            raise ParseError("'namespace' is only permitted at declaration scope", pos)
        name = self.parse_dotted_name()
        self._ns_depth += 1
        try:
            body = self._block()
        finally:
            self._ns_depth -= 1
        for node in body:
            allowed = isinstance(node, (c.NamespaceDef, c.StructDef, c.InterfaceDef,
                                        c.EnumDef, c.ExternFunctionDef, c.ConstDecl, c.Assign))
            if isinstance(node, c.FunctionDef):
                allowed = not node.is_async and not node.is_iterator
            if isinstance(node, c.SynchronizedDecl):
                allowed = False
            if not allowed:
                raise ParseError("Inside a namespace, only supported declarations/globals are allowed", getattr(node, "_pos", pos))
        return self._attach_pos(c.NamespaceDef(name, body), pos)

    def _type_definition(self):
        pos = self.peek().pos
        modifiers = self._modifiers(_CLASS_MODIFIERS)
        kind = self.advance()
        if kind.value not in ("class", "struct"):
            raise ParseError("Expected class or struct", kind.pos)
        is_class = kind.value == "class"
        if not is_class and modifiers & {"abstract", "final"}:
            raise ParseError("Abstract/final modifiers require a class", pos)
        if {"abstract", "final"} <= modifiers:
            raise ParseError("A class cannot be abstract and final", pos)
        name = self.expect("IDENT").value
        base = None
        if self._take_word("extends"):
            if not is_class:
                raise ParseError("Only classes support extends", self.peek().pos)
            base, optional = self.parse_type_ref()
            if optional:
                raise ParseError("A base class cannot be optional", self.peek().pos)
        interfaces = []
        if self._take_word("implements"):
            while True:
                iface, opt = self.parse_type_ref()
                if opt:
                    raise ParseError("An implemented interface cannot be optional", self.peek().pos)
                interfaces.append(iface)
                if not self.match("COMMA"):
                    break
        self.expect("LBRACE")
        fields, field_types, optionals, defaults, visibility, methods = [], [], [], [], [], []
        properties, events = [], []
        self.skip_stmt_seps()
        while not self.match("RBRACE"):
            start = self.peek().pos
            attributes = self._function_attributes()
            mods = self._modifiers(_METHOD_MODIFIERS | {"async", "iterator", "lazy"})
            vis = mods & {"public", "protected", "private"}
            if len(vis) > 1:
                raise ParseError("Conflicting visibility modifiers", start)
            if not is_class and mods & {"public", "protected", "private", "override", "abstract", "final"}:
                raise ParseError("Visibility/override/abstract/final modifiers require a class", start)
            if is_class and self.peek().kind == "IDENT" and self.peek().value == name and self.peek2().kind == "LPAREN":
                self.advance()
                internal = c._constructor_name(name, next(iter(vis), "public"), len(methods))
                method = self._function(start, mods, None, False, internal, owner=name, constructor=True)
                method.visibility = "public"
                method.attributes = attributes
                methods.append(method)
                self.skip_stmt_seps()
                continue
            if self._word("event") and self.peek2().kind == "IDENT":
                self.advance()
                if not is_class or "binary" in modifiers or attributes or mods:
                    raise ParseError("Events require an ordinary class and public declaration", start)
                event = self.expect("IDENT").value
                self.expect("LPAREN")
                slot, generated = self._event_members(event, self.parse_parameters(), start)
                self._semi()
                fields.append(slot)
                field_types.append(None)
                optionals.append(False)
                defaults.append(c.ArrayLit([]))
                visibility.append("private")
                methods.extend(generated)
                events.append(event)
                continue
            type_end = self._type_end(self.i + 1) if self._word("property") else None
            property_member = type_end is not None and self.tokens[type_end].kind == "IDENT"
            if property_member:
                if not is_class or "binary" in modifiers:
                    raise ParseError("Properties require an ordinary class", start)
                self.advance()
            ty, opt = self._contract()
            if self._take_word("operator"):
                method = self._operator(name, methods, mods, ty, opt, start)
                method.attributes = attributes
                methods.append(method)
            else:
                member = self.expect("IDENT").value
                if self.peek().kind == "LPAREN":
                    if property_member:
                        raise ParseError("Expected a property initializer or ';'", start)
                    method = self._function(start, mods, ty, opt, member, owner=name)
                    method.attributes = attributes
                    methods.append(method)
                else:
                    if attributes:
                        raise ParseError("Attributes require a function declaration", start)
                    if property_member:
                        properties.append(member)
                    if mods - {"public", "protected", "private"}:
                        raise ParseError("Invalid field modifier", start)
                    value = self.parse_expr() if self.match("OP", "=") else None
                    self._semi()
                    fields.append(member)
                    field_types.append(ty)
                    optionals.append(opt)
                    defaults.append(value)
                    visibility.append(next(iter(vis), "public"))
            self.skip_stmt_seps()
        return self._attach_pos(c.StructDef(
            name, fields, methods, field_types, optionals, interfaces,
            field_defaults=defaults, base=base, is_class=is_class,
            is_abstract="abstract" in modifiers, is_final="final" in modifiers,
            is_binary="binary" in modifiers, field_visibility=visibility,
            properties=properties, events=events), pos)

    def _operator(self, owner, methods, mods, ty, optional, pos):
        if mods - {"public", "inline"}:
            raise ParseError("Operator methods must be public and may only be inline", pos)
        token = self.advance()
        symbol = token.value
        if symbol == "not" and getattr(token, "modern_spelling", "") != "!":
            raise ParseError("Use '!' for a Modern negation operator", token.pos)
        self.expect("LPAREN")
        params, types, optionals, defaults, variadic = self.parse_parameters()
        base = c.operator_method_name(symbol, len(params))
        if base is None:
            raise ParseError(f"Operator '{symbol}' has unsupported arity", pos)
        if variadic >= 0 or any(value is not None for value in defaults):
            raise ParseError("Operator parameters cannot be variadic or have defaults", pos)
        if any(value is None for value in types) or any(optionals):
            raise ParseError("Every operator operand requires a non-optional type", pos)
        if str(types[0]).rsplit(".", 1)[-1] != owner:
            raise ParseError("First operator operand must have the owning type", pos)
        if ty is None or optional or ty.lower() == "void":
            raise ParseError("Operator return type must be required and non-void", pos)
        if symbol in ("==", "!=", "<", "<=", ">", ">=", "not") and ty.lower() not in ("bool", "boolean"):
            raise ParseError(f"Operator '{symbol}' must return bool", pos)
        overloads = [method for method in methods if method.name.startswith(base + "__overload_")]
        if any(method.param_types == types for method in overloads):
            raise ParseError(f"Duplicate operator '{symbol}' signature", pos)
        body = self._function_body()
        node = self._attach_pos(c.FunctionDef(
            base + "__overload_" + str(len(overloads)), params, body,
            is_static=True, is_inline="inline" in mods, param_types=types,
            param_optional=optionals, param_defaults=defaults, variadic_index=-1,
            return_type=ty, return_optional=False), pos)
        return self._apply_function_contracts(node)

    def _interface(self):
        pos = self.advance().pos
        if self._func_depth:
            raise ParseError("'interface' is only allowed at declaration scope", pos)
        name = self.expect("IDENT").value
        bases = []
        if self._take_word("extends"):
            while True:
                base, optional = self.parse_type_ref()
                if optional:
                    raise ParseError("A base interface cannot be optional", self.peek().pos)
                bases.append(base)
                if not self.match("COMMA"):
                    break
        self.expect("LBRACE")
        methods = []
        self.skip_stmt_seps()
        while not self.match("RBRACE"):
            start = self.peek().pos
            attributes = self._function_attributes()
            ty, opt = self._contract()
            member = self.expect("IDENT").value
            method = self._function(start, set(), ty, opt, member, interface=True)
            method.attributes = attributes
            methods.append(method)
            self.skip_stmt_seps()
        return self._attach_pos(c.InterfaceDef(name, methods, bases), pos)

    def _enum(self):
        pos = self.advance().pos
        name = self.expect("IDENT").value
        self.expect("LBRACE")
        names, values = [], []
        self.skip_stmt_seps()
        while not self.match("RBRACE"):
            names.append(self.expect("IDENT").value)
            values.append(self.parse_expr() if self.match("OP", "=") else None)
            if self.match("RBRACE"):
                break
            self.expect("COMMA")
            self.skip_stmt_seps()
        return self._attach_pos(c.EnumDef(name, names, values), pos)

    def _abi_type(self):
        token = self.peek()
        if not self._is_type_name_token(token):
            raise ParseError("Expected native ABI type", token.pos)
        return self.advance().value

    def _extern(self):
        pos = self.advance().pos
        if self._func_depth:
            raise ParseError("'extern' is only allowed at declaration scope", pos)
        if self._take_word("struct"):
            name = self.expect("IDENT").value
            self.expect("LBRACE")
            fields, types = [], []
            self.skip_stmt_seps()
            while not self.match("RBRACE"):
                types.append(self._abi_type())
                fields.append(self.expect("IDENT").value)
                self._semi()
                self.skip_stmt_seps()
            node = c.StructDef(name, fields, [], [])
            node._extern_field_types = types
            return self._attach_pos(node, pos)
        rty = self._abi_type()
        name = self.expect("IDENT").value
        self.expect("LPAREN")
        def param():
            out = bool(self._take_word("out"))
            ty = self._abi_type()
            pname = self.advance().value if self.peek().kind == "IDENT" else None
            return c.ExternParam(pname, ty, out)
        params = self.parse_delimited_list("RPAREN", param)
        self._expect_word("from")
        library = self._decode_string_token(self.expect("STRING"))
        symbol = self._decode_string_token(self.expect("STRING")) if self._take_word("symbol") else None
        variadic_fixed = -1
        if self._take_word("variadic"):
            count = self.expect("NUMBER")
            try:
                variadic_fixed = int(count.value, 0)
            except ValueError:
                raise ParseError("variadic expects an integer fixed-argument count", count.pos)
            if not 0 <= variadic_fixed <= len(params):
                raise ParseError("variadic fixed-argument count exceeds the declared parameters", count.pos)
        self._semi()
        return self._attach_pos(c.ExternFunctionDef(name, params, library, symbol, rty, variadic_fixed), pos)

    def parse_asm_expr(self):
        pos = self._expect_word("asm").pos
        unsafe = bool(self._take_word("unsafe"))
        self._expect_word("x64")
        rty, ropt = ("void", False)
        if self.match("OP", "<"):
            rty, ropt = self.parse_type_ref()
            self.expect("OP", ">")
        self.expect("LPAREN")
        args, names, types, optionals, modes = [], [], [], [], []
        if not self.match("RPAREN"):
            while True:
                mode = self.advance()
                if mode.value not in ("in", "inout", "scratch"):
                    raise ParseError("asm operand expects in, inout or scratch", mode.pos)
                ty, opt = self.parse_type_ref()
                name = self.expect("IDENT")
                if name.value == "result" or name.value in names:
                    raise ParseError("Duplicate or reserved asm operand name", name.pos)
                if mode.value == "scratch" and (ty not in ("int", "bool", "float") or opt):
                    raise ParseError("asm scratch operands require int, bool or float", name.pos)
                args.append(self._attach_pos(c.Num(0) if mode.value == "scratch" else c.Var(name.value), name.pos))
                names.append(name.value)
                types.append(ty)
                optionals.append(opt)
                modes.append(mode.value)
                if self.match("RPAREN"):
                    break
                self.expect("COMMA")
        self.expect("LBRACE")
        instructions = []
        self.skip_stmt_seps()
        while not self.match("RBRACE"):
            op = self.advance()
            if op.kind not in ("IDENT", "KW", "CLASSICOP") or op.modern_spelling in ("!", "&&", "||"):
                raise ParseError("Expected symbolic asm instruction", op.pos)
            operands = []
            while self.peek().kind != "SEMI":
                parts = []
                while self.peek().kind not in ("COMMA", "SEMI", "RBRACE", "EOF"):
                    token = self.advance()
                    parts.append(token.value)
                if not parts:
                    raise ParseError("Expected symbolic asm operand", self.peek().pos)
                operands.append("".join(parts))
                if not self.match("COMMA"):
                    break
            self._semi()
            if len(operands) > 2:
                raise ParseError("asm instructions support at most two operands", op.pos)
            instructions.append((op.value, operands))
            self.skip_stmt_seps()
        return self._attach_pos(c.AsmExpr(args, names, types, optionals, modes,
                                         rty, ropt, instructions, unsafe), pos)

    def _increment_statement(self, target, operator, pos):
        # Increment/decrement are statement sugar, never value expressions.
        # Matching compound assignment's variable-only target rule also avoids
        # duplicating evaluation of member receivers or array indices.
        if not isinstance(target, c.Var):
            raise ParseError("Increment/decrement requires a variable target", pos)
        one = self._attach_pos(c.Num(1), pos)
        value = self._attach_pos(c.Bin(target, "+" if operator == "++" else "-", one), pos)
        return self._attach_pos(c.Assign(target.name, value), pos)

    def _simple_statement(self):
        """Parse an assignment/call/update without consuming its delimiter."""
        pos = self.peek().pos
        if self.peek().kind == "OP" and self.peek().value in ("++", "--"):
            operator = self.advance().value
            return self._increment_statement(self.parse_postfix(), operator, pos)
        if self.peek().kind != "IDENT" and not self._word("new"):
            raise ParseError(f"Expected a Modern statement, got {self.peek().value!r}", pos)
        expr = self.parse_postfix()
        if self.peek().kind == "OP" and self.peek().value in ("++", "--"):
            return self._increment_statement(expr, self.advance().value, pos)
        if self.peek().kind == "OP" and self.peek().value in {"="} | set(c.COMPOUND_ASSIGNMENT_OPERATORS):
            op = self.advance().value
            value = self.parse_expr()
            if op != "=":
                if not isinstance(expr, c.Var):
                    raise ParseError("Compound assignment currently requires a variable target", pos)
                value = self._attach_pos(c.Bin(expr, c.COMPOUND_ASSIGNMENT_OPERATORS[op], value), pos)
            if isinstance(expr, c.Var):
                node = c.Assign(expr.name, value)
            elif isinstance(expr, c.Member):
                node = c.SetMember(expr.target, expr.name, value)
            elif isinstance(expr, c.Index):
                node = c.SetIndex(expr.target, expr.index, value)
            else:
                raise ParseError("Invalid assignment target", pos)
            return self._attach_pos(node, pos)
        if not isinstance(expr, c.Call):
            raise ParseError("Only assignments, calls or increment/decrement are allowed here", pos)
        return self._attach_pos(c.ExprStmt(expr), pos)

    def _for_clause_list(self, end_kind, *, initializer=False):
        if self.peek().kind == end_kind:
            return []
        pos = self.peek().pos
        # A declaration list has one shared contract: int i=0, j=3. A list of
        # ordinary statements has no declarations: i=0, setup(), j=3.
        checked = initializer and self._take_word("checked")
        type_end = self._type_end(self.i) if initializer and not checked else None
        declared = (type_end is not None and type_end + 1 < len(self.tokens)
                    and self.tokens[type_end].kind == "IDENT"
                    and self.tokens[type_end + 1].value == "=")
        result = []
        if checked or declared:
            if checked:
                self.expect("OP", "<")
                ty, optional = self.parse_type_ref()
                self.expect("OP", ">")
            else:
                ty, optional = self._contract()
            while True:
                name = self.expect("IDENT")
                self.expect("OP", "=")
                value = self.parse_expr()
                if checked:
                    value = self._guard_expr(value, ty, optional, pos)
                elif ty is not None:
                    c._typed_binding_declarations_seen = True
                    value = self._attach_pos(c.TypeGuard(value, ty, optional, 1), pos)
                result.append(self._attach_pos(c.Assign(name.value, value, ty, optional), pos))
                if not self.match("COMMA"):
                    return result
                pos = self.peek().pos
        while True:
            result.append(self._simple_statement())
            if not self.match("COMMA"):
                return result

    def _c_for(self, pos):
        """Lower three-clause for to the existing scoped If/While core.

        Updates execute at the next loop entry except for the first iteration.
        Consequently the existing Continue target executes them exactly once,
        while Break, Return and error propagation bypass them. The condition
        uses If directly: applying unary `not` could call an overloaded operator.
        Its branch gives the user body a scope separate from the loop header.
        """
        self._cfor_serial += 1
        # '$' cannot occur in a source identifier, even through @escaping.
        first = f"$ml2_for_first_{self._cfor_serial}"
        initialization = self._for_clause_list("SEMI", initializer=True)
        self._semi()
        condition = (self._attach_pos(c.Bool(True), self.peek().pos)
                     if self.peek().kind == "SEMI" else self.parse_expr())
        self._semi()
        updates = self._for_clause_list("RPAREN")
        self.expect("RPAREN")
        body = self._block()

        def tagged(node):
            return self._attach_pos(node, pos)

        first_init = tagged(c.Assign(first, tagged(c.Bool(True))))
        # This private flag is true in the branch below. Reading it before the
        # write also keeps it captured by the existing lazy-iterator closure
        # analysis, which visits state-machine blocks in reverse source order.
        first_done = tagged(c.Assign(first, tagged(c.Unary("not", tagged(c.Var(first))))))
        first_test = tagged(c.If(tagged(c.Var(first)),
                                [first_done], [], updates))
        test = tagged(c.If(condition, body, [], [tagged(c.Break(1))]))
        loop = tagged(c.While(tagged(c.Bool(True)), [first_test, test]))
        return tagged(c.If(tagged(c.Bool(True)), initialization + [first_init, loop], [], []))

    def parse_stmt(self):
        token = self.peek()
        pos = token.pos
        if self.peek().kind == "OP" and self.peek().value == "@":
            attributes = self._function_attributes()
            node = self.parse_stmt()
            if not isinstance(node, c.FunctionDef):
                raise ParseError("Attributes require a function declaration", pos)
            node.attributes = attributes
            return node

        if self.match("SEMI"):
            return None
        if self._take_word("package"):
            if self._func_depth or self._ns_depth or self._seen_package or self._seen_nonpackage_toplevel_stmt:
                raise ParseError("'package' must be the first file statement and occur once", pos)
            self._seen_package = True
            name = self.parse_dotted_name()
            self._semi()
            return self._attach_pos(c.NamespaceDecl(name), pos)
        if self._word("namespace"):
            return self.parse_namespace_def()
        if self._take_word("import"):
            if self._func_depth or self._ns_depth:
                raise ParseError("'import' is only allowed at top level", pos)
            if self.peek().kind == "STRING":
                path = self._decode_string_token(self.advance())
                module = None
            else:
                module = self.parse_dotted_name()
                path = module.replace(".", "/") + ".ml"
            alias = self.expect("IDENT").value if self._take_word("as") else None
            self._semi()
            return self._attach_pos(c.Import(path, alias, module), pos)
        if self._word("extern"):
            return self._extern()
        if self._word("interface"):
            return self._interface()
        if self._word("enum") and self.peek2().kind == "IDENT" and self.tokens[self.i + 2].kind == "LBRACE":
            return self._enum()
        if not getattr(token, "escaped", False) and token.value in _CLASS_MODIFIERS | {"class", "struct"}:
            # A struct/function/enum runtime contract can start a declaration.
            if token.value in _CLASS_MODIFIERS or self.peek2().kind == "IDENT" and self.tokens[self.i + 2].kind in ("LBRACE", "KW"):
                return self._type_definition()
        if self._take_word("const"):
            name = self.expect("IDENT").value
            self.expect("OP", "=")
            value = self.parse_expr()
            self._semi()
            return self._attach_pos(c.ConstDecl(name, value), pos)
        if self._word("synchronized"):
            if self.peek2().kind == "LPAREN":
                self.advance()
                lock = self._condition()
                return self._attach_pos(c.SynchronizedBlock(lock, self._block()), pos)
            if self.peek2().kind == "IDENT" and self.i + 2 < len(self.tokens) and self.tokens[self.i + 2].value == "=":
                self.advance()
                name = self.advance().value
                self.expect("OP", "=")
                value = self.parse_expr()
                self._semi()
                return self._attach_pos(c.SynchronizedDecl(name, value), pos)
        if self._take_word("print"):
            value = self._condition()
            self._semi()
            return self._attach_pos(c.Print(value), pos)
        if self._take_word("if"):
            cond = self._condition()
            then = self._block()
            elifs, otherwise = [], []
            while self._take_word("else"):
                if self._take_word("if"):
                    branch_cond = self._condition()
                    elifs.append((branch_cond, self._block()))
                else:
                    otherwise = self._block()
                    break
            return self._attach_pos(c.If(cond, then, elifs, otherwise), pos)
        if self._take_word("while"):
            cond = self._condition()
            return self._attach_pos(c.While(cond, self._block()), pos)
        if self._take_word("do"):
            body = self._block()
            self._expect_word("while")
            cond = self._condition()
            self._semi()
            return self._attach_pos(c.DoWhile(body, cond), pos)
        if self._word("for") or self._word("foreach"):
            each = self.advance().value == "foreach"
            self.expect("LPAREN")
            if not each and not (self.peek().kind == "IDENT" and self.peek2().value == "in"):
                return self._c_for(pos)
            name = self.expect("IDENT").value
            self._expect_word("in")
            first = self.parse_expr()
            if each:
                self.expect("RPAREN")
                return self._attach_pos(c.ForEach(name, first, self._block()), pos)
            self.expect("RANGE")
            last = self.parse_expr()
            self.expect("RPAREN")
            return self._attach_pos(c.For(name, first, last, self._block()), pos)
        if self._word("switch") or self._word("match") and self.peek2().kind == "LPAREN" and self._condition_body_ahead():
            self.advance()
            value = self._condition()
            self.expect("LBRACE")
            cases, default = [], []
            self.skip_stmt_seps()
            while not self.match("RBRACE"):
                if self._take_word("default"):
                    self.expect("COLON")
                    default = self._block()
                else:
                    case_pos = self._expect_word("case").pos
                    first = self.parse_expr()
                    if self.match("RANGE"):
                        last = self.parse_expr()
                        self.expect("COLON")
                        case = c.SwitchCase("range", [], first, last, self._block())
                    else:
                        values = [first]
                        while self.match("COMMA"):
                            if self.peek().kind == "COLON":
                                break
                            values.append(self.parse_expr())
                        self.expect("COLON")
                        case = c.SwitchCase("values", values, None, None, self._block())
                    cases.append(case)
                self.skip_stmt_seps()
            return self._attach_pos(c.Switch(value, cases, default), pos)
        if self._word("return") or self._word("yield"):
            kind = self.advance().value
            if kind == "yield" and not self._func_depth:
                raise ParseError("'yield' is only allowed inside iterator functions", pos)
            value = None if self.peek().kind == "SEMI" else self.parse_expr()
            self._semi()
            return self._attach_pos(c.Return(value) if kind == "return" else c.Yield(value), pos)
        if self._take_word("break"):
            count = 1
            if self.peek().kind == "NUMBER" and not c._is_float_literal(self.peek().value):
                raw = self.advance().value
                count = max(1, int(raw, 0) if raw.lower().startswith(("0x", "0b")) else int(raw))
            self._semi()
            return self._attach_pos(c.Break(count), pos)
        if self._take_word("continue"):
            self._semi()
            return self._attach_pos(c.Continue(), pos)
        if self._take_word("global"):
            if not self._func_depth:
                raise ParseError("'global' is only allowed inside functions", pos)
            names = [self.expect("IDENT").value]
            while self.match("COMMA"):
                if self.peek().kind == "SEMI":
                    break
                names.append(self.expect("IDENT").value)
            self._semi()
            return self._attach_pos(c.GlobalDecl(names), pos)
        if self._take_word("defer"):
            if not self._func_depth:
                raise ParseError("'defer' is only allowed inside functions", pos)
            call = self.parse_expr()
            if not isinstance(call, c.Call):
                raise ParseError("'defer' expects a function or method call", pos)
            self._semi()
            return self._attach_pos(c.Defer(call), pos)
        if self._take_word("checked"):
            self.expect("OP", "<")
            ty, optional = self.parse_type_ref()
            self.expect("OP", ">")
            name = self.expect("IDENT").value
            self.expect("OP", "=")
            value = self._guard_expr(self.parse_expr(), ty, optional, pos)
            self._semi()
            return self._attach_pos(c.Assign(name, value, ty, optional), pos)

        if self._word("asm") and self.peek2().value in ("x64", "unsafe"):
            value = self.parse_asm_expr()
            self._semi()
            return self._attach_pos(c.ExprStmt(value), pos)

        # Function modifiers precede the type. The pure type lookahead does
        # not change the token stream or activate semantic feature flags.
        mods = self._modifiers(_FUNCTION_MODIFIERS)
        type_end = self._type_end(self.i)
        declaration = (type_end is not None and type_end + 1 < len(self.tokens)
                       and self.tokens[type_end].kind == "IDENT"
                       and self.tokens[type_end + 1].value in ("=", "("))
        if declaration or mods:
            ty, optional = self._contract()
            name = self.expect("IDENT").value
            if self.peek().kind == "LPAREN":
                return self._function(pos, mods, ty, optional, name)
            if mods:
                raise ParseError("Function modifiers require a function declaration", pos)
            self.expect("OP", "=")
            value = self.parse_expr()
            self._semi()
            if ty is not None:
                c._typed_binding_declarations_seen = True
                value = self._attach_pos(c.TypeGuard(value, ty, optional, 1), pos)
            return self._attach_pos(c.Assign(name, value, ty, optional), pos)
        node = self._simple_statement()
        self._semi()
        return node


def _parse_compile_expression(text, filename, base_pos):
    try:
        parser = Parser(tokenize(text), text, filename)
        expr = parser.parse_expr()
        if parser.peek().kind != "EOF":
            raise ParseError("Trailing tokens after compile-time expression", parser.peek().pos)
        return expr
    except ParseError as exc:
        exc.pos = base_pos + int(getattr(exc, "pos", 0) or 0)
        exc.filename = filename
        raise


def preprocess_compile_directives(code, filename="<source>"):
    """Share the existing directive evaluator and preserve original offsets."""
    return c.preprocess_compile_directives(
        code, filename, expression_parser=_parse_compile_expression,
        modern_options=True)
