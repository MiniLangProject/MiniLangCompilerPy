"""Position-preserving lexer for MiniLang Modern (.ml2).

Tokens reuse the Classic Token representation. Modern operator spellings are
normalized to the existing semantic operators, never to an intermediate source
file. Extra token provenance disambiguates escaped names and the null literal.
"""
from __future__ import annotations

import re
from . import minilang_parser as classic

Token = classic.Token
ParseError = classic.ParseError

MODERN_KEYWORDS = {"do", "foreach", "dynamic", "checked", "null", "new"}
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NUMBER = re.compile(classic.NUMBER_PATTERN)
_OPERATORS = (
    "<<=", ">>=", "..=", "...", "?.", "??", "=>", "&&", "||",
    "++", "--",
    "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    "==", "!=", "<=", ">=", "<<", ">>",
)
_PUNCT = {
    "(": "LPAREN", ")": "RPAREN", "[": "LBRACK", "]": "RBRACK",
    "{": "LBRACE", "}": "RBRACE", ",": "COMMA", ";": "SEMI",
    ":": "COLON", ".": "DOT", "?": "QMARK",
}


def _token(kind: str, value: str, pos: int, end: int,
           *, escaped: bool = False, spelling: str = "") -> Token:
    token = Token(kind, value, pos)
    token.end = end
    token.escaped = escaped
    token.modern_spelling = spelling
    return token


def tokenize(code: str) -> list[Token]:
    """Tokenize original UTF-8-decoded source without changing its offsets."""
    result: list[Token] = []
    i, size = 0, len(code)
    if code.startswith("\ufeff"):
        i = 1
    while i < size:
        ch = code[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if code.startswith("//", i):
            end = code.find("\n", i + 2)
            i = size if end < 0 else end
            continue
        if code.startswith("/*", i):
            end = code.find("*/", i + 2)
            if end < 0:
                raise ParseError("Unterminated block comment", i)
            i = end + 2
            continue
        if ch == '"':
            start = i
            i += 1
            while i < size:
                if code[i] == "\\":
                    i += 2
                elif code[i] == '"':
                    i += 1
                    result.append(_token("STRING", code[start:i], start, i))
                    break
                else:
                    i += 1
            else:
                raise ParseError("Unterminated string literal", start)
            continue
        if ch == "@" and i + 1 < size and code[i + 1] == "[":
            result.append(_token("OP", "@", i, i + 1))
            i += 1
            continue
        if ch == "@":
            match = _WORD.match(code, i + 1)
            if match is None:
                raise ParseError("Expected an identifier immediately after '@'", i)
            word = match.group()
            if word in classic.KEYWORDS:
                raise ParseError(f"'{word}' is not a valid Classic identifier", i)
            result.append(_token("IDENT", word, i, match.end(), escaped=True))
            i = match.end()
            continue
        match = _NUMBER.match(code, i)
        if match:
            classic._check_numeric_token(code, match.group(), match.end())
            result.append(_token("NUMBER", match.group(), i, match.end()))
            i = match.end()
            continue
        match = _WORD.match(code, i)
        if match:
            word, end = match.group(), match.end()
            if word in ("and", "or"):
                # They are Classic operators, not aliases in a Modern expression.
                result.append(_token("CLASSICOP", word, i, end))
            else:
                kind = "MKW" if word in MODERN_KEYWORDS else (
                    "KW" if word in classic.KEYWORDS else "IDENT")
                result.append(_token(kind, word, i, end))
            i = end
            continue
        matched = False
        for spelling in _OPERATORS:
            if not code.startswith(spelling, i):
                continue
            value, kind = spelling, "OP"
            if spelling in ("&&", "||"):
                kind, value = "KW", {"&&": "and", "||": "or"}[spelling]
            elif spelling == "...":
                kind = "ELLIPSIS"
            elif spelling == "..=":
                kind = "RANGE"
            elif spelling == "?.":
                kind = "SAFEDOT"
            result.append(_token(kind, value, i, i + len(spelling), spelling=spelling))
            i += len(spelling)
            matched = True
            break
        if matched:
            continue
        if ch == "!":
            result.append(_token("KW", "not", i, i + 1, spelling="!"))
        elif ch in _PUNCT:
            result.append(_token(_PUNCT[ch], ch, i, i + 1))
        elif ch in "+-*/%=<>&|^~":
            result.append(_token("OP", ch, i, i + 1))
        else:
            raise ParseError(f"Unexpected character {ch!r}", i)
        i += 1
    result.append(_token("EOF", "", size, size))
    return result
