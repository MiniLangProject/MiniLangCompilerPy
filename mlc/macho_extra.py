"""Mach-O export tries and embedded DWARF data; no platform tool dependency."""
from __future__ import annotations


def export_trie(exports):
    """Encode a character trie, including more than 255 exported names.

    Offsets are measured from the beginning of the trie. Recompute the layout
    until the ULEB128 widths stabilize; the order is deterministic.
    """
    from .macho import _uleb
    nodes = [[-1, {}, 0]]
    for name, value in exports:
        index = 0
        for character in name:
            children = nodes[index][1]
            if character not in children:
                children[character] = len(nodes)
                nodes.append([-1, {}, 0])
            index = children[character]
        if nodes[index][0] != -1:
            raise ValueError("duplicate Mach-O export")
        nodes[index][0] = value
    for _ in range(32):
        result = bytearray()
        changed = False
        for node in nodes:
            offset = len(result)
            changed |= node[2] != offset
            node[2] = offset
            terminal = b"" if node[0] < 0 else _uleb(0) + _uleb(node[0])
            result += _uleb(len(terminal)) + terminal + bytes((len(node[1]),))
            for character, child in node[1].items():
                result += bytes((character, 0)) + _uleb(nodes[child][2])
        if not changed:
            return bytes(result)
    raise ValueError("Mach-O export trie layout did not converge")


def debug_payload(sections, offset, image_base):
    from .macho import _align, _section
    blob = bytearray()
    headers = []
    for name, contents in sections.items():
        if not name.startswith(".debug_") or len(name) > 15:
            raise ValueError("unsupported Mach-O DWARF section name")
        blob += bytes(_align(len(blob), 8) - len(blob))
        position = offset + len(blob)
        headers.append(_section("_" + name.replace(".", "_", 1), "__DWARF",
                                image_base + position, len(contents), position,
                                3, 0x02000000))  # S_ATTR_DEBUG
        blob += bytes(contents)
    return bytes(blob), headers
