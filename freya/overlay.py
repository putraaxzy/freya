# SPDX-License-Identifier: MIT
"""Apply a devicetree overlay to a base dtb, as the bootloader does with dtbo.img."""
from __future__ import annotations

from .dts import build, cells, num, parse, rsvmap

Tree = dict[str, dict[str, bytes]]


def apply(base_blob: bytes, overlay_blob: bytes) -> bytes:
    """base dtb + overlay dtb -> the merged dtb."""
    base = parse(base_blob)
    ovl = parse(overlay_blob)
    _shift_phandles(ovl, _max_phandle(base))
    _resolve_labels(ovl, base)
    moved = _merge_fragments(ovl, base)
    _move_labels(ovl, base, moved)
    return build(base, rsvmap(base_blob))


def _max_phandle(tree: Tree) -> int:
    return max((num(props.get("phandle"), 0) for props in tree.values()), default=0)


def _shift_phandles(ovl: Tree, delta: int) -> None:
    """move the overlay's phandles, and the uses __local_fixups__ lists, past the base's."""
    for props in ovl.values():
        for key in ("phandle", "linux,phandle"):
            if key in props:
                props[key] = _u32(num(props[key], 0) + delta)
    for path, refs in ovl.items():
        if not path.startswith("/__local_fixups__"):
            continue
        node = ovl[path.removeprefix("/__local_fixups__") or "/"]
        for prop, offsets in refs.items():
            for off, in cells(offsets, 1):
                old = num(node[prop][off:off + 4], 0)
                node[prop] = _put(node[prop], off, old + delta)


def _resolve_labels(ovl: Tree, base: Tree) -> None:
    """fill in the base phandle at every use of a base label listed in __fixups__."""
    symbols = base.get("/__symbols__", {})
    for label, uses in ovl.get("/__fixups__", {}).items():
        node = base.get(lookup(base, _str(symbols.get(label, b""))), {})
        if "phandle" not in node:
            raise ValueError(f"the overlay needs label {label}, the base dtb has no such node")
        phandle = num(node["phandle"], 0)
        for use in filter(None, uses.split(b"\0")):
            path, prop, off = use.decode().rsplit(":", 2)
            ovl[path][prop] = _put(ovl[path][prop], int(off), phandle)


def _merge_fragments(ovl: Tree, base: Tree) -> dict[str, str]:
    """copy each fragment's __overlay__ onto its target, {body path: target path}."""
    by_phandle = {num(props["phandle"], 0): path for path, props in base.items() if "phandle" in props}
    moved = {}
    for frag, props in ovl.items():
        body = frag + "/__overlay__"
        if frag.count("/") != 1 or body not in ovl:
            continue
        if "target-path" in props:
            target = lookup(base, _str(props["target-path"]))
        else:
            target = by_phandle.get(num(props.get("target"), 0))
        if target is None:
            raise ValueError(f"{frag} targets a node the base dtb does not have")
        moved[body] = target.rstrip("/")
        for path, node in ovl.items():
            if _under(path, body):
                base.setdefault(moved[body] + path.removeprefix(body) or "/", {}).update(node)
    return moved


def _move_labels(ovl: Tree, base: Tree, moved: dict[str, str]) -> None:
    """point the overlay's own labels at where their nodes landed."""
    for label, raw in ovl.get("/__symbols__", {}).items():
        where = _str(raw)
        for body, target in moved.items():
            if _under(where, body):
                new = target + where.removeprefix(body)
                base.setdefault("/__symbols__", {})[label] = new.encode() + b"\0"


def lookup(tree: Tree, path: str) -> str | None:
    """the node @path names, a name without @unit takes the first child it names, like libfdt."""
    if path == "/":
        return "/"
    here = ""
    for name in path.strip("/").split("/"):
        here = next((kid for kid in _children(tree, here) if _names(kid, name)), None)
        if here is None:
            return None
    return here or None


def _children(tree: Tree, parent: str) -> list[str]:
    return [path for path in tree if path != "/" and path.rsplit("/", 1)[0] == parent]


def _names(path: str, name: str) -> bool:
    node = path.rsplit("/", 1)[1]
    return node == name or ("@" not in name and node.split("@")[0] == name)


def _under(path: str, top: str) -> bool:
    return path == top or path.startswith(top + "/")


def _u32(n: int) -> bytes:
    return (n & 0xffffffff).to_bytes(4, "big")


def _put(raw: bytes, off: int, n: int) -> bytes:
    return raw[:off] + _u32(n) + raw[off + 4:]


def _str(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii", "replace")
