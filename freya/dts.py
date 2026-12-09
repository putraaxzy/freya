# SPDX-License-Identifier: MIT
"""
Device tree extraction. dtb -> dts, plus a compatible-string inventory
for cross-checking against mainline bindings.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import native

_COMPAT = re.compile(r'compatible\s*=\s*((?:"[^"]*"\s*,?\s*)+);')
FDT_MAGIC = b"\xd0\x0d\xfe\xed"
BEGIN_NODE, END_NODE, PROP, END = 1, 2, 3, 9


@dataclass
class Compat:
    string: str
    count: int


def decompile(dtb_path: str, dts_path: str | None = None) -> str:
    """dtb -> dts via dtc. Raises FileNotFoundError if dtc is not on PATH."""
    dts_path = dts_path or os.path.splitext(dtb_path)[0] + ".dts"
    subprocess.run(["dtc", "-I", "dtb", "-O", "dts", dtb_path, "-o", dts_path],
                    capture_output=True, check=True)
    return dts_path


def dtbs(data: bytes) -> list[bytes]:
    """Every devicetree in @data: a plain dtb, an Android DT table, dtbs
    concatenated back to back, or one appended to a kernel image."""
    out = []
    i = data.find(FDT_MAGIC)
    while i >= 0:
        if _is_fdt(data, i):
            size = int.from_bytes(data[i + 4:i + 8], "big")
            out.append(data[i:i + size])
            i += size
        else:
            i += 4
        i = data.find(FDT_MAGIC, i)
    return out


def _is_fdt(data: bytes, i: int) -> bool:
    if i + 40 > len(data):
        return False
    size, struct_off, strings_off, _, version = struct.unpack_from(">5I", data, i + 4)
    return 40 <= size <= len(data) - i and struct_off < size and strings_off < size and version >= 16


def parse(blob: bytes) -> dict[str, dict[str, bytes]]:
    """Flattened devicetree -> {node path: {property: raw value}}."""
    if not _is_fdt(blob, 0):
        raise ValueError("not a flattened devicetree")
    struct_off, strings_off = struct.unpack_from(">2I", blob, 8)
    nodes: dict[str, dict[str, bytes]] = {}
    path: list[str] = []
    i = struct_off
    while True:
        token, = struct.unpack_from(">I", blob, i)
        i += 4
        if token == BEGIN_NODE:
            name = _cstr(blob, i)
            path.append(name)
            nodes["/" + "/".join(path[1:])] = {}
            i = _align(i + len(name) + 1)
        elif token == END_NODE:
            path.pop()
        elif token == PROP:
            size, name_off = struct.unpack_from(">2I", blob, i)
            value = blob[i + 8:i + 8 + size]
            nodes["/" + "/".join(path[1:])][_cstr(blob, strings_off + name_off)] = value
            i = _align(i + 8 + size)
        elif token == END:
            return nodes


def build(nodes: dict[str, dict[str, bytes]], rsvmap: bytes = b"") -> bytes:
    """{node path: {property: raw value}} -> flattened devicetree, parse() in reverse."""
    kids: dict[str, list[str]] = {}
    for p in nodes:
        if p != "/":
            kids.setdefault(p.rsplit("/", 1)[0] or "/", []).append(p)
    names: dict[str, int] = {}
    strings, body = bytearray(), bytearray()

    def put(raw: bytes) -> None:
        body.extend(raw + b"\0" * (-len(raw) % 4))

    def emit(path: str) -> None:
        put(struct.pack(">I", BEGIN_NODE) + (path.rsplit("/", 1)[1] if path != "/" else "").encode() + b"\0")
        for key, value in nodes[path].items():
            if key not in names:
                names[key] = len(strings)
                strings.extend(key.encode() + b"\0")
            put(struct.pack(">3I", PROP, len(value), names[key]) + value)
        for kid in kids.get(path, []):
            emit(kid)
        put(struct.pack(">I", END_NODE))

    emit("/")
    put(struct.pack(">I", END))
    rsv = rsvmap + bytes(16)
    struct_off = 40 + len(rsv)
    strings_off = struct_off + len(body)
    head = struct.pack(">10I", 0xd00dfeed, strings_off + len(strings), struct_off, strings_off, 40,
                       17, 16, 0, len(strings), len(body))
    return head + rsv + bytes(body) + bytes(strings)


def rsvmap(blob: bytes) -> bytes:
    """the memory reservation entries of a dtb, without the closing zero entry."""
    off = int.from_bytes(blob[16:20], "big")
    end = off
    while end + 16 <= len(blob) and blob[end:end + 16] != bytes(16):
        end += 16
    return blob[off:end]


def cells(raw: bytes | None, *widths: int) -> list[tuple[int, ...]]:
    """Split a property into tuples of numbers, each @widths 32-bit cells wide."""
    raw = raw or b""
    step = 4 * sum(widths)
    out = []
    for i in range(0, len(raw) - step + 1, step or 1):
        row = []
        for w in widths:
            row.append(int.from_bytes(raw[i:i + 4 * w], "big"))
            i += 4 * w
        out.append(tuple(row))
    return out if step else []


def num(raw: bytes | None, default: int) -> int:
    return int.from_bytes(raw, "big") if raw else default


def _cstr(blob: bytes, off: int) -> str:
    return blob[off:blob.index(b"\0", off)].decode("ascii", "replace")


def _align(n: int) -> int:
    return (n + 3) & ~3


def mainline_compatibles(linux_tree: str) -> set[str]:
    """Every vendor,name token under Documentation/devicetree/bindings of a Linux tree."""
    root = os.path.join(linux_tree, "Documentation", "devicetree", "bindings")
    if not os.path.isdir(root):
        raise FileNotFoundError(f"{root}: not a Linux source tree")
    paths = [os.path.join(d, f) for d, _, files in os.walk(root)
             for f in files if f.endswith((".yaml", ".txt"))]
    with ThreadPoolExecutor() as pool:     # ~6500 small files, reads release the GIL
        blobs = pool.map(_read, paths)
        return {t for b in blobs for t in native.compat_tokens(b)}


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def compatibles(dts_path: str) -> list[Compat]:
    """Every distinct compatible string in a dts, with how many nodes use it."""
    text = open(dts_path, encoding="utf-8", errors="replace").read()
    seen: dict[str, int] = {}
    for m in _COMPAT.finditer(text):
        for s in re.findall(r'"([^"]*)"', m.group(1)):
            seen[s] = seen.get(s, 0) + 1
    return sorted((Compat(k, v) for k, v in seen.items()), key=lambda c: c.string)
