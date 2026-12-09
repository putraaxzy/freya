# SPDX-License-Identifier: MIT
"""MMIO and IRQ map of a devicetree, each node with the stock .ko that drives it."""
from __future__ import annotations

from .dts import cells, num

Nodes = dict[str, dict[str, bytes]]


def report(nodes: Nodes, drivers: dict[str, list[str]] | None = None) -> list[str]:
    """one row per reg window of every enabled memory mapped node, sorted by base."""
    phandles = {num(p["phandle"], 0): path for path, p in nodes.items() if "phandle" in p}
    rows = []
    for path, props in nodes.items():
        if props.get("status", b"").startswith(b"disabled"):
            continue
        compats = props.get("compatible", b"").decode("ascii", "replace").split("\0")
        desc = f"{_name(path)}  [{compats[0]}]" if compats[0] else _name(path)
        irqs = _irqs(nodes, path, phandles)
        if irqs:
            desc += "  irq " + ", ".join(irqs)
        if drivers is not None:
            desc += "  " + ",".join(next((drivers[c] for c in compats if c in drivers), ["-"]))
        for base, size in _mmio(nodes, path):
            rows.append((base, f"{base:#012x}  {size:#010x}  {desc}"))
    return [row for _, row in sorted(rows)]


def _mmio(nodes: Nodes, path: str) -> list[tuple[int, int]]:
    """reg windows of @path as CPU addresses, [] when reg is a bus address (i2c, spi)."""
    if path == "/" or "reg" not in nodes[path]:
        return []
    parent = _parent(path)
    regs = cells(nodes[path]["reg"], *_widths(nodes[parent]))
    while parent != "/":
        props = nodes[parent]
        if "ranges" not in props:
            return []
        if props["ranges"]:
            grand = nodes[_parent(parent)]
            windows = cells(props["ranges"], _widths(props)[0], _widths(grand)[0], _widths(props)[1])
            regs = [(pb + base - cb, size) for base, size in regs
                    for cb, pb, n in windows if cb <= base < cb + n]
        parent = _parent(parent)
    return regs


def _irqs(nodes: Nodes, path: str, phandles: dict[int, str]) -> list[str]:
    """interrupts of @path as 'spi 123' on the GIC, '<controller> 5' elsewhere."""
    raw = nodes[path].get("interrupts")
    ctrl = phandles.get(num(_inherited(nodes, path, "interrupt-parent"), -1))
    if not raw or ctrl is None:
        return []
    n = num(nodes[ctrl].get("#interrupt-cells"), 1)
    gic = nodes[ctrl].get("compatible", b"").startswith(b"arm,gic")
    out = []
    for spec in cells(raw, *[1] * n):
        if gic and n >= 2:
            out.append(f"{'ppi' if spec[0] == 1 else 'spi'} {spec[1]}")
        else:
            out.append(f"{_name(ctrl)} {spec[0]}")
    return out


def _inherited(nodes: Nodes, path: str, prop: str) -> bytes | None:
    while True:
        if prop in nodes[path]:
            return nodes[path][prop]
        if path == "/":
            return None
        path = _parent(path)


def _widths(props: dict[str, bytes]) -> tuple[int, int]:
    """(#address-cells, #size-cells) a node gives its children."""
    return num(props.get("#address-cells"), 2), num(props.get("#size-cells"), 1)


def _parent(path: str) -> str:
    return path.rsplit("/", 1)[0] or "/"


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1]
