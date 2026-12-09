# SPDX-License-Identifier: MIT
"""RAM map of a devicetree: memory, reserved-memory and the nodes using each region."""
from __future__ import annotations

from . import data
from .dts import cells, num

BOOT_KEYS, = data.load("ram", "memory bootargs")


def report(nodes: dict[str, dict[str, bytes]]) -> list[str]:
    """memory nodes, reserved-memory by base (dynamic ones last), memory bootargs."""
    root = nodes.get("/", {})
    widths = (num(root.get("#address-cells"), 2), num(root.get("#size-cells"), 1))
    resv = nodes.get("/reserved-memory", {})
    resv_widths = (num(resv.get("#address-cells"), widths[0]), num(resv.get("#size-cells"), widths[1]))
    users = _users(nodes)

    lines = []
    for props in nodes.values():
        if props.get("device_type") == b"memory\0":
            for base, size in cells(props.get("reg"), *widths):
                lines.append(_row(f"{base:#x}", size, "memory"))

    rows = []
    for path, props in nodes.items():
        parent, name = path.rsplit("/", 1)
        if parent != "/reserved-memory":
            continue
        desc = _describe(name, props, users)
        regs = cells(props.get("reg"), *resv_widths)
        for base, size in regs:
            rows.append((base, _row(f"{base:#x}", size, desc)))
        if not regs:
            ranges = [f"{b:#x}-{b + n:#x}" for b, n in cells(props.get("alloc-ranges"), *resv_widths)]
            if ranges:
                desc += "  in " + " ".join(ranges)
            rows.append((1 << 64, _row("dynamic", num(props.get("size"), 0), desc)))
    lines += [row for _, row in sorted(rows)]

    args = nodes.get("/chosen", {}).get("bootargs", b"").rstrip(b"\0").decode("ascii", "replace")
    args = [a for a in args.split() if a.split("=")[0] in BOOT_KEYS]
    if args:
        lines.append("bootargs " + " ".join(args))
    return lines


def _describe(name: str, props: dict[str, bytes], users: dict[int, list[str]]) -> str:
    flags = " ".join(f for f in ("no-map", "reusable") if f in props)
    desc = f"{flags:<8} {name}"
    compat = props.get("compatible", b"").split(b"\0")[0].decode("ascii", "replace")
    if compat:
        desc += f"  [{compat}]"
    who = users.get(num(props.get("phandle"), -1))
    if who:
        desc += "  <- " + ", ".join(who)
    return desc


def _users(nodes: dict[str, dict[str, bytes]]) -> dict[int, list[str]]:
    """phandle -> names of the nodes pointing at it through memory-region."""
    out: dict[int, list[str]] = {}
    for path, props in nodes.items():
        for ph, in cells(props.get("memory-region"), 1):
            out.setdefault(ph, []).append(path.rsplit("/", 1)[-1])
    return out


def _row(base: str, size: int, desc: str) -> str:
    return f"{base:>12}  {size:#011x} {size / 2**20:9.2f} MiB  {desc}".rstrip()
