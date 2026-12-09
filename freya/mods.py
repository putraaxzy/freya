# SPDX-License-Identifier: MIT
"""Kernel module inventory from .modinfo: DT compatibles, deps, firmware, vermagic."""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import native


@dataclass
class Module:
    name: str
    path: str
    compats: list[str] = field(default_factory=list)
    depends: list[str] = field(default_factory=list)
    firmware: list[str] = field(default_factory=list)
    fw_files: list[str] = field(default_factory=list)
    vermagic: str = ""
    description: str = ""


def modinfo(path: str) -> Module:
    with open(path, "rb") as fh:
        raw = native.elf_section(fh.read(), ".modinfo") or b""
    return parse(raw, Module(os.path.basename(path)[:-3], path))


def parse(raw: bytes, mod: Module) -> Module:
    for item in raw.split(b"\0"):
        key, _, val = item.decode("ascii", "replace").partition("=")
        if key == "alias" and val.startswith("of:N*T*C"):
            # of:N*T*C<compat> and of:N*T*C<compat>C*, keep the bare compat once
            compat = val[len("of:N*T*C"):].removesuffix("C*")
            if compat not in mod.compats:
                mod.compats.append(compat)
        elif key == "depends" and val:
            mod.depends = val.split(",")
        elif key == "firmware":
            mod.firmware.append(val)
        elif key == "vermagic":
            mod.vermagic = val
        elif key == "description" and not mod.description:
            mod.description = val
        elif key == "name":
            mod.name = val
    return mod


def scan(root: str) -> list[Module]:
    paths = [os.path.join(d, f) for d, _, files in os.walk(root) for f in files if f.endswith(".ko")]
    with ThreadPoolExecutor() as pool:     # file reads release the GIL
        return sorted(pool.map(modinfo, paths), key=lambda m: m.name)


def firmware_files(root: str) -> dict[str, str]:
    """basename -> root-relative path of every file under a dir named firmware."""
    out: dict[str, str] = {}
    for d, _, files in os.walk(root):
        rel = os.path.relpath(d, root).replace(os.sep, "/")
        if "firmware" in rel.split("/"):
            for f in files:
                out.setdefault(f, f"{rel}/{f}")
    return out


def fw_named(path: str, fw: dict[str, str]) -> list[str]:
    """paths of the firmware files a .ko names in code, MODULE_FIRMWARE() or not."""
    with open(path, "rb") as fh:
        buf = fh.read()
    hits = set()
    for off, n in native.strings(buf, 6):
        s = buf[off:off + n].decode("ascii").rsplit("/", 1)[-1]
        if s in fw:
            hits.add(s)
        elif len(s) >= 8 and s[-1] in "_-":
            hits.update(f for f in fw if f.startswith(s))
    return sorted(fw[f] for f in hits)


def by_compat(mods: list[Module]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for m in mods:
        for c in m.compats:
            names = out.setdefault(c, [])
            if m.name not in names:     # vendor_boot and vendor_dlkm can ship the same .ko
                names.append(m.name)
    return out
