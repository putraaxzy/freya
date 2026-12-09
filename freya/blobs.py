# SPDX-License-Identifier: MIT
"""Vendor blob closure: every vendor/odm file an ELF pulls in through DT_NEEDED or dlopen."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import info, native

VENDOR_LIBS = ("vendor/lib64", "vendor/lib64/hw", "vendor/lib64/egl", "odm/lib64",
               "vendor/lib", "vendor/lib/hw", "vendor/lib/egl", "odm/lib")
SYSTEM_LIBS = ("system/lib64", "system/lib", "system/system/lib64", "system/system/lib",
               "system_ext/lib64", "system_ext/lib")
PROPS = ("vendor/build.prop", "odm/etc/build.prop")
HW_KEYS = ("ro.hardware", "ro.product.board", "ro.board.platform", "ro.arch")


@dataclass
class Closure:
    blobs: list[str] = field(default_factory=list)          # dump-relative, vendor/odm
    system: set[str] = field(default_factory=set)            # provided by system (LL-NDK, VNDK)
    missing: dict[str, str] = field(default_factory=dict)    # soname -> first user
    dlopen: set[str] = field(default_factory=set)


def needed(path: str) -> tuple[bool, list[str], bytes]:
    """(is 64 bit, DT_NEEDED sonames, file bytes), (False, [], b"") if unreadable."""
    try:
        with open(path, "rb") as fh:
            buf = fh.read()
    except OSError:
        return False, [], b""
    return buf[4:5] == b"\x02", native.elf_needed(buf), buf


def hw_ident(name: str, props: dict[str, str]) -> str | None:
    """'audio.primary.mt6789.so' -> 'audio.primary' when mt6789 is a variant hw_get_module tries."""
    parts = name[:-3].split(".")
    for k in range(len(parts) - 1, 0, -1):
        ident, variant = ".".join(parts[:k]), ".".join(parts[k:])
        if variant == "default" or variant == props.get(f"ro.hardware.{ident}") \
                or variant in (props.get(x) for x in HW_KEYS):
            return ident
    return None


class Index:
    """soname -> dump-relative path, split by bitness, vendor before system."""

    def __init__(self, dump: str):
        self.dump = dump
        self.vendor = {32: {}, 64: {}}
        self.system = {32: set(), 64: set()}
        self.props: dict[str, str] = {}
        for d in VENDOR_LIBS:
            for name in _ls(dump, d):
                self.vendor[64 if "lib64" in d else 32].setdefault(name, f"{d}/{name}")
        for d in SYSTEM_LIBS:
            self.system[64 if "lib64" in d else 32].update(_ls(dump, d))
        for p in PROPS:
            if os.path.isfile(os.path.join(dump, p)):
                self.props.update(info.props(os.path.join(dump, p)))
        self.hw = {bits: [(n, p, hw_ident(n, self.props)) for n, p in libs.items() if "/hw/" in p]
                   for bits, libs in self.vendor.items()}


def _sonames(buf: bytes) -> set[str]:
    """basename of every NUL terminated string ending in .so"""
    out, i = set(), buf.find(b".so\0")
    while i >= 0:
        s = buf[buf.rfind(b"\0", 0, i) + 1:i + 3]
        out.add(s.rsplit(b"/", 1)[-1].decode("ascii", "replace"))
        i = buf.find(b".so\0", i + 4)
    return out


def dlopened(idx: Index, rel: str, bits: int, libs: list[str], buf: bytes) -> list[str]:
    """vendor libs @rel loads by name: a .so string, a HIDL passthrough impl, or hw_get_module."""
    vendor = idx.vendor[bits]
    out = [vendor[n] for n in sorted(_sonames(buf)) if n in vendor and n not in libs]
    stem = rel.rsplit("/", 1)[-1][:-3]
    if "@" in stem:
        out += [p for n, p, _ in idx.hw[bits] if n.startswith(stem + "-impl")]
    if "libhardware.so" in libs:
        out += [p for _, p, ident in idx.hw[bits]
                if ident and all(b"\0%s\0" % x.encode() in buf for x in ident.split("."))]
    return out


def _ls(dump: str, d: str) -> list[str]:
    full = os.path.join(dump, d)
    return [f for f in os.listdir(full) if f.endswith(".so")] if os.path.isdir(full) else []


def closure(dump: str, roots: list[str], index: Index | None = None) -> Closure:
    idx = index or Index(dump)
    out = Closure()
    todo = list(dict.fromkeys(roots))
    seen = set(todo)
    while todo:
        rel = todo.pop(0)
        out.blobs.append(rel)
        is64, libs, buf = needed(os.path.join(dump, rel))
        bits = 64 if is64 else 32
        for lib in libs:
            if lib in idx.vendor[bits]:
                dep = idx.vendor[bits][lib]
                if dep not in seen:
                    seen.add(dep)
                    todo.append(dep)
            elif lib in idx.system[bits]:
                out.system.add(lib)
            else:
                out.missing.setdefault(lib, rel)
        for dep in dlopened(idx, rel, bits, libs, buf):
            if dep not in seen:
                seen.add(dep)
                todo.append(dep)
                out.dlopen.add(dep)
    return out


def sections(dump: str, groups: list[tuple[str, list[str], list[str]]]):
    """groups of (title, ELF roots, extra files) -> ([(title, files)], shared, Closure).
    a lib pulled in by more than one group moves to shared, every file is listed once."""
    idx = Index(dump)
    total = Closure()
    per = []
    for title, roots, extra in groups:
        c = closure(dump, roots, idx)
        total.system |= c.system
        for lib, user in c.missing.items():
            total.missing.setdefault(lib, user)
        total.dlopen |= c.dlopen
        per.append((title, set(roots), c.blobs + extra))
    users = {}
    for _, _, files in per:
        for f in set(files):
            users[f] = users.get(f, 0) + 1
    roots = set().union(*(r for _, r, _ in per)) if per else set()
    shared = sorted(f for f, n in users.items() if n > 1 and f not in roots)
    seen = set(shared)
    out = []
    for title, _, files in per:
        mine = [f for f in dict.fromkeys(files) if f not in seen]
        seen.update(mine)
        if mine:
            out.append((title, mine))
    total.blobs = [f for _, fs in out for f in fs] + shared
    return out, shared, total
