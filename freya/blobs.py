# SPDX-License-Identifier: MIT
"""Vendor blob closure: every vendor/odm file an ELF pulls in through DT_NEEDED or dlopen."""
from __future__ import annotations

import bisect
import fnmatch
import glob
import os
import re
from dataclasses import dataclass, field

from . import data, info, native

VENDOR, SYSTEM, PROPS, HW_KEYS, HW_LOADER, ALWAYS = data.load(
    "blobs", "vendor partitions", "system partitions", "vendor prop files",
    "hw_get_module props", "hw_get_module loader", "always loaded")


@dataclass
class Closure:
    blobs: list[str] = field(default_factory=list)          # dump-relative, vendor/odm
    system: set[str] = field(default_factory=set)            # provided by system (LL-NDK, VNDK)
    missing: dict[str, str] = field(default_factory=dict)    # soname -> first user
    dlopen: set[str] = field(default_factory=set)
    named: set[str] = field(default_factory=set)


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
        self.edges: dict[str, Edges] = {}
        self.by_name: dict[str, list[str]] = {}
        for path in vendor_files(dump):
            self.by_name.setdefault(path.rsplit("/", 1)[-1], []).append(path)
        self.names = sorted((n, p) for n, ps in self.by_name.items() for p in ps)
        self.copies = {32: {}, 64: {}}
        for path in _libs(dump, VENDOR):
            self.vendor[_bits(path)].setdefault(path.rsplit("/", 1)[-1], path)
            self.copies[_bits(path)].setdefault(path.rsplit("/", 1)[-1], []).append(path)
        for path in _libs(dump, SYSTEM):
            self.system[_bits(path)].add(path.rsplit("/", 1)[-1])
        for p in PROPS:
            if os.path.isfile(os.path.join(dump, p)):
                self.props.update(info.props(os.path.join(dump, p)))
        self.hw = {bits: [(n, p, hw_ident(n, self.props)) for n, p in libs.items() if "/hw/" in p]
                   for bits, libs in self.vendor.items()}
        self.prefixed = {bits: {} for bits in self.vendor}
        for bits, libs in self.vendor.items():
            for n, p in libs.items():
                for i in range(8, len(n)):
                    if n[i] == "_":
                        self.prefixed[bits].setdefault(n[:i], []).append(p)


_SPEC = re.compile(r"%[-+ #0-9.]*[a-z]")


def _printf_glob(name: str) -> str | None:
    """glob for a printf pattern like %s_mipi_raw_tuning.so, None when fewer than
    8 chars of it are literal, %s.so would match every lib."""
    return _SPEC.sub("*", name) if len(_SPEC.sub("", name)) >= 8 else None


def _sonames(buf: bytes) -> set[str]:
    """basename of every NUL terminated string ending in .so"""
    out, i = set(), buf.find(b".so\0")
    while i >= 0:
        s = buf[buf.rfind(b"\0", 0, i) + 1:i + 3]
        out.add(s.rsplit(b"/", 1)[-1].decode("ascii", "replace"))
        i = buf.find(b".so\0", i + 4)
    return out


def _rodata_parts(buf: bytes) -> set[str]:
    """path parts, 8 chars or more, of the strings in .rodata."""
    rodata = native.elf_section(buf, ".rodata") or b""
    return {p for off, n in native.strings(rodata, 8)
            for p in rodata[off:off + n].decode().split("/") if len(p) >= 8}


def _by_name(idx: Index, parts: set[str]) -> list[str]:
    """vendor files a string names by their file name, when only one file has it,
    or by a prefix ending in _ or -, like ecc_list_ for ecc_list_OP01.xml."""
    out = []
    for s in sorted(parts):
        if s[-1] in "_-":
            i = bisect.bisect_left(idx.names, (s,))
            while i < len(idx.names) and idx.names[i][0].startswith(s):
                out.append(idx.names[i][1])
                i += 1
        elif len(idx.by_name.get(s, ())) == 1:
            out += idx.by_name[s]
    return out


def dlopened(idx: Index, rel: str, bits: int, libs: list[str], buf: bytes, parts: set[str]) -> list[str]:
    """vendor libs @rel loads by name: a .so string, a printf pattern, a string the
    lib name starts with up to an underscore (sensor names, also as a path part),
    a HIDL passthrough impl,
    or hw_get_module."""
    vendor = idx.vendor[bits]
    names = _sonames(buf)
    out = [vendor[n] for n in sorted(names) if n in vendor and n not in libs]
    for pat in filter(None, (_printf_glob(n) for n in sorted(names) if "%" in n)):
        out += [p for n, p in sorted(vendor.items()) if fnmatch.fnmatchcase(n, pat)]
    for part in sorted(parts):
        out += idx.prefixed[bits].get(part, [])
    stem = rel.rsplit("/", 1)[-1][:-3]
    if "@" in stem:
        out += [p for n, p, _ in idx.hw[bits] if n.startswith(stem + "-impl")]
    if set(HW_LOADER) & set(libs):
        out += [p for _, p, ident in idx.hw[bits]
                if ident and all(b"\0%s\0" % x.encode() in buf for x in ident.split("."))]
    return out


def _libs(dump: str, parts: tuple[str, ...]) -> list[str]:
    """dump-relative path of every .so under a lib or lib64 dir of @parts, shallowest first."""
    out = []
    for part in parts:
        for d, _, files in os.walk(os.path.join(dump, part)):
            rel = os.path.relpath(d, dump).replace(os.sep, "/")
            if {"lib", "lib64"} & set(rel.split("/")):
                out += [f"{rel}/{f}" for f in files if f.endswith(".so")]
    return sorted(out, key=lambda p: p.count("/"))


def _bits(path: str) -> int:
    return 64 if "lib64" in path.split("/") else 32


def vendor_files(dump: str) -> list[str]:
    """dump-relative path of every file under the vendor partitions."""
    out = []
    for part in VENDOR:
        for d, _, files in os.walk(os.path.join(dump, part)):
            out += [os.path.relpath(os.path.join(d, f), dump).replace(os.sep, "/") for f in files]
    return sorted(out)


def listed(path: str) -> set[str]:
    """dump paths in a proprietary-files.txt, without '-', ':dest', ';FLAGS' or '|sha1'."""
    out = set()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.add(line.lstrip("-").split("|")[0].split(";")[0].split(":")[0])
    return out


def link_target(dump: str, rel: str) -> str | None:
    """dump path a symlink points at. a dump cloned without symlink support keeps
    each one as a small text file holding the target, both kinds are followed."""
    path = os.path.join(dump, rel)
    if os.path.islink(path):
        dest = os.readlink(path)
    elif os.path.isfile(path) and os.path.getsize(path) < 256:
        with open(path, "rb") as fh:
            raw = fh.read().strip()
        if not raw or not all(0x21 <= c <= 0x7e for c in raw):
            return None
        dest = raw.decode("ascii")
    else:
        return None
    base = dump if dest.startswith("/") else os.path.dirname(path)
    target = os.path.normpath(os.path.join(base, dest.lstrip("/")))
    if not os.path.isfile(target) or not target.startswith(os.path.normpath(dump)):
        return None
    return os.path.relpath(target, dump).replace(os.sep, "/")


_PATHS = [re.compile(rb"/" + re.escape(p.encode()) + rb"(?:/[\w.@+%-]+)+") for p in VENDOR]


def _path_strings(buf: bytes):
    """/vendor/... and /system/vendor/... strings, not the tail of a longer
    path such as /data/vendor/..."""
    for rx in _PATHS:
        for m in rx.finditer(buf):
            start = m.start()
            if buf[start - 7:start] == b"/system":
                start -= 7
            before = buf[start - 1:start] if start else b""
            if before and (before.isalnum() or before in b"_./-"):
                continue
            yield m.group()[1:].decode()


def referenced(dump: str, buf: bytes) -> list[str]:
    """dump files named by /vendor or /odm path strings in @buf. a printf pattern
    matches by glob, a directory without subdirectories gives every file in it."""
    out = []
    for rel in dict.fromkeys(_path_strings(buf)):
        hits = [h for h in sorted(_expand(dump, rel)) if os.path.isfile(h)]
        out += [os.path.relpath(h, dump).replace(os.sep, "/") for h in hits]
    return out


def _expand(dump: str, rel: str) -> list[str]:
    """files one path string stands for: a printf pattern, a file, or a leaf dir."""
    path = os.path.join(dump, rel.rstrip("/"))
    if "%" in rel:
        pattern = _printf_glob(os.path.basename(rel))
        if not pattern:
            return []
        return glob.glob(os.path.join(dump, _SPEC.sub("*", os.path.dirname(rel)), pattern))
    if os.path.isfile(path):
        return [path]
    if os.path.isdir(path) and not any(e.is_dir() for e in os.scandir(path)):
        return [e.path for e in os.scandir(path)]
    return []


@dataclass
class Edges:
    """what one file leads to, read once per Index."""
    link: str | None = None
    bits: int = 64
    needed: list[str] = field(default_factory=list)
    dlopen: list[str] = field(default_factory=list)
    named: list[str] = field(default_factory=list)


def _edges(idx: Index, rel: str) -> Edges:
    if rel in idx.edges:
        return idx.edges[rel]
    link = link_target(idx.dump, rel)
    if link:
        idx.edges[rel] = Edges(link=link)
        return idx.edges[rel]
    is64, libs, buf = needed(os.path.join(idx.dump, rel))
    e = Edges(bits=64 if is64 else 32, needed=libs)
    parts = _rodata_parts(buf)
    e.dlopen = dlopened(idx, rel, e.bits, libs, buf, parts)
    name = rel.rsplit("/", 1)[-1]
    twin = rel.replace("/lib64/", "/lib/", 1)
    if e.bits == 64 and idx.vendor[32].get(name) == twin:
        e.dlopen.append(twin)
    e.dlopen += [p for p in idx.copies[e.bits].get(name, []) if p != rel]
    if buf[:4] == b"\x7fELF" or len(buf) < 1 << 20:
        e.named = referenced(idx.dump, buf)
    e.named += _by_name(idx, parts)
    idx.edges[rel] = e
    return e


def closure(dump: str, roots: list[str], index: Index | None = None,
            skip: set[str] = frozenset()) -> Closure:
    """files @roots pull in, @skip files are not entered (another group lists them)."""
    idx = index or Index(dump)
    out = Closure()
    todo = list(dict.fromkeys(roots))
    seen = set(todo) | set(skip)

    def visit(dep: str, why: set[str] | None = None) -> None:
        if dep not in seen:
            seen.add(dep)
            todo.append(dep)
            if why is not None:
                why.add(dep)

    while todo:
        rel = todo.pop(0)
        out.blobs.append(rel)
        e = _edges(idx, rel)
        if e.link:
            visit(e.link)
            continue
        for lib in e.needed:
            if lib in idx.vendor[e.bits]:
                visit(idx.vendor[e.bits][lib])
            elif lib in idx.system[e.bits]:
                out.system.add(lib)
            else:
                out.missing.setdefault(lib, rel)
        for dep in e.dlopen:
            visit(dep, out.dlopen)
        for dep in e.named:
            visit(dep, out.named)
    return out


def sections(dump: str, groups: list[tuple[str, list[str], list[str]]]):
    """groups of (title, ELF roots, extra files) -> ([(title, files)], shared, Closure).
    a lib pulled in by more than one group moves to shared, every file is listed once."""
    idx = Index(dump)
    total = Closure()
    per = []
    owned = {f for _, roots, extra in groups for f in roots + extra}
    for title, roots, extra in groups:
        c = closure(dump, roots + extra, idx, owned - set(roots + extra))
        total.system |= c.system
        for lib, user in c.missing.items():
            total.missing.setdefault(lib, user)
        total.dlopen |= c.dlopen
        total.named |= c.named
        per.append((title, set(roots), [f for f in c.blobs if f not in extra] + extra))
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
