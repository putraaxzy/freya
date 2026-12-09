# SPDX-License-Identifier: MIT
"""fstab of a dump -> the partition part of a BoardConfig.mk."""
from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field

from . import data, info

AOSP, SUFFIX_PROPS = data.load("fstab", "aosp partitions", "fstab suffix props")
SIZE_VARS = dict(data.table("fstab", "image size vars", 2))


@dataclass
class Entry:
    source: str
    mount: str
    fs: str
    flags: dict[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.source.rsplit("/", 1)[-1]


def find(dump: str) -> str | None:
    """the fstab init reads, fstab.<suffix prop>, anywhere in the dump."""
    parts = info.partitions(dump)
    props = {**parts.get("vendor", {}), **parts.get("odm", {})}
    suffixes = [props[p] for p in SUFFIX_PROPS if p in props]
    paths = _files(dump, "fstab.*")
    for suffix in suffixes:
        for path in paths:
            if path.endswith("fstab." + suffix):
                return path
    return paths[0] if paths else None


def parse(path: str) -> list[Entry]:
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            words = line.split()
            if len(words) < 5 or words[0].startswith("#"):
                continue
            flags = dict((f.split("=", 1) + [""])[:2] for f in words[4].split(","))
            out.append(Entry(words[0], words[1], words[2], flags))
    return out


def board(entries: list[Entry], images: dict[str, int]) -> list[str]:
    logical = list(dict.fromkeys(e.name for e in entries if "logical" in e.flags and e.name in AOSP))
    fs = {}
    for e in entries:
        fs.setdefault(e.name, e.fs)
    out = []
    if any("slotselect" in e.flags for e in entries):
        out.append("AB_OTA_UPDATER := true")
    if logical:
        out.append("BOARD_SUPER_PARTITION_GROUPS := main")
        out.append("BOARD_MAIN_PARTITION_LIST := " + " ".join(logical))
    for name in logical:
        if name != "system":
            out.append(f"TARGET_COPY_OUT_{name.upper()} := {name}")
        out.append(f"BOARD_{name.upper()}IMAGE_FILE_SYSTEM_TYPE := {fs[name]}")
    if any(e.mount == "/metadata" for e in entries):
        out.append("BOARD_USES_METADATA_PARTITION := true")
    for userdata_fs in dict.fromkeys(e.fs for e in entries if e.mount == "/data"):
        out.append(f"TARGET_USERIMAGES_USE_{userdata_fs.upper()} := true")
    for name, size in images.items():
        out.append(f"{SIZE_VARS[name]} := {size}")
    return out


def image_sizes(dump: str) -> dict[str, int]:
    out = {}
    for path in _files(dump, "*.img"):
        name = os.path.basename(path)[:-4]
        if name in SIZE_VARS:
            out.setdefault(name, os.path.getsize(path))
    return out


def _files(dump: str, pattern: str) -> list[str]:
    """@pattern anywhere in the dump, shallow paths first."""
    paths = glob.glob(os.path.join(dump, "**", pattern), recursive=True)
    return sorted(paths, key=lambda p: (p.count(os.sep), p))
