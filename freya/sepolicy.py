# SPDX-License-Identifier: MIT
"""Label blobs with the vendor file_contexts, as libselinux does."""
from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass

from . import blobs

_META = re.compile(r"\\.|[.^$?*+|\[({]")


@dataclass
class Spec:
    text: str
    regex: re.Pattern
    context: str


def contexts(dump: str) -> tuple[list[str], list[str]]:
    """(vendor and odm file_contexts, platform ones) wherever the dump keeps them."""
    device, platform = [], []
    for path in sorted(glob.glob(os.path.join(dump, "**", "*_file_contexts"), recursive=True)):
        owner = os.path.basename(path)[:-len("_file_contexts")]
        (device if owner in blobs.VENDOR else platform).append(path)
    return device, platform


def read(paths: list[str]) -> list[Spec]:
    """specs in match order, regex ones first, exact paths last, the last match wins."""
    regex, exact, seen = [], [], set()
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                words = line.split()
                if len(words) < 2 or words[0].startswith("#") or words[0] in seen:
                    continue
                try:
                    spec = Spec(words[0], re.compile(words[0]), words[-1])
                except re.error:
                    continue
                seen.add(words[0])
                (regex if _has_meta(words[0]) else exact).append(spec)
    return regex + exact


def label(table: list[Spec], path: str) -> Spec | None:
    return next((s for s in reversed(table) if s.regex.fullmatch(path)), None)


def lines(dump: str, files: list[str]) -> list[str]:
    """the vendor file_contexts lines @files need, less those the platform policy has."""
    device, platform = contexts(dump)
    table = read(device)
    known = {s.text for s in read(platform)}
    used = {}
    for f in files:
        spec = label(table, "/" + f)
        if spec and spec.text not in known:
            used[spec.text] = spec.context
    width = min(max(map(len, used), default=0), 72)
    return [f"{text:<{width}} {ctx}" for text, ctx in sorted(used.items())]


def _has_meta(spec: str) -> bool:
    return any(not m.group().startswith("\\") for m in _META.finditer(spec))
