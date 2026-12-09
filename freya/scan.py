# SPDX-License-Identifier: MIT
"""
Walk a firmware dump, map what is encrypted and what can decrypt it.

Two passes over the tree.

  1. classify every regular file through ident, flag encrypted candidates
  2. flag ELFs that statically link a crypto provider, those libraries
     hold or derive the keys, hunt.analyze() digs into them next

Output is a list of records. The CLI renders them as a table or JSON.
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict

from . import data, ident

_SNIFF = 1 << 16
_dirs, _ext = data.load("scan", "skip dirs", "skip extensions")
_SKIP_DIRS, _SKIP_EXT = set(_dirs), set(_ext)


@dataclass
class Record:
    path: str
    label: str
    size: int
    entropy: float
    encrypted: bool
    note: str = ""


def _sniff(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(_SNIFF)


def scan(root: str, min_size: int = 64) -> list[Record]:
    todo: list[tuple[str, str, int]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            ext = os.path.splitext(name)[1].lower()
            full = os.path.join(dirpath, name)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size < min_size:
                continue
            rel = os.path.relpath(full, root).replace("\\", "/")
            if ext in _SKIP_EXT and not (name.endswith("_encry.mnn") or ext == ".xenc"):
                continue
            todo.append((full, rel, size))
    with ThreadPoolExecutor() as pool:     # header reads release the GIL
        records = pool.map(_record, todo)
        return [r for r in records if r]


def _record(item: tuple[str, str, int]) -> Record | None:
    full, rel, size = item
    try:
        head = _sniff(full)
    except OSError:
        return None
    info = ident.classify(head, rel)
    return Record(rel, info.label, size, round(info.entropy, 3),
                  info.likely_encrypted or info.label.startswith("transsion"), info.note)


def crypto_libs(records: list[Record]) -> list[Record]:
    return [r for r in records if r.label == "elf"]


def encrypted(records: list[Record]) -> list[Record]:
    return [r for r in records if r.encrypted]


def to_dicts(records: list[Record]) -> list[dict]:
    return [asdict(r) for r in records]
