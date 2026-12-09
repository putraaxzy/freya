# SPDX-License-Identifier: MIT
"""Names and paths freya looks for, kept as text in data/<module>.txt at the repo root."""
from __future__ import annotations

import os

_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def load(name: str, *sections: str) -> tuple[tuple[str, ...], ...]:
    """rows of each of @sections in data/@name.txt, in the order asked."""
    path = os.path.join(_DIR, name + ".txt")
    found: dict[str, list[str]] = {}
    key = None
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if line.startswith("# "):
                key = line[2:]
                found[key] = []
            elif line and key is None:
                raise ValueError(f"{path} line {n} comes before any '# section' header")
            elif line:
                found[key].append(line)
    for s in sections:
        if s not in found:
            raise ValueError(f"{path} has no '# {s}' section")
    return tuple(tuple(found[s]) for s in sections)


def table(name: str, section: str, columns: int) -> list[tuple[str, ...]]:
    """rows of @section split on spaces, each with exactly @columns fields."""
    rows, = load(name, section)
    out = []
    for row in rows:
        fields = tuple(row.split())
        if len(fields) != columns:
            raise ValueError(f"data/{name}.txt '# {section}' row '{row}' needs {columns} columns")
        out.append(fields)
    return out
