# SPDX-License-Identifier: MIT
"""Vendor HAL inventory: VINTF manifests plus the init services that serve them."""
from __future__ import annotations

import glob
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import data

MANIFESTS, RC_DIRS = data.load("hals", "vintf manifests", "init rc dirs")


@dataclass
class Hal:
    fmt: str        # hidl | aidl | native
    name: str
    versions: list[str]
    instances: list[str]   # IFoo/default
    source: str

    def __str__(self) -> str:
        ver = ",".join(self.versions)
        sep = "@" if self.fmt == "hidl" else " v" if ver else ""
        return f"{self.fmt:<5} {self.name}{sep}{ver}  {' '.join(self.instances)}"


@dataclass
class Service:
    name: str
    binary: str
    interfaces: list[str] = field(default_factory=list)   # pkg@ver::IFoo/instance
    source: str = ""


def manifests(dump: str) -> list[Hal]:
    out = []
    for pattern in MANIFESTS:
        for path in sorted(glob.glob(os.path.join(dump, pattern))):
            rel = os.path.relpath(path, dump).replace(os.sep, "/")
            try:
                root = ET.parse(path).getroot()
            except ET.ParseError:
                continue
            for hal in root.iter("hal"):
                inst = [f"{i.findtext('name')}/{n.text}" for i in hal.iter("interface")
                        for n in i.iter("instance")]
                fq = [q.text.strip() for q in hal.iter("fqname")]   # @1.2::IFoo/default
                inst += [q.split("::")[-1] for q in fq]
                versions = [v.text for v in hal.iter("version")]
                versions += [q[1:].split("::")[0] for q in fq if q.startswith("@")]
                out.append(Hal(hal.get("format", "hidl"), hal.findtext("name", "?"),
                               list(dict.fromkeys(versions)), list(dict.fromkeys(inst)), rel))
    return out


def services(dump: str) -> list[Service]:
    out = []
    for d in RC_DIRS:
        for path in sorted(glob.glob(os.path.join(dump, d, "*.rc"))):
            rel = os.path.relpath(path, dump).replace(os.sep, "/")
            current = None
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    words = line.split()
                    if not words or words[0].startswith("#"):
                        continue
                    if words[0] == "service" and len(words) >= 3:
                        current = Service(words[1], words[2], source=rel)
                        out.append(current)
                    elif words[0] in ("on", "import"):
                        current = None
                    elif words[0] == "interface" and current and len(words) >= 3:
                        aidl = words[1] == "aidl"
                        current.interfaces.append(words[2] if aidl else f"{words[1]}/{words[2]}")
    return out


def serving(hal: Hal, svcs: list[Service]) -> tuple[list[Service], bool]:
    """(services, exact). exact: an rc interface line or a fragment/rc file
    pair names the HAL. otherwise a guess from the binary name."""
    hits = [s for s in svcs if any(_package(i) == hal.name for i in s.interfaces)]
    stem = ""
    if not hits and not hal.source.endswith("/manifest.xml"):
        stem = os.path.splitext(os.path.basename(hal.source))[0]
        hits = [s for s in svcs if os.path.splitext(os.path.basename(s.source))[0] == stem]
    if hits:
        return hits, True
    names = [hal.name + "@", hal.name + ".service", hal.name + "-service"]
    if stem:
        names.append(stem + ".")    # fragment foo.xml, binary foo.mediatek
    guess = [s for s in svcs if os.path.basename(s.binary).startswith(tuple(names))]
    return guess, False


def _package(iface: str) -> str:
    """android.hardware.boot@1.0::IBootControl/default or android.hardware.drm.IDrmFactory/clearkey
    -> the HAL package name."""
    name = iface.split("/")[0]
    return name.split("@")[0] if "@" in name else name.rpartition(".")[0]
