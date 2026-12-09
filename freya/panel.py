# SPDX-License-Identifier: MIT
"""Linear trace of DSI writes, GPIO, panel I2C and delays in a panel .ko function."""
from __future__ import annotations

from dataclasses import dataclass

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

from . import data

UDELAY_MULT = 0x10c7    # __const_udelay(n * 0x10c7) == udelay(n)
DSI = dict(data.table("panel", "dsi writes", 2))
SHOW = set(*data.load("panel", "shown calls"))
# these read their first operand, so its tracked value survives
KEEP = {"str", "stp", "strb", "strh", "stur", "cmp", "cmn", "tst", "tbz", "tbnz",
        "cbz", "cbnz", "b", "ret", "nop"}
RELOC = {275: "page", 277: "lo12", 282: "call", 283: "call"}


@dataclass
class Step:
    offset: int
    text: str

    def __str__(self) -> str:
        return f"{self.offset:#06x}  {self.text}"


class Ko:
    def __init__(self, path: str):
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        self._fh = open(path, "rb")
        self.elf = ELFFile(self._fh)
        self.symtab = self.elf.get_section_by_name(".symtab")
        self.rela: dict[int, dict[int, tuple[str, str, int]]] = {}
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection) or not sec.is_RELA():
                continue
            table = self.rela.setdefault(sec["sh_info"], {})
            for r in sec.iter_relocations():
                kind = RELOC.get(r["r_info_type"])
                if not kind:
                    continue
                sym = self.symtab.get_symbol(r["r_info_sym"])
                if sym.name:
                    table[r["r_offset"]] = (kind, sym.name, r["r_addend"])
                else:
                    sec_name = self.elf.get_section(sym["st_shndx"]).name
                    table[r["r_offset"]] = (kind, sec_name, r["r_addend"] + sym["st_value"])

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._fh.close()

    def functions(self):
        for s in self.symtab.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
                yield s

    def read(self, target: str, add: int, n: int) -> bytes:
        sec = self.elf.get_section_by_name(target)
        if sec is None:
            sym = next((s for s in self.symtab.iter_symbols()
                        if s.name == target and isinstance(s["st_shndx"], int)), None)
            if sym is None:
                return b""
            sec, add = self.elf.get_section(sym["st_shndx"]), add + sym["st_value"]
        if sec["sh_type"] == "SHT_NOBITS":
            return b""
        return sec.data()[add:add + n]

    def cstr(self, target: str, add: int) -> str:
        return self.read(target, add, 64).split(b"\0")[0].decode("ascii", "replace")


def _x(reg: str) -> str:
    return "x" + reg[1:] if reg[:1] in "wx" and reg[1:].isdigit() else reg


def functions(path: str) -> list[tuple[str, int, int]]:
    """(name, DSI writes, all steps) for every function that does panel work."""
    out = []
    with Ko(path) as ko:
        for sym in ko.functions():
            steps = _trace(ko, sym)
            if steps:
                dsi = sum(s.text[:3] in ("dcs", "gen") for s in steps)
                out.append((sym.name, dsi, len(steps)))
    return sorted(out)


def trace(path: str, func: str) -> list[Step]:
    with Ko(path) as ko:
        sym = next((s for s in ko.functions() if s.name == func), None)
        if sym is None:
            raise KeyError(f"{func}: not a function defined in {path}")
        return _trace(ko, sym)


def _trace(ko: Ko, sym) -> list[Step]:
    shndx, start = sym["st_shndx"], sym["st_value"]
    code = ko.elf.get_section(shndx).data()[start:start + sym["st_size"]]
    rel = ko.rela.get(shndx, {})
    reg: dict[str, tuple] = {}   # xN -> ("imm", v) or ("ptr", target, addend)
    out: list[Step] = []

    for ins in Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code, start):
        ops = [o.strip() for o in ins.op_str.split(",")] if ins.op_str else []
        dst = _x(ops[0]) if ops else None
        r = rel.get(ins.address)

        if r and r[0] == "call":
            _record(out, ins.address - start, _call(ko, r[1], reg), r[1])
            for x in ("x0", "x1", "x2", "x3"):
                reg.pop(x, None)
        elif r:
            reg[dst] = ("ptr", r[1], r[2])
        elif ins.mnemonic == "mov" and len(ops) == 2:
            src = ops[1]
            if src.startswith("#"):
                reg[dst] = ("imm", int(src[1:], 0))
            elif src in ("wzr", "xzr"):
                reg[dst] = ("imm", 0)
            elif _x(src) in reg:
                reg[dst] = reg[_x(src)]
            else:
                reg.pop(dst, None)
        elif ins.mnemonic == "movk" and reg.get(dst, ("",))[0] == "imm":
            shift = int(ops[2].split("#")[1], 0) if len(ops) > 2 else 0
            reg[dst] = ("imm", reg[dst][1] | (int(ops[1][1:], 0) << shift))
        elif ins.mnemonic == "add" and len(ops) == 3 and ops[2].startswith("#") \
                and reg.get(_x(ops[1]), ("",))[0] == "ptr":
            _, target, add = reg[_x(ops[1])]
            reg[dst] = ("ptr", target, add + int(ops[2][1:], 0))
        elif dst and ins.mnemonic not in KEEP:
            reg.pop(dst, None)
    return out


def _record(out: list[Step], offset: int, text: str, callee: str) -> None:
    prev = out[-1].text if out else ""
    if callee in DSI and "?" in text and prev[:3] in ("dcs", "gen"):
        # other arm of the cmd > 0xaf split: args were set once, before the first bl
        out.append(Step(offset, f"{DSI[callee]} (other arm of the write above)"))
    elif text.startswith("udelay") and prev.split(" x")[0] == text:
        count = int(prev.split(" x")[1]) + 1 if " x" in prev else 2
        out[-1].text = f"{text} x{count}"
    elif text:
        out.append(Step(offset, text))


def _arg(ko: Ko, v) -> str:
    if v and v[0] == "imm":
        return str(v[1])
    if v and v[0] == "ptr":
        return repr(ko.cstr(v[1], v[2]))
    return "?"


def _call(ko: Ko, callee: str, reg: dict) -> str:
    if callee in DSI:
        p, n = reg.get("x1"), reg.get("x2")
        if p and n and p[0] == "ptr" and n[0] == "imm":
            return f"{DSI[callee]} {ko.read(p[1], p[2], n[1]).hex(' ')}"
        return f"{DSI[callee]} ?"
    if callee == "__const_udelay":
        v = reg.get("x0")
        return f"udelay {v[1] // UDELAY_MULT}" if v and v[0] == "imm" else "udelay ?"
    if callee in SHOW:
        return f"{callee}({', '.join(_arg(ko, reg.get(x)) for x in ('x0', 'x1', 'x2'))})"
    return ""
