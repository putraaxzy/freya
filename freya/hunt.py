# SPDX-License-Identifier: MIT
"""
Static crypto analysis of aarch64 ELFs, Transsion vendor .so files.

analyze() walks .text for EVP cipher-init calls and classifies the key
source as static, runtime, or indirect. see README for the ABI diagram
and the itel RS4 result.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

from . import data, native

_INIT, = data.load("hunt", "cipher init")
_CIPHERS = {name: (int(bits), mode) for name, bits, mode in data.table("hunt", "ciphers", 3)}

_BL_OPC = 0b100101  # top 6 bits of an aarch64 BL opcode


@dataclass
class CipherSite:
    vaddr: int
    cipher: str = "?"
    mode: str = "?"
    bits: int = 0
    key_src: str = "indirect"   # static | runtime | indirect
    key: bytes = b""
    iv: bytes = b""
    leads: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        head = f"{self.vaddr:#x}  {self.cipher}/{self.mode}  key={self.key_src}"
        if self.key:
            head += f" {self.key.hex()}"
        if self.iv:
            head += f" iv={self.iv.hex()}"
        return head


class Elf:
    """Just enough ELF to map addresses and read symbols or segments."""

    def __init__(self, path: str):
        from elftools.elf.elffile import ELFFile
        self._fh = open(path, "rb")
        self._elf = ELFFile(self._fh)
        self.arch = self._elf.get_machine_arch()
        self._loads = [
            (s["p_vaddr"], s["p_filesz"], s["p_offset"])
            for s in self._elf.iter_segments() if s["p_type"] == "PT_LOAD"
        ]

    def __enter__(self): return self
    def __exit__(self, *_): self._fh.close()
    def close(self): self._fh.close()

    def read(self, vaddr: int, size: int) -> bytes:
        for base, flen, off in self._loads:
            if base <= vaddr < base + flen:
                self._fh.seek(off + vaddr - base)
                return self._fh.read(min(size, base + flen - vaddr))
        return b""

    def defined_symbols(self) -> dict[str, int]:
        """name -> vaddr for every defined symbol. keyed by name on purpose
        so aliases sharing one address do not collide and overwrite."""
        out: dict[str, int] = {}
        for sec_name in (".symtab", ".dynsym"):
            sec = self._elf.get_section_by_name(sec_name)
            if not sec:
                continue
            for sym in sec.iter_symbols():
                if sym.name and sym["st_value"] and sym["st_shndx"] != "SHN_UNDEF":
                    out.setdefault(sym.name, sym["st_value"])
        return out

    def text(self) -> tuple[int, bytes]:
        sec = self._elf.get_section_by_name(".text")
        return (sec["sh_addr"], sec.data()) if sec else (0, b"")


def _bl_target(word: int, addr: int) -> int | None:
    if (word >> 26) != _BL_OPC:
        return None
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return addr + (imm << 2)


def analyze(path: str) -> list[CipherSite]:
    with Elf(path) as elf:
        if elf.arch not in ("AArch64", "ARM64", "arm64"):
            return []
        syms = elf.defined_symbols()
        init_addrs = {syms[n] for n in _INIT if n in syms}
        cipher_addrs = {syms[n]: n for n in _CIPHERS if n in syms}
        if not init_addrs:
            return []

        base, code = elf.text()
        md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        md.detail = False
        sites: list[CipherSite] = []

        for i in range(0, len(code) - 3, 4):
            addr = base + i
            tgt = _bl_target(int.from_bytes(code[i:i + 4], "little"), addr)
            if tgt not in init_addrs:
                continue
            sites.append(_resolve(elf, md, base, code, addr, cipher_addrs))
        return sites


# how far back to trace register setup for one call site, in instructions
_WINDOW = 36


def _resolve(elf, md, base, code, call_va, cipher_addrs) -> CipherSite:
    site = CipherSite(call_va)
    start = max(call_va - 4 * _WINDOW, base)
    window = list(md.disasm(code[start - base:call_va - base + 4], start))

    adrp: dict[str, int] = {}     # reg -> page base
    ptr: dict[str, int] = {}      # reg -> resolved address (adrp+add)
    for ins in window:
        ops = [o.strip() for o in ins.op_str.split(",")]
        m = ins.mnemonic

        if m == "adrp" and len(ops) == 2:
            adrp[ops[0]] = _imm(ops[1])
        elif m == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[1] in adrp:
            ptr[ops[0]] = adrp[ops[1]] + _imm(ops[2])
            lead = elf.read(ptr[ops[0]], 48).split(b"\x00")[0]
            if lead and _printable(lead):
                site.leads.append(lead.decode("ascii", "replace"))
        elif m == "bl":
            t = _bl_target(int.from_bytes(code[ins.address - base:ins.address - base + 4],
                                          "little"), ins.address)
            if t in cipher_addrs:              # cipher is the return value of this call
                site.cipher = cipher_addrs[t]
                site.bits, site.mode = _CIPHERS[site.cipher]
        # x3 holds key, x4 holds iv at the call per the EVP_CipherInit_ex ABI
        elif m in ("mov", "add") and ops and ops[0] in ("x3", "x4"):
            reg = ops[0]
            if m == "add" and ops[1] == "sp":
                site.key_src = "runtime"       # key or iv gets built on the stack
            elif m == "mov" and len(ops) == 2 and ops[1] == "xzr":
                ptr.pop(reg, None)             # explicit NULL means keep whatever came before

    key_va, iv_va = ptr.get("x3"), ptr.get("x4")
    if key_va is not None and site.bits:
        site.key = elf.read(key_va, site.bits // 8)
        site.key_src = "static" if site.key else site.key_src
    if iv_va is not None:
        site.iv = elf.read(iv_va, 16)
    site.leads = list(dict.fromkeys(site.leads))   # dedupe, keep first-seen order
    return site


def _imm(tok: str) -> int:
    return int(tok.replace("#", ""), 0)


def _printable(b: bytes) -> bool:
    return all(0x20 <= c <= 0x7E for c in b) and len(b) >= 3


def strings(path: str, pattern: str = "", min_len: int = 6) -> list[tuple[int, str]]:
    """ASCII strings in a file, optionally filtered by a substring."""
    with open(path, "rb") as fh:
        data = fh.read()
    needle = pattern.lower().encode()
    hits = ((off, data[off:off + n]) for off, n in native.strings(data, min_len))
    return [(off, s.decode("ascii")) for off, s in hits if not needle or needle in s.lower()]
