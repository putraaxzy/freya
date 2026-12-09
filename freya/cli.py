# SPDX-License-Identifier: MIT
"""freya command line.

    freya scan   <dump>            map encrypted blobs + crypto libs
    freya ident  <file>...         identify a blob
    freya hunt   <elf>...          find EVP cipher sites / static keys
    freya strings <elf> [-f PAT]   filtered ASCII strings
    freya decrypt <file> ...       decrypt with a known key, or try fallbacks
    freya bringup <ikconfig> [elf] kernel config + symtab report for bringup
    freya dts    <dtb|dts>...      decompile and list compatible strings
    freya lk     <lk.img>          MTK packed images + LK panel init tables
    freya panel  <ko> [func]       DSI/GPIO/delay sequence of a panel .ko
    freya info   <dump>            device identity, one prop per row, one partition per column
    freya mods   <dir>             .ko inventory: DT compatibles, deps, firmware, vermagic
    freya hals   <dump>            vendor HALs from VINTF, and the binary serving each
    freya blobs  <dump> <elf>...   vendor blob closure, proprietary-files.txt ready
    freya blobs  <dump> --all      every served HAL, one section each
    freya ram    <dtb>...          memory, reserved-memory and their users, later files diffed
    freya mmio   <dtb>...          MMIO windows and IRQs per node, with the stock .ko
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

from . import (__version__, blobs, bringup, decrypt, dts, fstab, hals, hunt, ident, info, lk, mmio,
               mods, native, overlay, panel, ram, scan, sepolicy, verify)


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _cmd_scan(a) -> int:
    records = scan.scan(a.dump, a.min_size)
    enc = scan.encrypted(records)
    if a.json:
        print(json.dumps(scan.to_dicts(enc if a.encrypted_only else records), indent=2))
        return 0
    rows = enc if a.encrypted_only else records
    rows.sort(key=lambda r: (not r.encrypted, -r.entropy))
    for r in rows:
        flag = "ENC" if r.encrypted else "   "
        print(f"{flag} {r.entropy:5.2f} {r.size:>12} {r.label:<20} {r.path}"
              + (f"  # {r.note}" if r.note else ""))
    libs = scan.crypto_libs(records)
    print(file=sys.stderr)
    print(f"{len(enc)} encrypted candidate(s), {len(records)} file(s), "
          f"{len(libs)} ELF(s). Run `freya hunt` on the vendor libraries.",
          file=sys.stderr)
    return 0


def _cmd_ident(a) -> int:
    for path in a.files:
        info = ident.classify(_read(path)[:1 << 16], path)
        tag = "encrypted" if info.likely_encrypted else "plain"
        print(f"{path}: {info.label} ({tag}) entropy={info.entropy:.2f} "
              f"size={info.size}" + (f" :: {info.note}" if info.note else ""))
    return 0


def _cmd_hunt(a) -> int:
    for path in a.elfs:
        sites = hunt.analyze(path)
        print(f"== {path}")
        if not sites:
            print("   no EVP cipher-init sites (not aarch64, or no static BoringSSL)")
        for s in sites:
            print(f"   {s}")
            if s.leads:
                print(f"      leads: {', '.join(s.leads[:8])}")
    return 0


def _cmd_strings(a) -> int:
    for off, s in hunt.strings(a.elf, a.filter, a.min_len):
        print(f"{off:#010x}  {s}")
    return 0


def _cmd_decrypt(a) -> int:
    blob = _read(a.file)
    key = bytes.fromhex(a.key) if a.key else None
    iv = bytes.fromhex(a.iv) if a.iv else b"\x00" * 16

    res = None
    if key and a.format == "xenc":
        res = decrypt.xenc(blob, key, iv)
    elif key and a.format == "encry-mnn":
        res = decrypt.encry_mnn(blob, key, a.mode, iv)
    elif key:
        plain = decrypt.aes(blob, key, a.mode, iv)
        res = decrypt.Result(plain, f"aes-{len(key)*8}-{a.mode}", verify.sniff(plain))

    if res is None:
        results = decrypt.try_all(blob, key)
        if not results:
            print("no scheme produced recognisable plaintext; key likely "
                  "runtime-derived (see `freya hunt`)", file=sys.stderr)
            return 2
        res = results[0]

    out = a.out or (a.file + ".dec")
    with open(out, "wb") as fh:
        fh.write(res.data)
    status = f"confirmed {res.confirmed}" if res.ok else "UNCONFIRMED (check output)"
    print(f"{res.scheme}: wrote {len(res.data)} bytes -> {out} [{status}]")
    return 0 if res.ok else 3


def _cmd_bringup(a) -> int:
    rpt = bringup.report(a.ikconfig, a.elf)
    print(rpt)
    if a.elf:
        syms = bringup.symbols(a.elf)
        out = a.out or (a.elf + ".kallsyms")
        n = bringup.write_kallsyms(syms, out)
        print()
        print(f"wrote {n} symbols -> {out} (use when /proc/kallsyms is stripped)")
        if a.hooks:
            hooks = bringup.vendor_hooks(syms)
            print()
            print(f"vendor hook surface ({len(hooks)}):")
            for h in hooks:
                print(f"  {h}")
    return 0


def _cmd_dts(a) -> int:
    bound = dts.mainline_compatibles(a.linux) if a.linux else None
    drivers = mods.by_compat(mods.scan(a.mods)) if a.mods else None
    files = [p for path in a.files for p in _merged(path, a.overlay)] if a.overlay else a.files
    for dts_path in (p for path in files for p in _dts_files(path)):
        if a.compat or bound is not None or drivers is not None:
            rows = dts.compatibles(dts_path)
            width = max((len(c.string) for c in rows), default=0)
            for c in rows:
                tag = "" if bound is None else "bound  " if c.string in bound else "VENDOR "
                ko = "" if drivers is None else "  " + ",".join(drivers.get(c.string, ["-"]))
                print(f"  {tag}{c.count:3d}  {c.string:<{width}}{ko}".rstrip())
            if bound is not None:
                vendor = sum(c.string not in bound for c in rows)
                print(f"{vendor} of {len(rows)} compatible(s) have no mainline binding",
                      file=sys.stderr)
    return 0


def _merged(base_path: str, dtbo_path: str) -> list[str]:
    """each overlay of @dtbo_path applied to the first dtb in @base_path it fits, one file each."""
    base = dts.dtbs(_read(base_path))
    if not base:
        print(f"no devicetree found in {base_path}", file=sys.stderr)
        return []
    out = []
    for i, ovl in enumerate(dts.dtbs(_read(dtbo_path))):
        for j, b in enumerate(base):
            try:
                merged = overlay.apply(b, ovl)
            except ValueError:
                continue
            out.append(f"{base_path}.{j}+dtbo{i}.dtb")
            with open(out[-1], "wb") as fh:
                fh.write(merged)
            break
        else:
            print(f"overlay {i} of {dtbo_path} fits no devicetree in {base_path}", file=sys.stderr)
    return out


def _dts_files(path: str) -> list[str]:
    """dts paths for a dts, a dtb, or every dtb inside a container."""
    if path.endswith(".dts"):
        return [path]
    data = _read(path)
    blobs = dts.dtbs(data)
    if not blobs:
        print(f"no devicetree found in {path}", file=sys.stderr)
    dtbs = [path] if blobs == [data] else [f"{path}.{i}.dtb" for i in range(len(blobs))]
    out = []
    for dtb, blob in zip(dtbs, blobs):
        if dtb != path:
            with open(dtb, "wb") as fh:
                fh.write(blob)
        out.append(dts.decompile(dtb))
        print(f"{dtb} -> {out[-1]}")
    return out


def _cmd_fstab(a) -> int:
    path = fstab.find(a.dump)
    if not path:
        print(f"no fstab found in {a.dump}", file=sys.stderr)
        return 1
    for line in fstab.board(fstab.parse(path), fstab.image_sizes(a.dump)):
        print(line)
    return 0


def _cmd_sepolicy(a) -> int:
    if not sepolicy.contexts(a.dump)[0]:
        print(f"no vendor file_contexts found in {a.dump}", file=sys.stderr)
        return 1
    for line in sepolicy.lines(a.dump, sorted(blobs.listed(a.list))):
        print(line)
    return 0


def _cmd_ram(a) -> int:
    first = None
    for path in a.files:
        blobs = dts.dtbs(_read(path))
        if not blobs:
            print(f"no devicetree found in {path}", file=sys.stderr)
        for blob in blobs:
            lines = ram.report(dts.parse(blob))
            print(f"== {path}")
            if first is None:
                first = lines
                for line in lines:
                    print(line)
                continue
            for line in lines:
                if line not in first:
                    print(f"+ {line}")
            for line in first:
                if line not in lines:
                    print(f"- {line}")
    return 0


def _cmd_mmio(a) -> int:
    drivers = mods.by_compat(mods.scan(a.mods)) if a.mods else None
    for path in a.files:
        blobs = dts.dtbs(_read(path))
        if not blobs:
            print(f"no devicetree found in {path}", file=sys.stderr)
        for blob in blobs:
            print(f"== {path}")
            for line in mmio.report(dts.parse(blob), drivers):
                print(line)
    return 0


def _cmd_lk(a) -> int:
    data = _read(a.image)
    parts = lk.parts(data)
    for p in parts:
        print(p)
    if not parts:
        print("no MTK image header (0x58881688), scanning the whole file")
    tables = lk.lcm_tables(data)
    for t in tables:
        print()
        print(f"LCM_setting_table @ {t.offset:#x} in {lk.owner(parts, t.offset)}, "
              f"{len(t.cmds)} entries")
        if not a.summary:
            for c in t.cmds:
                print(f"  {c}")
    if not tables:
        print("no LCM_setting_table found")
    return 0


def _cmd_panel(a) -> int:
    if not a.func:
        for name, dsi, steps in panel.functions(a.ko):
            print(f"{name:<32} dsi={dsi:<4} steps={steps}")
        return 0
    for s in panel.trace(a.ko, a.func):
        print(s)
    return 0


def _cmd_info(a) -> int:
    parts = info.partitions(a.dump)
    for key, vals in info.table(parts):
        if len(set(vals.values())) == 1:
            print(f"{key} = {next(iter(vals.values()))}  [{' '.join(vals)}]")
            continue
        print(f"{key}")
        for part, val in vals.items():
            print(f"    {part:<12} {val}")
    return 0


def _cmd_mods(a) -> int:
    found = mods.scan(a.dir)
    if a.fw:
        fw = mods.firmware_files(a.dir)
        for m in found:
            m.fw_files = mods.fw_named(m.path, fw)
    for magic in sorted({m.vermagic for m in found}):
        print(f"vermagic {magic}  ({sum(m.vermagic == magic for m in found)} modules)")
    print()
    for m in found:
        if a.fw and not m.firmware and not m.fw_files:
            continue
        print(f"{m.name}  {m.description}".rstrip())
        if m.compats:
            print(f"    of:  {' '.join(m.compats)}")
        if m.firmware:
            print(f"    fw:  {' '.join(m.firmware)}")
        for path in m.fw_files:
            print(f"    file {path}")
        if m.depends and not a.fw:
            print(f"    dep: {' '.join(m.depends)}")
    return 0


def _cmd_hals(a) -> int:
    svcs = hals.services(a.dump)
    for h in hals.manifests(a.dump):
        served, exact = hals.serving(h, svcs)
        mark = " " if not served else "=" if exact else "~"
        bins = " ".join(sorted({s.binary for s in served})) or "-"
        print(f"{mark} {h}")
        print(f"      {bins}")
    return 0


def _hal_groups(dump: str):
    """HALs that share a serving binary set become one group, rc and VINTF fragment included.
    every other vendor init service, rc file and VINTF fragment gets a group of its own."""
    svcs = hals.services(dump)
    groups, unserved, orphans = {}, [], {}
    for h in hals.manifests(dump):
        served, exact = hals.serving(h, svcs)
        if not served:
            unserved.append(h.name)
            if not h.source.endswith("/manifest.xml"):
                orphans.setdefault(h.source, []).append(h.name)
            continue
        key = tuple(sorted({s.binary.lstrip("/") for s in served}))
        g = groups.setdefault(key, {"names": [], "exact": True, "extra": []})
        if h.name not in g["names"]:
            g["names"].append(h.name)
        g["exact"] &= exact
        g["extra"] += [s.source for s in served]
        if not h.source.endswith("/manifest.xml"):
            g["extra"].append(h.source)
    out = [(", ".join(g["names"]) + ("" if g["exact"] else "  (guess)"), list(key),
            list(dict.fromkeys(g["extra"]))) for key, g in sorted(groups.items(), key=lambda kv: kv[1]["names"][0])]
    roots = {b for key in groups for b in key}
    for s in svcs:
        if s.binary.lstrip("/") not in roots:
            roots.add(s.binary.lstrip("/"))
            out.append((f"{s.name}  (init service)", [s.binary.lstrip("/")], [s.source]))
    used = {f for _, _, extra in out for f in extra}
    for pat in blobs.ALWAYS:
        for path in sorted(glob.glob(os.path.join(dump, pat))):
            rel = os.path.relpath(path, dump).replace(os.sep, "/")
            out.append((f"{os.path.basename(rel)}  (always loaded)", [], [rel]))
    for src, names in orphans.items():
        if src not in used:
            out.append((", ".join(dict.fromkeys(names)) + "  (no binary)", [], [src]))
    for d in hals.RC_DIRS:
        for path in sorted(glob.glob(os.path.join(dump, d, "*.rc"))):
            rel = os.path.relpath(path, dump).replace(os.sep, "/")
            if rel not in used:
                out.append((f"{os.path.basename(rel)}  (init rc)", [], [rel]))
    return out, unserved


def _blobs_all(a) -> int:
    groups, unserved = _hal_groups(a.dump)
    secs, shared, c = blobs.sections(a.dump, groups)
    got = set(c.blobs)
    rest = [f for f in blobs.vendor_files(a.dump) if f not in got]
    if a.vs:
        _blobs_vs(a.dump, c.blobs, a.vs)
    else:
        for title, files in secs + [("shared", shared)] + [("unreferenced, nothing in the dump names these", rest if a.rest else [])]:
            if files:
                print(f"# {title}")
                for f in files:
                    print(f)
                print()
    print(f"{len(secs)} group(s), {len(c.blobs)} vendor file(s), {len(shared)} shared,"
          f" {len(c.dlopen)} by dlopen, {len(c.named)} by path, {len(c.system)} lib(s) from system,"
          f" {len(rest)} unreferenced", file=sys.stderr)
    for name in unserved:
        print(f"no binary found for {name}", file=sys.stderr)
    for lib, user in c.missing.items():
        print(f"missing {lib}  (needed by {user})", file=sys.stderr)
    return 0


def _blobs_vs(dump: str, files: list[str], ref_path: str) -> None:
    ref, mine = blobs.listed(ref_path), set(files)
    absent = {f for f in ref if not os.path.exists(os.path.join(dump, f))}
    for f in sorted(ref - mine - absent):
        print(f"- {f}")
    for f in sorted(mine - ref):
        print(f"+ {f}")
    print(f"{len(absent)} file(s) in {ref_path} are not in this dump", file=sys.stderr)


def _cmd_blobs(a) -> int:
    if a.all:
        return _blobs_all(a)
    roots = list(a.roots)
    if a.hal:
        svcs = hals.services(a.dump)
        for h in hals.manifests(a.dump):
            if a.hal in h.name:
                roots += [s.binary.lstrip("/") for s in hals.serving(h, svcs)[0]]
    if not roots:
        print("nothing to resolve: give dump-relative ELF paths or --hal", file=sys.stderr)
        return 2
    c = blobs.closure(a.dump, roots)
    if a.vs:
        _blobs_vs(a.dump, c.blobs, a.vs)
    else:
        for rel in c.blobs:
            print(rel)
    print(f"{len(c.blobs)} vendor file(s), {len(c.dlopen)} by dlopen,"
          f" {len(c.system)} lib(s) from system", file=sys.stderr)
    for lib, user in c.missing.items():
        print(f"missing {lib}  (needed by {user})", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="freya", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"freya {__version__}")
    p.add_argument("--no-native", action="store_true",
                   help="ignore the C fast core (diagnostic)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="map a firmware dump")
    s.add_argument("dump")
    s.add_argument("--min-size", type=int, default=64)
    s.add_argument("--encrypted-only", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=_cmd_scan)

    s = sub.add_parser("ident", help="identify blobs")
    s.add_argument("files", nargs="+")
    s.set_defaults(fn=_cmd_ident)

    s = sub.add_parser("hunt", help="static crypto analysis of ELFs")
    s.add_argument("elfs", nargs="+")
    s.set_defaults(fn=_cmd_hunt)

    s = sub.add_parser("strings", help="filtered ASCII strings of an ELF")
    s.add_argument("elf")
    s.add_argument("-f", "--filter", default="")
    s.add_argument("--min-len", type=int, default=6)
    s.set_defaults(fn=_cmd_strings)

    s = sub.add_parser("decrypt", help="decrypt a blob")
    s.add_argument("file")
    s.add_argument("-k", "--key", help="hex key")
    s.add_argument("--iv", help="hex IV (default 16 zero bytes)")
    s.add_argument("-m", "--mode", default="cbc", choices=["cbc", "ecb", "ctr", "cfb"])
    s.add_argument("-F", "--format", choices=["xenc", "encry-mnn"],
                   help="vendor envelope to strip before decrypt")
    s.add_argument("-o", "--out")
    s.set_defaults(fn=_cmd_decrypt)

    s = sub.add_parser("bringup", help="kernel config + symtab for GKI bringup")
    s.add_argument("ikconfig", help="path to extracted ikconfig (bootRE/ikconfig)")
    s.add_argument("elf", nargs="?", help="boot.elf, to also dump .symtab")
    s.add_argument("--hooks", action="store_true", help="list vh/rvh hook names")
    s.add_argument("-o", "--out", help="kallsyms output path")
    s.set_defaults(fn=_cmd_bringup)

    s = sub.add_parser("dts", help="decompile a dtb, list compatible strings")
    s.add_argument("files", nargs="+")
    s.add_argument("--compat", action="store_true", help="list compatible strings")
    s.add_argument("--linux", metavar="TREE",
                   help="mainline checkout: tag each compatible bound or VENDOR")
    s.add_argument("--mods", metavar="DIR",
                   help="stock module dir: name the .ko that drives each compatible")
    s.add_argument("--overlay", metavar="DTBO",
                   help="apply each overlay in this dtbo.img to the dtb first, the device's final tree")
    s.set_defaults(fn=_cmd_dts)

    s = sub.add_parser("lk", help="MTK LK/bl2_ext images and panel init tables")
    s.add_argument("image", help="lk.img, lk partition dump, or a bl2_ext bundle")
    s.add_argument("--summary", action="store_true", help="table offsets only")
    s.set_defaults(fn=_cmd_lk)

    s = sub.add_parser("panel", help="trace a panel .ko function (DSI, GPIO, delays)")
    s.add_argument("ko")
    s.add_argument("func", nargs="?", help="function to trace; omit to list them")
    s.set_defaults(fn=_cmd_panel)

    s = sub.add_parser("mods", help="kernel module inventory from .modinfo")
    s.add_argument("dir", help="any dir holding .ko files, e.g. the dump root")
    s.add_argument("--fw", action="store_true", help="only modules that request firmware")
    s.set_defaults(fn=_cmd_mods)

    s = sub.add_parser("hals", help="vendor HALs and the binaries serving them")
    s.add_argument("dump")
    s.set_defaults(fn=_cmd_hals)

    s = sub.add_parser("blobs", help="vendor blob closure over DT_NEEDED")
    s.add_argument("dump")
    s.add_argument("roots", nargs="*", help="dump-relative ELF paths, e.g. vendor/bin/hw/...")
    s.add_argument("--hal", help="add the binaries serving every HAL whose name contains this")
    s.add_argument("--all", action="store_true", help="every served HAL, grouped, shared libs last")
    s.add_argument("--vs", metavar="TXT", help="diff against a proprietary-files.txt, - only there, + only here")
    s.add_argument("--rest", action="store_true", help="with --all, also list the vendor files nothing names")
    s.set_defaults(fn=_cmd_blobs)

    s = sub.add_parser("fstab", help="BoardConfig.mk partition lines from the fstab of a dump")
    s.add_argument("dump")
    s.set_defaults(fn=_cmd_fstab)

    s = sub.add_parser("sepolicy", help="file_contexts lines for the blobs of a proprietary-files.txt")
    s.add_argument("dump")
    s.add_argument("list", help="proprietary-files.txt, blobs --all writes one")
    s.set_defaults(fn=_cmd_sepolicy)

    s = sub.add_parser("ram", help="RAM map of a dtb: memory, reserved-memory, users")
    s.add_argument("files", nargs="+", help="dtb, DT table or /sys/firmware/fdt, later ones are diffed against the first")
    s.set_defaults(fn=_cmd_ram)

    s = sub.add_parser("mmio", help="MMIO windows and IRQs per devicetree node")
    s.add_argument("files", nargs="+", help="dtb or any file holding one")
    s.add_argument("--mods", metavar="DIR", help="stock module dir, name the .ko driving each node")
    s.set_defaults(fn=_cmd_mmio)

    s = sub.add_parser("info", help="device identity across partitions")
    s.add_argument("dump")
    s.set_defaults(fn=_cmd_info)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_native:
        native.HAVE_NATIVE = False
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
