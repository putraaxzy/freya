"""Self-contained checks: no firmware dump required. Run with:
    python -m pytest tests/        (or)   python tests/test_smoke.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from freya import decrypt, dts, ident, native, verify  # noqa: E402


def test_entropy_bounds():
    assert native.entropy(b"\x00" * 1000) == 0.0
    assert native.entropy(bytes(range(256)) * 4) > 7.9


def test_xor_roundtrip():
    data, key = b"hello transsion dev" * 10, b"\x5a\x3c"
    assert native.xor(native.xor(data, key), key) == data


def test_xor1_guess_recovers_key():
    # Mixed bytes make 0x5a the only key that maps everything to printable.
    plain = bytes(range(0x20, 0x7f)) * 8
    enc = native.xor(plain, b"\x5a")
    k, score = native.xor1_guess(enc)
    assert score > 0.99
    assert native.printable_ratio(native.xor(enc, bytes([k]))) > 0.99


def test_aes_cbc_roundtrip_and_confirm():
    from Crypto.Cipher import AES
    key, iv = b"0123456789abcdef", b"\x00" * 16
    plain = b"<?xml version='1.0'?>\n<root>ok</root>\n"
    pad = 16 - len(plain) % 16
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(plain + bytes([pad]) * pad)
    out = decrypt.aes(enc, key, "cbc", iv)
    assert out == plain
    assert verify.sniff(out) == "xml"


def test_ident_vendor_extension():
    info = ident.classify(os.urandom(4096), "PowerXtendConfig.xenc")
    assert info.label == "transsion-xenc" and info.likely_encrypted


def test_ident_detects_plain_xml():
    info = ident.classify(b"<?xml version='1.0'?><a/>" + b" " * 200, "x.xml")
    assert info.label == "xml" and not info.likely_encrypted


def test_bl_decode():
    from freya.hunt import _bl_target
    # BL +0: opcode 0x94000000 at addr 0x1000 -> target 0x1000
    assert _bl_target(0x94000000, 0x1000) == 0x1000
    # BL -4: imm26 = 0x3FFFFFF -> target addr-4
    assert _bl_target(0x97FFFFFF, 0x1000) == 0x1000 - 4


def test_dts_compatibles(tmp_path=None):
    import tempfile
    src = ('/ { a { compatible = "mediatek,foo", "generic,bar"; }; '
           'b { compatible = "mediatek,foo"; }; };')
    with tempfile.NamedTemporaryFile("w", suffix=".dts", delete=False) as f:
        f.write(src)
        path = f.name
    try:
        rows = {c.string: c.count for c in dts.compatibles(path)}
        assert rows == {"mediatek,foo": 2, "generic,bar": 1}
    finally:
        os.unlink(path)


def _lcm(cmd, params=b""):
    import struct
    return struct.pack("<IB", cmd, len(params)).ljust(5, b"\0") + params.ljust(123, b"\0")


def test_lk_parts_and_lcm_table():
    import struct
    from freya import lk
    rows = [_lcm(0x00, b"\x00"), _lcm(0xff, b"\x80\x57\x01"), _lcm(0x11),
            _lcm(lk.DELAY)[:4] + bytes([90]) + bytes(123)]
    rows += [_lcm(0x51, b"\x00\x00")] * 6 + [_lcm(lk.END)]
    payload = bytes(64) + b"".join(rows)
    hdr = struct.pack("<II32sI", lk.MTK_MAGIC, len(payload), b"lk", 0xffffffff)
    img = hdr.ljust(lk.HDR_SIZE, b"\xff") + payload

    parts = lk.parts(img)
    assert [(p.name, p.size) for p in parts] == [("lk", len(payload))]
    tables = lk.lcm_tables(img)
    assert len(tables) == 1 and lk.owner(parts, tables[0].offset) == "lk"
    text = [str(c) for c in tables[0].cmds]
    assert text[:4] == ["dcs 00 00", "gen ff 80 57 01", "dcs 11", "delay 90 ms"]
    assert len(text) == 10


def test_panel_record_merges_delays_and_branch_twin():
    from freya.panel import Step, _record
    out = []
    for text, callee in [("udelay 1000", "__const_udelay")] * 3 + [
            ("dcs 51 ff 0f", "mipi_dsi_dcs_write_buffer"),
            ("gen ?", "mipi_dsi_generic_write")]:
        _record(out, 0, text, callee)
    assert [s.text for s in out] == ["udelay 1000 x3", "dcs 51 ff 0f",
                                     "gen (other arm of the write above)"]
    assert isinstance(out[0], Step)


def test_dts_mainline_compatibles():
    import tempfile
    with tempfile.TemporaryDirectory() as root:
        d = os.path.join(root, "Documentation", "devicetree", "bindings", "regulator")
        os.makedirs(d)
        with open(os.path.join(d, "x.yaml"), "w") as f:
            f.write("compatible:  const: ti,tps65132")
        assert "ti,tps65132" in dts.mainline_compatibles(root)
        assert "tran,usb_switch" not in dts.mainline_compatibles(root)


def test_compat_tokens_native_matches_fallback():
    buf = b'const: ti,tps65132 "mediatek,mt6789-afe", Xa,b ,c d,-e mtk_x,y -q,r k-1,a.b+c_d'
    want = ["ti,tps65132", "mediatek,mt6789-afe", "a,b", "x,y", "q,r", "k-1,a.b+c_d"]
    have = native.HAVE_NATIVE
    try:
        for flag in {have, False}:
            native.HAVE_NATIVE = flag
            assert native.compat_tokens(buf) == want, flag
    finally:
        native.HAVE_NATIVE = have


def test_strings_native_matches_fallback():
    buf = b"\x00abcdefg\x01hi\tjklmnop\nqrstuvw" + b"x" * 5000 + b"\xff"
    want = [(1, 7), (12, 7), (20, 5007)]
    have = native.HAVE_NATIVE
    try:
        for flag in {have, False}:
            native.HAVE_NATIVE = flag
            assert native.strings(buf, 6) == want, flag
    finally:
        native.HAVE_NATIVE = have


def test_mods_parse_modinfo():
    from freya import mods
    raw = b"\0".join([
        b"alias=of:N*T*Cfocaltech,fts", b"alias=of:N*T*Cfocaltech,ftsC*",
        b"alias=i2c:fts", b"depends=adaptive-ts,mediatek-drm", b"firmware=fw.bin",
        b"name=focaltech_ft8057s_spi", b"vermagic=5.10.237-android12-9 SMP"])
    m = mods.parse(raw, mods.Module("x", "x.ko"))
    assert m.name == "focaltech_ft8057s_spi" and m.compats == ["focaltech,fts"]
    assert m.depends == ["adaptive-ts", "mediatek-drm"] and m.firmware == ["fw.bin"]
    twin = mods.Module("focaltech_ft8057s_spi", "y.ko", compats=["focaltech,fts"])
    assert mods.by_compat([m, twin]) == {"focaltech,fts": ["focaltech_ft8057s_spi"]}


def test_info_table_per_partition():
    import tempfile
    from freya import info
    with tempfile.TemporaryDirectory() as root:
        for part, sdk in (("system", "33"), ("vendor", "31")):
            os.makedirs(os.path.join(root, part))
            with open(os.path.join(root, part, "build.prop"), "w") as f:
                f.writelines([f"ro.build.version.sdk={sdk}", os.linesep,
                              "# ro.vndk.version=30", os.linesep])
        rows = dict(info.table(info.partitions(root)))
        assert rows == {"ro.build.version.sdk": {"system": "33", "vendor": "31"}}


def _write(root, rel, text):
    path = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def test_hals_manifest_rc_and_match():
    import tempfile
    from freya import hals
    with tempfile.TemporaryDirectory() as root:
        _write(root, "vendor/etc/vintf/manifest/android.hardware.boot@1.2.xml",
               '<manifest version="1.0" type="device"><hal format="hidl">'
               "<name>android.hardware.boot</name><transport>hwbinder</transport>"
               "<fqname>@1.2::IBootControl/default</fqname></hal></manifest>")
        _write(root, "vendor/etc/init/boot.rc",
               "service boot-hal-1-2 /vendor/bin/hw/android.hardware.boot@1.2-service\n"
               "    interface android.hardware.boot@1.0::IBootControl default\n"
               "service health /vendor/bin/hw/android.hardware.health@2.1-service\n")
        (h,) = hals.manifests(root)
        assert str(h) == "hidl  android.hardware.boot@1.2  IBootControl/default"
        svcs = hals.services(root)
        served, exact = hals.serving(h, svcs)
        assert exact and [s.name for s in served] == ["boot-hal-1-2"]
        health = hals.Hal("hidl", "android.hardware.health", ["2.1"], [], "x/manifest.xml")
        served, exact = hals.serving(health, svcs)
        assert not exact and [s.name for s in served] == ["health"]


def test_blobs_closure_vendor_system_missing():
    import tempfile
    from freya import blobs
    deps = {"vendor/bin/hw/svc": ["libv.so", "libutils.so"],
            "vendor/lib64/libv.so": ["libv.so", "libgone.so"]}
    real = blobs.needed
    try:
        with tempfile.TemporaryDirectory() as root:
            blobs.needed = lambda p: (
                True, deps.get(os.path.relpath(p, root).replace(os.sep, "/"), []), b"")
            for rel in ("vendor/bin/hw/svc", "vendor/lib64/libv.so", "system/lib64/libutils.so"):
                _write(root, rel, "")
            c = blobs.closure(root, ["vendor/bin/hw/svc"])
            assert c.blobs == ["vendor/bin/hw/svc", "vendor/lib64/libv.so"]
            assert c.system == {"libutils.so"}
            assert c.missing == {"libgone.so": "vendor/lib64/libv.so"}
    finally:
        blobs.needed = real


def test_blobs_sections_shared_once():
    import tempfile
    from freya import blobs
    deps = {"vendor/bin/hw/a": ["liba.so", "libc2.so"], "vendor/bin/hw/b": ["libc2.so"]}
    real = blobs.needed
    try:
        with tempfile.TemporaryDirectory() as root:
            blobs.needed = lambda p: (
                True, deps.get(os.path.relpath(p, root).replace(os.sep, "/"), []), b"")
            for rel in ("vendor/bin/hw/a", "vendor/bin/hw/b", "vendor/lib64/liba.so",
                        "vendor/lib64/libc2.so"):
                _write(root, rel, "")
            secs, shared, c = blobs.sections(root, [("A", ["vendor/bin/hw/a"], ["vendor/etc/init/a.rc"]),
                                                    ("B", ["vendor/bin/hw/b"], [])])
            assert secs == [("A", ["vendor/bin/hw/a", "vendor/lib64/liba.so", "vendor/etc/init/a.rc"]),
                            ("B", ["vendor/bin/hw/b"])]
            assert shared == ["vendor/lib64/libc2.so"]
            assert len(c.blobs) == len(set(c.blobs)) == 5
    finally:
        blobs.needed = real


def test_blobs_dlopen_rules():
    import tempfile
    from freya import blobs
    with tempfile.TemporaryDirectory() as root:
        _write(root, "vendor/build.prop", "ro.board.platform=mt6789\n")
        for rel in ("vendor/lib64/libbt-vendor.so", "vendor/lib64/hw/foo@1.0-impl.so",
                    "vendor/lib64/hw/audio.primary.mt6789.so", "vendor/lib64/hw/audio.primary.x.so"):
            _write(root, rel, "")
        idx = blobs.Index(root)
        assert blobs.hw_ident("audio.primary.mt6789.so", idx.props) == "audio.primary"
        assert blobs.hw_ident("audio.primary.x.so", idx.props) is None
        buf = b"\0/vendor/lib64/libbt-vendor.so\0audio\0primary\0"
        assert blobs.dlopened(idx, "vendor/bin/svc", 64, ["libhardware.so"], buf, set()) == [
            "vendor/lib64/libbt-vendor.so", "vendor/lib64/hw/audio.primary.mt6789.so"]
        assert blobs.dlopened(idx, "vendor/lib64/foo@1.0.so", 64, [], b"", set()) == [
            "vendor/lib64/hw/foo@1.0-impl.so"]


def test_mods_fw_named():
    import tempfile
    from freya import mods
    with tempfile.TemporaryDirectory() as root:
        for f in ("WMT_SOC.cfg", "gt9896s_cfg_6789v01.bin", "other.bin"):
            _write(root, f"vendor/firmware/{f}", "")
        _write(root, "x.ko", "\0WMT_SOC.cfg\0gt9896s_cfg_\0")
        fw = mods.firmware_files(root)
        assert mods.fw_named(os.path.join(root, "x.ko"), fw) == [
            "vendor/firmware/WMT_SOC.cfg", "vendor/firmware/gt9896s_cfg_6789v01.bin"]


def _fdt(tree):
    import struct
    strings = b""

    def node(name, props):
        nonlocal strings
        out = struct.pack(">I", 1) + name.encode() + b"\0"
        out += b"\0" * (-len(out) % 4)
        for k, v in props.items():
            if isinstance(v, bytes):
                out += struct.pack(">3I", 3, len(v), len(strings)) + v + b"\0" * (-len(v) % 4)
                strings += k.encode() + b"\0"
        for k, v in props.items():
            if isinstance(v, dict):
                out += node(k, v)
        return out + struct.pack(">I", 2)

    body = node("", tree) + struct.pack(">I", 9)
    return struct.pack(">10I", 0xd00dfeed, 40 + len(body) + len(strings), 40, 40 + len(body),
                       40, 17, 16, 0, len(strings), len(body)) + body + strings


def _cells(*v):
    return b"".join(x.to_bytes(4, "big") for x in v)


def _s(text):
    """a dts string property value"""
    return text.encode() + b"\0"


def test_dts_dtbs_in_containers():
    import struct
    from freya import dts
    blob = _fdt({"#address-cells": _cells(2), "chosen": {"bootargs": b"x\0"}})
    table = struct.pack(">8I", 0xd7b7ab1e, 64 + len(blob), 32, 32, 1, 32, 2048, 0) \
        + struct.pack(">8I", len(blob), 64, 0, 0, 0, 0, 0, 0) + blob
    assert dts.dtbs(table) == [blob] and dts.dtbs(blob) == [blob]
    assert dts.dtbs(b"kernel" + blob + blob) == [blob, blob]
    assert dts.dtbs(b"\xd0\x0d\xfe\xed" + bytes(64)) == []


def test_ram_report():
    from freya import dts, ram
    c = _cells
    blob = _fdt({"#address-cells": c(2), "#size-cells": c(2),
                 "chosen": {"bootargs": b"console=tty0 vmalloc=400M\0"},
                 "memory": {"device_type": b"memory\0", "reg": c(0, 0x40000000, 0, 0x40000000)},
                 "reserved-memory": {
                     "#address-cells": c(2), "#size-cells": c(2),
                     "cma": {"compatible": b"shared-dma-pool\0", "reusable": b"",
                             "size": c(0, 0x10000000), "phandle": c(0x17),
                             "alloc-ranges": c(0, 0x40000000, 0, 0x80000000)},
                     "fw@4f000000": {"no-map": b"", "reg": c(0, 0x4f000000, 0, 0x100000)}},
                 "ssmr": {"memory-region": c(0x17)}})
    assert ram.report(dts.parse(blob)) == [
        "  0x40000000  0x040000000   1024.00 MiB  memory",
        "  0x4f000000  0x000100000      1.00 MiB  no-map   fw@4f000000",
        "     dynamic  0x010000000    256.00 MiB  reusable cma  [shared-dma-pool]  <- ssmr"
        "  in 0x40000000-0xc0000000",
        "bootargs vmalloc=400M"]

def test_mmio_report():
    from freya import dts, mmio
    c = _cells
    blob = _fdt({"#address-cells": c(2), "#size-cells": c(2), "interrupt-parent": c(1),
                 "gic": {"compatible": b"arm,gic-v3\0", "#interrupt-cells": c(4), "phandle": c(1),
                         "interrupt-controller": b"", "reg": c(0, 0xc000000, 0, 0x40000)},
                 "sram": {"#address-cells": c(1), "#size-cells": c(1),
                          "ranges": c(0, 0, 0x10450000, 0x80), "reg": c(0, 0x10450000, 0, 0x80),
                          "x@10": {"reg": c(0x10, 0x8)}},
                 "i2c@11017000": {"compatible": b"mediatek,mt6983-i2c\0", "#address-cells": c(1),
                                  "#size-cells": c(0), "reg": c(0, 0x11017000, 0, 0x1000),
                                  "interrupts": c(0, 149, 4, 0), "pmic@34": {"reg": c(0x34)}},
                 "off@1000": {"status": b"disabled\0", "reg": c(0, 0x1000, 0, 0x10)}})
    assert mmio.report(dts.parse(blob), {"mediatek,mt6983-i2c": ["i2c_mt65xx"]}) == [
        "0x000c000000  0x00040000  gic  [arm,gic-v3]  -",
        "0x0010450000  0x00000080  sram  -",
        "0x0010450010  0x00000008  x@10  -",
        "0x0011017000  0x00001000  i2c@11017000  [mediatek,mt6983-i2c]  irq spi 149  i2c_mt65xx"]


def test_hals_aidl():
    import tempfile
    from freya import hals
    with tempfile.TemporaryDirectory() as root:
        _write(root, "vendor/etc/vintf/manifest/android.hardware.audio.service-aidl.xml",
               '<manifest version="1.0" type="device"><hal format="aidl">'
               "<name>android.hardware.audio.core</name><fqname>IModule/default</fqname></hal>"
               '<hal format="aidl"><name>android.hardware.drm</name>'
               "<fqname>IDrmFactory/clearkey</fqname></hal></manifest>")
        _write(root, "vendor/etc/init/a.rc",
               "service audio /vendor/bin/hw/android.hardware.audio.service-aidl.mediatek\n"
               "service drm /vendor/bin/hw/drm-service\n"
               "    interface aidl android.hardware.drm.IDrmFactory/clearkey\n")
        audio, drm = hals.manifests(root)
        svcs = hals.services(root)
        served, exact = hals.serving(drm, svcs)
        assert [s.name for s in served] == ["drm"] and exact
        served, exact = hals.serving(audio, svcs)
        assert [s.name for s in served] == ["audio"] and not exact


def test_blobs_listed():
    import tempfile
    from freya import blobs
    with tempfile.TemporaryDirectory() as root:
        _write(root, "p.txt", "# audio\nvendor/lib64/a.so\n-vendor/lib64/b.so;FIX_SONAME\n"
                              "vendor/etc/c.xml:vendor/etc/d.xml|0123abcd\n\n")
        assert blobs.listed(os.path.join(root, "p.txt")) == {
            "vendor/lib64/a.so", "vendor/lib64/b.so", "vendor/etc/c.xml"}


def test_data_load():
    import tempfile
    from freya import data
    real = data._DIR
    try:
        with tempfile.TemporaryDirectory() as root:
            data._DIR = root
            _write(root, "x.txt", "# a\none\ntwo\n\n# b\nthree\n")
            _write(root, "bad.txt", "stray\n# a\none\n")
            _write(root, "t.txt", "# t\nEVP_rc4 128 rc4\nEVP_bad 128\n")
            assert data.load("x", "b", "a") == (("three",), ("one", "two"))
            for fn, args in ((data.load, ("x", "c")), (data.load, ("bad", "a")), (data.table, ("t", "t", 3))):
                try:
                    fn(*args)
                    assert False, args
                except ValueError:
                    pass
    finally:
        data._DIR = real


def test_blobs_follow_symlink_stub():
    import tempfile
    from freya import blobs
    with tempfile.TemporaryDirectory() as root:
        _write(root, "vendor/bin/hw/cam", "mt6789/cam")
        _write(root, "vendor/bin/hw/mt6789/cam", "")
        _write(root, "vendor/lib64/libx.so", "/vendor/lib64/mt6789/libx.so")
        _write(root, "vendor/lib64/mt6789/libx.so", "")
        _write(root, "vendor/lib64/notes.so", "not a path")
        assert blobs.link_target(root, "vendor/bin/hw/cam") == "vendor/bin/hw/mt6789/cam"
        assert blobs.link_target(root, "vendor/lib64/libx.so") == "vendor/lib64/mt6789/libx.so"
        assert blobs.link_target(root, "vendor/lib64/notes.so") is None
        c = blobs.closure(root, ["vendor/bin/hw/cam"])
        assert c.blobs == ["vendor/bin/hw/cam", "vendor/bin/hw/mt6789/cam"]


def test_blobs_referenced():
    import tempfile
    from freya import blobs
    with tempfile.TemporaryDirectory() as root:
        for f in ("vendor/etc/thermal/policy_00.conf", "vendor/etc/thermal/policy_02.conf",
                  "vendor/firmware/a.bin", "vendor/firmware/b.bin", "vendor/bin/x", "vendor/bin/hw/y"):
            _write(root, f, "")
        buf = (b"\0/vendor/etc/thermal/policy_%02d.conf\0/system/vendor/firmware/\0"
               b"/vendor/bin\0/vendor/bin/%s\0/vendor/bin/x\0/data/vendor/etc/thermal/policy_00.conf\0")
        assert blobs._printf_glob("%s_mipi_raw_tuning.so") == "*_mipi_raw_tuning.so"
        assert blobs._printf_glob("lib%s.so") is None
        assert blobs.referenced(root, buf) == [
            "vendor/etc/thermal/policy_00.conf", "vendor/etc/thermal/policy_02.conf",
            "vendor/firmware/a.bin", "vendor/firmware/b.bin", "vendor/bin/x"]


def test_blobs_copies_and_twins():
    import tempfile
    from unittest import mock
    from freya import blobs
    with tempfile.TemporaryDirectory() as root:
        for f in ("vendor/lib64/liba.so", "odm/lib64/liba.so", "vendor/lib/liba.so", "vendor/bin/x"):
            _write(root, f, "")
        deps = {"vendor/bin/x": ["liba.so"]}
        with mock.patch.object(blobs, "needed", lambda p: (True, deps.get(os.path.relpath(p, root).replace(os.sep, "/"), []), b"")):
            c = blobs.closure(root, ["vendor/bin/x"])
        assert sorted(c.blobs) == ["odm/lib64/liba.so", "vendor/bin/x", "vendor/lib/liba.so", "vendor/lib64/liba.so"]


def test_blobs_by_name():
    import tempfile
    from freya import blobs
    with tempfile.TemporaryDirectory() as root:
        for f in ("vendor/etc/ecc_list_OP01.xml", "vendor/etc/ecc_list_OP02.xml", "vendor/etc/slp_conf",
                  "vendor/etc/a/config.xml", "vendor/etc/b/config.xml"):
            _write(root, f, "")
        idx = blobs.Index(root)
        assert blobs._by_name(idx, {"ecc_list_", "slp_conf", "config.xml"}) == [
            "vendor/etc/ecc_list_OP01.xml", "vendor/etc/ecc_list_OP02.xml", "vendor/etc/slp_conf"]


def test_dts_build_roundtrip():
    from freya import dts
    blob = _fdt({"model": _s("x"), "soc": {"uart@1": {"reg": _cells(1, 2)}}})
    assert dts.parse(dts.build(dts.parse(blob))) == dts.parse(blob)


def test_overlay_apply():
    from freya import dts, overlay
    # base.dts
    #   soc { uart: uart@1 { phandle = <1>; status = "disabled"; }; };
    base = _fdt({
        "soc": {"uart@1": {"phandle": _cells(1), "status": _s("disabled")}},
        "__symbols__": {"uart": _s("/soc/uart@1")},
    })
    # overlay.dts, as dtc -@ writes it
    #   &uart { status = "okay"; dev: dev@0 { self = <&dev>; }; };
    fragment = {
        "target": _cells(0xffffffff),                  # &uart, filled in from __fixups__
        "__overlay__": {
            "status": _s("okay"),
            "dev@0": {"phandle": _cells(1), "self": _cells(1)},
        },
    }
    ovl = _fdt({
        "fragment@0": fragment,
        "__fixups__": {"uart": _s("/fragment@0:target:0")},
        "__local_fixups__": {"fragment@0": {"__overlay__": {"dev@0": {"self": _cells(0)}}}},
        "__symbols__": {"dev": _s("/fragment@0/__overlay__/dev@0")},
    })

    merged = dts.parse(overlay.apply(base, ovl))

    assert merged["/soc/uart@1"]["status"] == _s("okay")
    # the overlay's phandle 1 moves past the base's, and so does &dev
    assert merged["/soc/uart@1/dev@0"] == {"phandle": _cells(2), "self": _cells(2)}
    assert merged["/__symbols__"]["dev"] == _s("/soc/uart@1/dev@0")


def test_overlay_lookup_like_libfdt():
    from freya import overlay
    tree = {"/": {}, "/soc": {}, "/soc/gpio@1": {}, "/soc/gpio": {}}
    # a name without @unit takes the first child it names, in tree order
    assert overlay.lookup(tree, "/soc/gpio") == "/soc/gpio@1"
    assert overlay.lookup(tree, "/soc/gpio@2") is None


def test_fstab_board():
    import tempfile
    from freya import fstab
    first_stage = "vendor_boot/ramdisk/first_stage_ramdisk"
    with tempfile.TemporaryDirectory() as root:
        _write(root, "vendor/build.prop", "ro.board.platform=mt6789\n")
        _write(root, f"{first_stage}/fstab.emmc", "")
        _write(root, f"{first_stage}/fstab.mt6789", "\n".join([
            "system  /system  erofs  ro  wait,slotselect,avb=vbmeta_system,logical,first_stage_mount",
            "system  /system  ext4   ro  wait,slotselect,avb=vbmeta_system,logical,first_stage_mount",
            "vendor  /vendor  erofs  ro  wait,slotselect,avb,logical,first_stage_mount",
            "tr_misc /tr_misc erofs  ro  wait,slotselect,avb,logical,first_stage_mount",
            "/dev/block/by-name/metadata /metadata ext4 noatime wait,check,formattable",
            "/dev/block/by-name/userdata /data     f2fs noatime wait,check,fileencryption=aes-256-xts",
        ]))
        _write(root, "dtbo.img", "x" * 4096)

        path = fstab.find(root)
        lines = fstab.board(fstab.parse(path), fstab.image_sizes(root))

    assert path.endswith("fstab.mt6789")
    assert lines == [
        "AB_OTA_UPDATER := true",
        "BOARD_SUPER_PARTITION_GROUPS := main",
        "BOARD_MAIN_PARTITION_LIST := system vendor",
        "BOARD_SYSTEMIMAGE_FILE_SYSTEM_TYPE := erofs",
        "TARGET_COPY_OUT_VENDOR := vendor",
        "BOARD_VENDORIMAGE_FILE_SYSTEM_TYPE := erofs",
        "BOARD_USES_METADATA_PARTITION := true",
        "TARGET_USERIMAGES_USE_F2FS := true",
        "BOARD_DTBOIMG_PARTITION_SIZE := 4096",
    ]


def test_sepolicy_labels_like_libselinux():
    import tempfile
    from freya import sepolicy
    with tempfile.TemporaryDirectory() as root:
        _write(root, "vendor/etc/selinux/vendor_file_contexts", "\n".join([
            r"/vendor/bin/atcid                      u:object_r:atcid_exec:s0",
            r"/(vendor|system/vendor)/bin/atc.*      u:object_r:atc_exec:s0",
            r"/vendor/lib64/libfoo\.so               u:object_r:same_process_hal_file:s0",
            r"/vendor/etc(/.*)?                      u:object_r:vendor_configs_file:s0",
        ]))
        _write(root, "vendor_boot/ramdisk/plat_file_contexts", r"/vendor/etc(/.*)?  u:object_r:vendor_configs_file:s0")
        files = ["vendor/bin/atcid", "vendor/bin/atci_service", "vendor/lib64/libfoo.so", "vendor/etc/x.xml"]

        lines = sepolicy.lines(root, files)

    # an exact path wins over a regex that comes later, a spec the platform has is left out
    assert [line.split() for line in lines] == [
        ["/(vendor|system/vendor)/bin/atc.*", "u:object_r:atc_exec:s0"],
        ["/vendor/bin/atcid", "u:object_r:atcid_exec:s0"],
        ["/vendor/lib64/libfoo\\.so", "u:object_r:same_process_hal_file:s0"],
    ]

def _run():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"\n{len(fns)} passed; native={'yes' if native.HAVE_NATIVE else 'fallback'}")


if __name__ == "__main__":
    _run()
