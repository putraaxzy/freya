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
        assert blobs.dlopened(idx, "vendor/bin/svc", 64, ["libhardware.so"], buf) == [
            "vendor/lib64/libbt-vendor.so", "vendor/lib64/hw/audio.primary.mt6789.so"]
        assert blobs.dlopened(idx, "vendor/lib64/foo@1.0.so", 64, [], b"") == [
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


def _run():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print(f"ok  {fn.__name__}")
    print(f"\n{len(fns)} passed; native={'yes' if native.HAVE_NATIVE else 'fallback'}")


if __name__ == "__main__":
    _run()
