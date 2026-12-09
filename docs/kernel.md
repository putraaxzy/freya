# kernel

## kernel bringup

Transsion devices ship a GKI kernel with no matching public source tree.
`/proc/kallsyms` on the device is usually scrambled or empty, and the dump
tool's own `bootRE/kernel_kallsyms.txt` is routinely a 0 byte placeholder.
What survives almost every time is `bootRE/boot.elf`. Image.gz carries no
ELF symbol table, but it does carry the compressed kallsyms table the
kernel itself reads at runtime. Tools like vmlinux-to-elf decode that table
and write it back out as `.symtab`. kptr_restrict only hides addresses in
`/proc/kallsyms` on a running device, the table inside the image is intact.

```sh
python -m freya bringup dump/bootRE/ikconfig dump/bootRE/boot.elf --hooks
```

This prints the toolchain, whether LTO/CFI are on, whether module
signature checking is forced (`CONFIG_MODULE_SIG_FORCE`), whether the
exported symbol table was trimmed to the GKI allowlist
(`CONFIG_TRIM_UNUSED_KSYMS`), and writes a kallsyms-format symbol file
straight off the ELF (loads into IDA, Ghidra, gdb) even on a device that
never exposed one. `--hooks` lists every `trace_android_vh_*` / `rvh_*`
compiled into that build, the attach points a closed vendor module is
meant to use instead of patching core kernel code directly. Whether a
hook may sleep depends on its call site, not on vh vs rvh: a `vh` probe
runs under the tracepoint's preempt-disabled section, and many `rvh`
hooks (scheduler ones such as `rvh_select_task_rq_fair`) run under a
raw spinlock, `p->pi_lock` in that case. Read the caller in the matching
ACK source before blocking in one.

On an itel RS4 (MT6789) dump this recovered 142843 named symbols out of
a kernel whose kallsyms file was empty, no decompile needed to get there.

## kernel modules

```sh
python -m freya mods dump
python -m freya mods dump --fw
```

Reads `.modinfo` of every `.ko` under the dir: DT compatibles (from the
`of:N*T*C` aliases), deps, requested firmware and vermagic.

```
vermagic 5.10.237-android12-9-gf280f42a626b-dirty SMP preempt ...  (404 modules)

focaltech_ft8057s_spi  FocalTech Touchscreen Driver
    of:  focaltech,fts adaptive-touchscreen
    dep: adaptive-ts mediatek-drm
```

The vermagic names the KMI branch (`android12-9` is android12-5.10), so
it says which GKI can boot these modules unchanged. `--fw` lists the
`MODULE_FIRMWARE()` names, plus every file under a `firmware` dir of the
dump that the .ko names in code, whole or as a prefix (`gt9896s_cfg_`).
Names built from `%s%s.bin` stay unmatched, `freya strings <ko> -f .bin`
is the next place to look.

## device tree

```sh
python -m freya dts dump/vendor_dtbimg/*.dtb --compat
python -m freya dts dump/dtbo/*.dtb --linux ~/linux --mods dump
python -m freya dts dump/vendor_boot/dtb.img --overlay dump/dtbo.img
```

`--overlay` applies each overlay of a `dtbo.img` to the first base dtb
it fits, the way the bootloader does, and decompiles the result: the
tree the kernel really boots with, labels kept. Phandles are renumbered,
`__fixups__` and `__local_fixups__` resolved, and paths matched the
libfdt way. On five MTK dumps (MT6768 to MT6895) the result is node for
node what `fdtoverlay` gives, and it runs on Windows, where
`fdtoverlay` does not. A Qualcomm dtbo picks its base by the labels it
needs, not by `qcom,msm-id`.

Decompiles a `.dtb` with `dtc` (must be on PATH) and lists every distinct
`compatible` string with how many nodes use it. `--linux` points at a
mainline checkout and tags each string `bound` or `VENDOR`, the first
split of a mainline port: what already has a driver and binding, and
what the vendor invented.

The check reads every `vendor,name` token under
`Documentation/devicetree/bindings`, so it is over-inclusive on purpose.
`VENDOR` means no binding exists, for sure. `bound` still needs a look at
the schema, since a property name like `mediatek,larb` matches too.

On the RS4 base tree 372 of 439 compatibles came out `VENDOR`. Many of
those are BSP-only nodes (`tran,*`, MTK debug and AEE glue) that a
mainline tree drops rather than ports. Devices hide behind vendor
names too: the stock overlay calls the LCD bias chip `mediatek,i2c_lcd_bias`, while
the part (OCP2131) speaks the `ti,tps65132` register map.

`--mods` adds the stock module that drives each compatible, read from
the module aliases. `-` means no module claims it: built into the
kernel, or a node the BSP never binds.

```
  VENDOR   1  focaltech,fts                             focaltech_ft8057s_spi
  VENDOR   1  ft8057s,hdp,dsi,vdo,dpt,ctc,120hz,s666ln  ft8057s_hdp_dsi_vdo_dpt_ctc_120hz_s666ln
  VENDOR   1  omnivision,tcm-spi                        omnivision_td4160
  bound    1  southchip,sc8950                          sc8950
  VENDOR   1  td4160,hdp,dsi,vdo,lce,hkc,120hz,s666ln   td4160_hdp_dsi_vdo_lce_hkc_120hz_s666ln
```

That one table turns up the second panel source on the RS4 (TD4160 with
an OmniVision touch controller next to the FT8057S), and names the .ko
to feed `freya panel` for each.
