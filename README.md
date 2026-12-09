# freya

[![commits](https://img.shields.io/github/commit-activity/t/putraaxzy/freya?style=flat-square&label=commits&color=000)](https://github.com/putraaxzy/freya/commits/main)
[![contributors](https://img.shields.io/github/contributors/putraaxzy/freya?style=flat-square&color=000)](CONTRIBUTING.md)
[![license](https://img.shields.io/github/license/putraaxzy/freya?style=flat-square&color=000)](LICENSE)

RE toolkit for Transsion (itel / Tecno / Infinix) firmware dumps, built for
your own device and your own dump. Nothing is tied to one model: the asset
and kernel layers work on any Transsion dump, the bootloader and panel
tools on any MediaTek one (Unisoc devices have no LK, see below).

![Figure 1](docs/overview.svg)

A small C core (`native/*.c`, one file per job) carries the hot loops:
entropy, xor, substring and string search, ELF section and `DT_NEEDED`
lookup, binding token scan, LK table scan. File reads run on a thread
pool. Without a compiler freya drops to a pure python fallback with the
same output, just slower.

```
itel RS4 dump, wall time incl. ~0.4 s interpreter start
                            before   after
mods  (404 .ko)              2.08s   0.91s
dts --linux (6485 files)     3.25s   1.56s
scan vendor/                 2.21s   1.35s
lk  (2.4 MiB)                0.58s   0.42s
strings (300 vendor .so)     3.06s   0.59s   in-process, no start
```

## contributors

<a href="CONTRIBUTING.md"><img src="docs/contributors.svg" alt="contributors"/></a>

Patches for any Transsion device are welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md). LLM help is fine with an `Assisted-by`
trailer. Firmware, dumps and keys never go in the repo.

## first hour on a new dump

```sh
python -m freya info dump                     what is this device, really
python -m freya hals dump                     which HALs the vendor serves, from which binary
python -m freya mods dump --fw                which blobs the kernel side loads
python -m freya dts dump/dtbo/*.dtb --linux ~/linux --mods dump
python -m freya scan dump --encrypted-only    what the vendor locked up
python -m freya blobs dump --hal fingerprint  blob list for proprietary-files.txt
```

![Figure 2](docs/porting.svg)

Works the same on any itel, Tecno or Infinix dump. The `info` grid alone
answers most porting questions before anything gets flashed. Example
output, itel RS4:

```
ro.build.version.sdk
    system       33
    vendor_boot  31
ro.vndk.version = 31  [vendor vendor_boot]
ro.virtual_ab.enabled = true  [vendor vendor_boot]
```

There system is Android 13 on an Android 12 vendor, so a GSI has to
carry the vendor's VNDK and a ROM port keeps that vendor or rebuilds it.
Other devices print their own values, nothing here is hardcoded.

## install

```sh
pip install -r requirements.txt
sh native/build.sh          builds native/fast.dll, or .so, or .dylib
python tests/test_smoke.py  checks pass, no dump required
```

Firmware dumps do not belong in this repo. Clone your own stock dump into
`dump/` at the project root (ignored by git), then point every command at
it, e.g. `python -m freya scan dump --encrypted-only`.

```sh
git clone <your-dump-repo> dump
```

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

## asset layer

```sh
python -m freya scan /path/to/dump --encrypted-only   map encrypted blobs
python -m freya ident PowerXtendConfig.xenc            identify one file
python -m freya hunt  system/lib64/libPowerStretch_base.so   crawl the EVP sites
python -m freya strings libPowerStretch_base.so -f lucid     grep its strings
python -m freya decrypt config.xenc -F xenc -k <hexkey> --iv <hexiv>
```

Transsion vendor libs statically link BoringSSL and decrypt through the
EVP interface. `hunt` walks `.text` for every `EVP_*Init_ex` call, names
the cipher, and classifies where the key came from.

| key source | meaning |
|------------|---------|
| `static`   | key bytes sit in the ELF, freya prints them |
| `runtime`  | key built on the stack or read from a device file, not in the dump |
| `indirect` | key arrives through a register the backtrace cannot pin |

`hunt` reads the EVP call per the BoringSSL ABI and backtraces x3/x4,
adrp+add resolves to a static pointer, add sp,# means the value got
built on the stack at runtime.

```
x0 ctx   x1 cipher   x2 engine   x3 key   x4 iv   w5 enc/dec
  |         |                      |       |
  v         v                      v       v
EVP_CipherInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv, -1)
                                            ^       ^
                               adrp+add -> static, found in the ELF
                               add sp,# -> runtime, built on the stack
```

On this dump `libPowerStretch_base.so` decrypts `.xenc` with AES-128-CBC
and a `runtime` key pulled from a device file. That key is not recoverable
from a static dump, full stop, and freya reports exactly that instead of
faking a result. It still hands back the string leads found at the call
site so the next step (pulling the key off a live device) has a target.

## known Transsion formats

| what | envelope | cipher |
|------|----------|--------|
| `*.xenc` (lucid/PowerXtend) | none | AES-128-CBC, device key |
| `*_encry.mnn` (easypic AI models) | 0x30 byte header, then ciphertext | AES, key TBD |

## device identity

```sh
python -m freya info dump
```

Reads every `build.prop`, `default.prop` and `prop.default` in the dump
and prints one key per row, one partition per column. Keys that agree
collapse to one line, keys that differ list each partition. The
differences are the point: brand, SDK, security patch and fingerprint
often disagree between system, vendor and product on Transsion builds,
since vendor stays on the launch release while system gets updated.

## vendor HALs

```sh
python -m freya hals dump
```

Every HAL in the vendor and odm VINTF manifests, with the init service
that serves it. The mark says how the link was made:

```
= hidl  android.hardware.boot@1.2  IBootControl/default
      /vendor/bin/hw/android.hardware.boot@1.2-service
~ hidl  android.hardware.health@2.1  IHealth/default
      /vendor/bin/hw/android.hardware.health@2.1-service
  hidl  android.hardware.audio.effect@7.0  IEffectsFactory/default
      -
```

- `=` an rc `interface` line, or a manifest fragment and rc file pair,
  names this HAL. Exact.
- `~` the service binary is named after the HAL. A guess, a good one.
- blank: no service found. Usually passthrough (loaded into another
  process, `audio.effect` lives inside the audio service) or a binary
  that serves several HALs under one name.

On the itel RS4 dump 58 of 91 HALs resolve. The list is also the
checklist for a GSI or ROM port: every `vendor.transsion.*` and
`vendor.mediatek.*` entry is a HAL some vendor app or service expects.

## vendor blobs

```sh
python -m freya blobs dump --hal fingerprint > proprietary-files.txt
python -m freya blobs dump vendor/bin/hw/android.hardware.health@2.1-service
python -m freya blobs dump --all > proprietary-files.txt
python -m freya blobs dump --all --rest > proprietary-files.txt
```

`--all` walks every HAL that has a serving binary. HALs served by the
same binary share one `# section`, with the rc file and VINTF fragment
listed next to the binary. A lib that two sections pull in moves to
`# shared` at the end, so every path is listed once. A section built
from a binary name match is marked `(guess)`, HALs with no binary go to
stderr. Every other vendor init service (camerahalserver and the like,
which serve nothing freya can link to a HAL) gets a section of its own,
marked `(init service)`, and so does every rc file left, `(init rc)`,
every VINTF fragment no binary serves, `(no binary)`, and every file
`data/blobs.txt` lists under `# always loaded`, such as `vendor/apex/*.apex`.

Besides `DT_NEEDED` and dlopen, a file pulls in what its `/vendor/...`
and `/odm/...` path strings name: a file, every file of a directory
that has no subdirectories, or a printf pattern such as
`thermal_policy_%02d.conf` or `%s_mipi_raw_tuning.so` matched by glob
when at least 8 of its chars are literal. Strings in `.rodata` count
too: one a lib name starts with up to an `_`, also as a path part
(`/sensor/gc02m30_mipi_raw/config_` pulls `gc02m30_mipi_raw_tuning.so`),
the name of a vendor file when only one file has it (`slp_conf`), and a
prefix ending in `_` or `-` (`ecc_list_`). A lib64 lib brings its 32 bit
build along, and a lib brings every other copy of its name (`odm/lib64`
next to `vendor/lib64/mt6855`). Symlinks are followed, also the small
text stubs a dump cloned on Windows keeps in their place. A group stops
at files another group starts from. X6886 dump, 9 s

What nothing in the dump names is counted on stderr, `--rest` lists it
in a last section to review by hand: tuning libs of sensors another SKU
carries, tools only a factory build starts.

```
# android.hardware.light
vendor/bin/hw/android.hardware.lights-service.mediatek
vendor/lib64/android.hardware.light-V2-ndk.so
vendor/lib64/vendor.mediatek.hardware.mtklight-V1-ndk.so
vendor/etc/init/lights-mtk-default.rc
vendor/etc/vintf/manifest/lights-mtk-default.xml

162 group(s), 2573 vendor file(s), 1515 shared, 172 by dlopen, 346 by path, 1350 unreferenced
```

Follows `DT_NEEDED` from the given ELFs (or from the binaries serving
every HAL matching `--hal`) through `vendor/` and `odm/`, bitness kept
apart. stdout is the blob list in the path form LineageOS extract-utils
reads; libs the system partition already provides (LL-NDK, VNDK) and
sonames found nowhere go to stderr.

```
vendor/bin/hw/android.hardware.biometrics.fingerprint@2.1-service
vendor/lib64/libtneclient.so
vendor/lib64/vendor.mediatek.hardware.mtkpower@1.0.so
vendor/lib64/android.hardware.biometrics.fingerprint@2.1.so
vendor/lib64/libtranlog.so
5 vendor file(s), 9 lib(s) from system
```

`--vs other/proprietary-files.txt` prints the difference to a hand kept
list, such as one from the LineageOS tree of a sibling device: `-` for a
file the list has and the closure missed, `+` for one only freya found.
Files the list names that this dump does not carry are only counted.

Libs loaded with `dlopen()` join the closure too: a `.so` name an ELF
carries as a string, the HIDL passthrough `hw/<pkg>@<ver>-impl*.so` of an
interface lib, and the `hw/<id>.<variant>.so` that `hw_get_module` picks
from `ro.hardware.<id>`, `ro.board.platform` and friends.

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

## partitions

```sh
python -m freya fstab dump >> BoardConfig.mk
```

Reads the fstab init picks, `fstab.<ro.board.platform>` in the first
stage ramdisk, and prints the partition lines of a BoardConfig.mk: A/B,
the logical partitions AOSP builds with their fs, metadata, userdata fs,
and the size of `boot`, `vendor_boot` and `dtbo` images found in the
dump. Transsion `tr_*` logical partitions are left out, AOSP does not
build them. The super group name and size are not in the dump.

```
AB_OTA_UPDATER := true
BOARD_SUPER_PARTITION_GROUPS := main
BOARD_MAIN_PARTITION_LIST := system system_ext vendor product odm vendor_dlkm odm_dlkm system_dlkm
BOARD_SYSTEMIMAGE_FILE_SYSTEM_TYPE := erofs
TARGET_COPY_OUT_SYSTEM_EXT := system_ext
...
BOARD_USES_METADATA_PARTITION := true
TARGET_USERIMAGES_USE_F2FS := true
BOARD_BOOTIMAGE_PARTITION_SIZE := 67108864
```

## RAM map

```sh
python -m freya ram dump/vendor_boot/dtb
python -m freya ram dump/vendor_boot/dtb live.fdt
```

Prints the `memory` nodes, every `reserved-memory` region and the nodes
that point at it through `memory-region`, plus the memory bootargs.
X6886:

```
  0x40000000  0x040000000   1024.00 MiB  memory
     dynamic  0x000020000      0.12 MiB  no-map   ccci-dpmaif-nocache-memory  [mediatek,dpmaif-resv-nocache-mem]  in 0x40000000-0x130000000
     dynamic  0x010000000    256.00 MiB  reusable ssmr-reserved-cma_memory  [shared-dma-pool]  <- ssmr
bootargs vmalloc=400M swiotlb=noforce
```

The dump holds the tree before the bootloader touches it. On MediaTek
`memory` is a placeholder and most regions are `dynamic`, LK sizes RAM
and places them at boot. Pull `/sys/firmware/fdt` off a rooted device
and pass it second: lines it adds print with `+`, lines it drops with `-`.

`ram` and `dts` find every devicetree in a file by its header, so a plain
dtb, an Android DT table (`vendor_boot` dtb, `dtbo.img`), dtbs
concatenated back to back or one appended to a kernel all work.

## MMIO map

```sh
python -m freya mmio dump/vendor_boot/dtb --mods dump
```

Every enabled node with a memory mapped `reg`, sorted by base address,
with its compatible, its interrupts and the stock .ko that claims it.
`reg` is translated through each parent `ranges`, children of i2c or spi
buses are left out since their `reg` is a bus address. GIC interrupts
print as `spi`/`ppi` and the number in the tree, others as the controller
name and the first cell. X6886:

```
0x0010217400  0x00000080  i2c@11017000  [mediatek,mt6983-i2c]  irq spi 149  i2c_mt65xx
0x0010450000  0x00000080  ssram1@10450000  [mmio-sram_1]  -
```

## bootloader (MediaTek)

```sh
python -m freya lk dump/lk.img
python -m freya lk dump/lk.img --summary
```

Lists the images packed into an LK partition or a bl2_ext bundle (`lk`,
`bl2_ext`, `aee`, `lk_main_dtb`, `cert1`/`cert2`), each behind a 512 byte
header with magic `0x58881688`, then dumps every `LCM_setting_table` it
finds. That table is the panel init sequence LK sends before the kernel
loads, so a mainline panel driver can take it from the stock bootloader
instead of guessing.

![Figure 3](docs/lcm.svg)

Tables are found by shape, runs of valid 128 byte entries, not by end
marker: stock tables often stop on a zeroed slot because the caller
passes the element count. Each line prints as `dcs` or `gen`, following
MTK `DSI_set_cmdq_V2`, which sends any command byte above `0xaf` as a
generic write. Expect one copy per packed image (`lk`, `bl2_ext`, `aee`).

LK and the kernel panel driver do not always agree. On the RS4 the LK
table lacks two commands the kernel driver sends and uses `53 24` where
the kernel uses `53 2c`. Cross-check with `freya panel` and follow the
kernel copy.

Unisoc devices do not boot through LK, so `lk` does not apply there.
`panel` still works on their panel .ko.

## panel driver

```sh
python -m freya panel vendor_boot/lib/modules/<panel>.ko
python -m freya panel vendor_boot/lib/modules/<panel>.ko lcm_prepare
```

Function names differ per panel vendor, so start without one. It lists
only the functions that do panel work, with their DSI write count:

```
ft8057s_hdp_dsi_vdo_dpt_ctc_120hz_s666ln.ko    td4160_hdp_dsi_vdo_lce_hkc_120hz_s666ln.ko
lcm_panel_init    dsi=260  steps=270           lcm_prepare       dsi=50   steps=73
lcm_prepare       dsi=0    steps=13            lcm_unprepare     dsi=2    steps=12
lcm_unprepare     dsi=4    steps=13            panel_ext_reset   dsi=0    steps=2
```

Two panels on the same phone, two layouts: FocalTech keeps the init
table in `lcm_panel_init`, the TD4160 sends it from `lcm_prepare`.

With a function name it walks that function in order and prints every DSI write, GPIO toggle,
panel I2C write and delay, with the bytes resolved through the module's
relocations. String arguments resolve too, so a `devm_gpiod_get` shows
which DT line (`'reset'`, `'bias'`) it takes.

```
0x007c  devm_gpiod_get(?, 'reset', 7)
0x0088  gpiod_set_value(?, 0, ?)
0x00a0  udelay 5000
0x00bc  devm_gpiod_get_index(?, 'bias', 0)
0x0124  mtk_panel_i2c_write_bytes(0, 20, ?)
```

Decompilers drop calls in these functions: Ghidra lost about 40 of the
DSI writes in the RS4 panel module. A linear trace with relocations does
not. The trade-off is that it does not follow branches:

- `mdelay(90)` compiles to a loop of `udelay(1000)` at one call site and
  prints as a single `udelay 1000`. Check large gaps in the disassembly.
  Unrolled delays merge into one line, `udelay 1000 x10`.
- the `cmd > 0xaf` split often shares one argument setup between the DCS
  and generic calls. The second call prints as
  `gen (other arm of the write above)`, the same write sent the other way.

## layout

```
freya/      ident, scan, hunt, decrypt, verify, info, hals, blobs, mods, bringup, dts, overlay, fstab, ram, mmio, lk, panel, native, cli
native/     C core, one file per job + build.sh
data/       names and paths each module looks for, one txt per module
tests/      self-contained smoke checks
docs/       README figures
```

## scope

Interoperability and defensive RE on firmware you own. Helping Transsion
bringup engineers get a symbol table and a build-config picture out of a kernel
with no public source is squarely in scope. A device-derived key stays
device-derived, freya never invents one to pretend otherwise.
