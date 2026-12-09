# vendor side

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

## partitions

```sh
python -m freya fstab dump >> BoardConfig.mk
```

Reads the fstab init picks, `fstab.<ro.board.platform>` found anywhere
in the dump, and prints the partition lines of a BoardConfig.mk: A/B,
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

## SELinux labels

```sh
python -m freya blobs dump --all > proprietary-files.txt
python -m freya sepolicy dump proprietary-files.txt >> sepolicy/vendor/file_contexts
```

Finds every `*_file_contexts` in the dump, wherever the dump tool put
it, and labels each listed blob with the vendor and odm ones the way
libselinux does: specs with regex characters first, exact paths after,
the last match wins. Prints the vendor spec lines those blobs hit, as
written, so one `(/.*)?` line covers a whole dir. Specs the platform
`plat_file_contexts` also has are left out. Same labels as `matchpathcon`
on every blob of six dumps.

```
/(system\/vendor|vendor)/bin/hw/tranlog          u:object_r:tranlog_exec:s0
/(vendor|system/vendor)/bin/atcid               u:object_r:atcid_exec:s0
```
