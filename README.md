# freya

[![commits](https://img.shields.io/github/commit-activity/t/putraaxzy/freya?style=flat-square&label=commits&color=000)](https://github.com/putraaxzy/freya/commits/main)
[![contributors](https://img.shields.io/github/contributors/putraaxzy/freya?style=flat-square&color=000)](CONTRIBUTING.md)
[![license](https://img.shields.io/github/license/putraaxzy/freya?style=flat-square&color=000)](LICENSE)

RE toolkit for Transsion (itel / Tecno / Infinix) firmware dumps, built for
your own device and your own dump. Nothing is tied to one model: the asset
and kernel layers work on any Transsion dump, the bootloader and panel
tools on any MediaTek one (Unisoc devices have no LK).

![Figure 1](docs/overview.svg)

A small C core carries the hot loops, with a pure python fallback that
gives the same output. See [docs/native.md](docs/native.md).

## contributors

<a href="CONTRIBUTING.md"><img src="docs/contributors.svg" alt="contributors"/></a>

Patches for any Transsion device are welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md). LLM help is fine with an `Assisted-by`
trailer. Firmware, dumps and keys never go in the repo.

## first hour on a new dump

```sh
python -m freya info dump                     what is this device, really
python -m freya hals dump                     which HALs the vendor serves, from which binary
python -m freya blobs dump --all              proprietary-files.txt for every vendor service
python -m freya fstab dump                    partition lines of BoardConfig.mk
python -m freya mods dump --fw                which blobs the kernel side loads
python -m freya dts dump/dtbo/*.dtb --linux ~/linux --mods dump
python -m freya scan dump --encrypted-only    what the vendor locked up
```

![Figure 2](docs/porting.svg)

Works the same on any itel, Tecno or Infinix dump, nothing is hardcoded.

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

## docs

| topic | |
|-------|-|
| kernel bringup, modules, device tree, dtbo overlay | [docs/kernel.md](docs/kernel.md) |
| identity, HALs, blobs, partitions, SELinux labels | [docs/vendor.md](docs/vendor.md) |
| RAM, reserved-memory and MMIO maps | [docs/memory.md](docs/memory.md) |
| MediaTek LK and panel driver | [docs/mediatek.md](docs/mediatek.md) |
| encrypted assets, known Transsion formats | [docs/assets.md](docs/assets.md) |
| C core and timings | [docs/native.md](docs/native.md) |

## layout

```
freya/      ident, scan, hunt, decrypt, verify, info, hals, blobs, mods, bringup, dts, overlay, fstab, sepolicy, ram, mmio, lk, panel, native, cli
native/     C core, one file per job + build.sh
data/       names and paths each module looks for, one txt per module
tests/      self-contained smoke checks
docs/       per-topic docs and figures
```

## scope

Interoperability and defensive RE on firmware you own. Helping Transsion
bringup engineers get a symbol table and a build-config picture out of a kernel
with no public source is squarely in scope. A device-derived key stays
device-derived, freya never invents one to pretend otherwise.
