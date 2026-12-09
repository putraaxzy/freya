# MediaTek bootloader and panel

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

![Figure 3](lcm.svg)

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
