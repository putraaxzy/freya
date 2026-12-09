# memory and MMIO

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
