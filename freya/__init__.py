# SPDX-License-Identifier: MIT
"""
freya - RE toolkit for Transsion (itel/Tecno/Infinix) firmware dumps.

Scope is your own device, your own dump. Two jobs.

  1. asset layer   find encrypted blobs, pin the cipher, recover a static
                   key when one exists, decrypt once the key is known.
  2. kernel layer  Transsion ships no public source for its GKI kernels.
                   pull what bringup actually needs straight out of the
                   boot image instead, symtab, build config, hook surface.

    dump/
      bootRE/boot.elf -----> bringup.symbols()  kallsyms replacement
      bootRE/ikconfig -----> bringup.config()   LTO/CFI/module-sig flags
      vendor/lib64/*.so ---> hunt.analyze()      EVP call sites, keys
      product/etc/*.xenc -> decrypt.xenc()       once key is known

Module map.
    ident    header + entropy -> file type, encrypted or not
    scan     walk a dump tree, flag encrypted blobs and crypto ELFs
    hunt     static aarch64 crawl of vendor .so, EVP sites, key origin
    decrypt  AES/RC4/XOR backends, Transsion envelope unwrap
    verify   plaintext sniff, confirms a decrypt actually landed
    info     build.prop identity, one partition per column
    hals     VINTF HALs and the init service serving each
    blobs    DT_NEEDED closure over vendor/odm, proprietary-files.txt ready
    mods     .ko inventory: DT compatibles, deps, firmware, vermagic
    bringup  ikconfig + ELF symtab -> kernel bringup report
    dts      dtb decompile, compatible inventory vs mainline bindings
    overlay  apply a dtbo overlay to a base dtb, as the bootloader does
    fstab    BoardConfig.mk partition lines from the fstab init picks
    sepolicy file_contexts lines for blobs, matched the libselinux way
    ram      memory, reserved-memory and their users from a dtb
    mmio     MMIO windows and IRQs per DT node, with the stock .ko
    lk       MTK LK images, LCM_setting_table panel init tables
    panel    DSI/GPIO/delay sequence of a stock panel .ko
    native   ctypes bridge to native/fast.c, falls back to pure python
"""
__version__ = "0.1.0"
