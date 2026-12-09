# native core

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
