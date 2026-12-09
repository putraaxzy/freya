# assets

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
