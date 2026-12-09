# contributing to freya

freya is for any Transsion device. A patch is judged on one question.
Does it read the answer out of the dump, or does it assume one model?

## what goes in

- Parsers and reports that work from what is in a dump, such as headers,
  ELF, VINTF, rc files, DT, `.modinfo` and LK tables.
- Fixes with the dump input that broke them, described in the commit.
- Speedups with numbers. Give before and after wall time on a real dump,
  and show the output did not change.

## what stays out

- Firmware, dumps, extracted blobs, decrypted payloads and keys. Not in
  the repo, not in tests, not in issues. Tests build their input in code.
- Values hardcoded for one device, like a partition name, an offset, a
  key or a panel. If a format differs per SoC or per vendor, detect it.
- Claims the tool cannot back up. When freya guesses, the output marks it
  with `~`, `guess` or `?` and the README explains how.
- New dependencies for something the standard library already does.

## code

- Names and paths freya looks for (partitions, props, libs, symbols)
  go in `data/<module>.txt` under a `# section`, not in code.
- Python uses small functions and no docstring essays. The long
  explanation goes in README.md, next to the command it belongs to.
- No `\n` string building for output, print line by line.
- C in `native/` follows kernel coding style, one file per job, with a
  one line comment per exported function.
- Every offset read from a file is checked against its size first.
- Every C helper keeps a python fallback with the same output.
- `sh native/build.sh` must build with no warnings.

## before sending

```sh
rm -f native/fast.dll native/libfast.*
python tests/test_smoke.py      # native=fallback
sh native/build.sh
python tests/test_smoke.py      # native=yes
```

Both runs pass. A new command or parser comes with a smoke test.

## commits

One logical change per commit, and every commit passes the tests. Follow
the shape of the existing history.

```
freya/<module>: short lowercase summary

why the change is needed and what dump input showed it, then the proof
as real output pasted as is

  2085 vendor ELFs   DT_NEEDED + .modinfo == pyelftools

Signed-off-by: Your Name <you@example.com>
```

- The title prefix is the file or area, like `freya/lk`, `native` or `docs`.
- Keep it short and technical, no marketing words and no emoji.
- `Signed-off-by` from `git commit -s` is required. It certifies you may
  submit the code under the MIT license, see developercertificate.org.
- `Co-Authored-By` is fine for people who wrote part of the patch.
- LLM help is allowed. Say so with an `Assisted-by: LLM` trailer. You
  still sign off, so you own the patch and answer for every line.

## pull requests

Rebase on `main` with no merge commits. Name the device and dump the
change was tested on, with brand, model, SoC and Android version. Fold
review fixes into the commits they belong to.

## scope

Interoperability and defensive RE on firmware you own. Requests to break
someone else's device, bypass FRP or carrier locks, or ship vendor keys
are closed.
