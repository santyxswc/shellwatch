# libbpf headers

`bpf/` holds the headers of [libbpf](https://github.com/libbpf/libbpf) that the eBPF programs include. They are copied unchanged, so the build does not depend on the libbpf version a distribution installs.

| | |
| --- | --- |
| Source | <https://github.com/libbpf/libbpf>, directory `src/` |
| Version | v1.8.0, commit `85c0d575a447651bbeb8e2376eacd64c30dce9a6` |
| License | `LGPL-2.1 OR BSD-2-Clause`, stated at the top of each file |

| File | SHA-256 |
| --- | --- |
| `bpf_core_read.h` | `ffd0d663cb7f3a5c243c7dfc13313438bb83c73d6646da92ef1e912a8d5d9e35` |
| `bpf_endian.h` | `64b77c97b089ca06203d0451407844fe93933b4e36e7315a294745fa29d058fb` |
| `bpf_helper_defs.h` | `aefe156d997a6231be5798e963abb6aa507fc8dabdaf0dffdf478f43e6841070` |
| `bpf_helpers.h` | `04575f99655917175eef6f44ecc50c081f4e4bfe9b1242d5ecc82f2a57cb3865` |
| `bpf_tracing.h` | `84f497bcc97544189255ded585b11f82442fc4f518cf56f6adc4b9d1575756d7` |

To update them, copy the same files from a newer libbpf tag, update the version and checksums above, run `make generate` and commit everything together. See [ADR 0005](../../docs/adr/0005-reproducible-kernel-object.md).
