# Kernel type definitions

`x86/vmlinux.h` declares the kernel's data structures for the eBPF programs. It is generated from the BTF of a Linux kernel and is not written or edited here.

| | |
| --- | --- |
| Source | <https://github.com/libbpf/vmlinux.h>, file `include/x86_64/vmlinux_6.19.h` |
| Commit | `c32912840154a82205530cd6d498b346ac73a6d1` |
| Generated from | Linux 6.19, x86-64 |
| SHA-256 | `0b19715a3b9d5b3488fe6ade51c4d889d15a322f893ccd13ec030b8f59265df2` |
| License | GPL-2.0, as the kernel it describes |

The file is pinned on purpose: the object the sensor loads into the kernel must not depend on which kernel the build machine happens to run. CO-RE relocations adjust field offsets to the running kernel at load time, so the header only has to name the fields the programs read. See [ADR 0005](../../docs/adr/0005-reproducible-kernel-object.md).

To update it, replace the file with a newer one from the same project, update the commit and checksum above, run `make generate` and commit everything together.
