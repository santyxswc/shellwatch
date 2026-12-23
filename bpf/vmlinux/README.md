# Kernel type definitions

`x86/vmlinux.h` declares the kernel's data structures for the eBPF programs. It is generated from the BTF of a Linux kernel and is not written or edited here.

| | |
| --- | --- |
| Kernel | Linux 7.3.10, x86-64, the newest kernel of the test matrix |
| Kernel image | `ghcr.io/cilium/ci-kernels@sha256:04b7aaf16ebae99d14cc74789f533df69ee1cb74e2dee43d5f7409e89dfc9823` (tag `7.3` when it was taken) |
| SHA-256 of its BTF (`/sys/kernel/btf/vmlinux`) | `7624f8df55f3518365c54535abe39bfc92a35a8752312bb8739938574c7908ec` |
| Dumped with | `bpftool btf dump file vmlinux.btf format c`, bpftool v7.5.0 with libbpf v1.5 (Debian package `7.5.0+6.12.122-1`) |
| SHA-256 of `x86/vmlinux.h` | `f51d7462236218b5236fdceccd63d56e63266d130a2de73cb1ce63fe5d03e456` |
| License | GPL-2.0, as the kernel it describes |

The file is pinned on purpose: the object the sensor loads into the kernel must not depend on which kernel the build machine happens to run. CO-RE relocations adjust field offsets to the running kernel at load time, so the header only has to name the types and fields the programs read. It comes from a kernel of the test matrix because that kernel is built with what the sensor reads, control groups and namespaces included, and because the tests boot kernels from the same images on every pull request. See [ADR 0005](../../docs/adr/0005-reproducible-kernel-object.md) and [ADR 0006](../../docs/adr/0006-kernel-types-from-the-test-matrix.md).

## Updating it

```sh
make vmlinux        # boots the kernel in a VM to copy its BTF out, then dumps the header in a container
make generate       # rebuilds the object against the new header
```

`make vmlinux` runs `build/vmlinux.sh`, which names the kernel image by digest. To move to another kernel, change the digest in the script. Then copy what the script prints into the table above and commit the header, this file and the regenerated object together.

The build of the object never runs bpftool: it only reads the committed header. bpftool is installed in a throwaway container when the header is regenerated, and its version is recorded above because a different version may write the same types in a different order.
