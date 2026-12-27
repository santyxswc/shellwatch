# Kernel type definitions

`x86/vmlinux.h` and `arm64/vmlinux.h` declare the kernel's data structures for the eBPF programs, one for the object of each architecture. They are generated from the BTF of a Linux kernel and are not written or edited here.

| | `x86/vmlinux.h` | `arm64/vmlinux.h` |
| --- | --- | --- |
| Kernel | Linux 7.3.10, x86-64, the newest kernel of the test matrix | Linux 7.3.10, arm64, from the same image |
| Kernel image | `ghcr.io/cilium/ci-kernels@sha256:04b7aaf16ebae99d14cc74789f533df69ee1cb74e2dee43d5f7409e89dfc9823` (tag `7.3` when it was taken) | the same: the digest is the one of the list, which holds the kernel of both architectures |
| SHA-256 of its BTF (`/sys/kernel/btf/vmlinux`) | `7624f8df55f3518365c54535abe39bfc92a35a8752312bb8739938574c7908ec` | `af5d66ce163573775e7575b1e1576615651203fc0d6c810ee5a71826cdbacc91` |
| Dumped with | `bpftool btf dump file vmlinux.btf format c`, bpftool v7.5.0 with libbpf v1.5 (Debian package `7.5.0+6.12.122-1`) | the same |
| SHA-256 of the header | `f51d7462236218b5236fdceccd63d56e63266d130a2de73cb1ce63fe5d03e456` | `4e6c8d9a45bbd51b66e5ff239af51d3d488e3a4fe6cb21533c1ab51a296ace1a` |
| License | GPL-2.0, as the kernel it describes | the same |

The files are pinned on purpose: the object the sensor loads into the kernel must not depend on which kernel the build machine happens to run. CO-RE relocations adjust field offsets to the running kernel at load time, so a header only has to name the types and fields the programs read. Each comes from a kernel of the test matrix because that kernel is built with what the sensor reads, control groups and namespaces included, and because the tests boot kernels from the same images on every pull request. See [ADR 0005](../../docs/adr/0005-reproducible-kernel-object.md) and [ADR 0006](../../docs/adr/0006-kernel-types-from-the-test-matrix.md).

## Updating it

```sh
make vmlinux                      # boots the kernel in a VM to copy its BTF out, then dumps the header in a container
make vmlinux VMLINUX_ARCH=arm64   # the same for arm64
make generate                     # rebuilds the objects against the new headers
```

`make vmlinux` runs `build/vmlinux.sh`, which names the kernel image by digest. To move to another kernel, change the digest in the script and regenerate both headers, so that the two objects are built from the types of the same kernel. Then copy what the script prints into the table above and commit the headers, this file and the regenerated objects together.

The kernel of the architecture that is not the one of the machine is emulated, which takes `qemu-system-aarch64` on x86-64. It cannot run the programs of the machine either, so the script gives it a BusyBox image, named by digest, for the shell and the `cp` that copy the BTF out.

The build of the objects never runs bpftool: it only reads the committed headers. bpftool is installed in a throwaway container when the header is regenerated, and its version is recorded above because a different version may write the same types in a different order.
