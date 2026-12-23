---
status: accepted
date: 2026-12-23
---

# Generate the kernel type header from a kernel of the test matrix

## Context and Problem Statement

[ADR 0005](0005-reproducible-kernel-object.md) pins `vmlinux.h`, the header that declares the kernel's types for the eBPF programs, to a file published by the libbpf/vmlinux.h project. That worked while the sensor only read `task_struct`, credentials and the file being executed.

Following a process into its container needs more: the control group a task is in, the tracepoints for groups being created and removed, and the namespaces of the task. The published header does not have them. It is generated from a kernel built with a minimal configuration, without control groups, so `struct cgroup` is only a forward declaration, `task_struct` has no `cgroups` member and the tracepoint types do not exist. The programs do not compile against it.

Where does the header come from, now that it has to describe a kernel configured like the ones the sensor runs on?

## Decision Drivers

* Everything [ADR 0005](0005-reproducible-kernel-object.md) asks for still holds: the object must not depend on the build machine, and a change of header must be a reviewed commit.
* The header must describe a kernel with the features real machines have: control groups, namespaces, security modules.
* Its origin must be something anyone can fetch again and check, not a file from a developer's laptop.
* Maintaining it should not mean copying kernel structures by hand.

## Considered Options

1. Keep the published header and declare the missing types by hand
2. Dump the header from the kernel of the build machine
3. Dump the header from the BTF of a distribution kernel package
4. Dump the header from the BTF of a kernel of the test matrix, named by digest

## Decision Outcome

Chosen option: "Dump the header from the BTF of a kernel of the test matrix, named by digest".

`bpf/vmlinux/x86/vmlinux.h` is generated from the newest kernel the tests run on. `build/vmlinux.sh` boots that kernel image, referenced by its digest, in a VM, copies `/sys/kernel/btf/vmlinux` out and dumps it with `bpftool btf dump ... format c` inside a throwaway container. `bpf/vmlinux/README.md` records the image digest, the kernel release, the checksum of the BTF, the bpftool version and the checksum of the header.

This replaces the "Kernel types" point of ADR 0005. The rest of that record stands: the header is still a committed, pinned file, the build of the object still reads only that file, and CI still rebuilds the object and compares.

### Consequences

* Good, because the header has every type the programs read, with no hand-written declarations to keep in step with the kernel.
* Good, because the header describes a kernel the programs are actually loaded into: the image is the one the newest entry of the matrix pointed to when the header was taken.
* Good, because the origin can be checked. The image digest fixes the kernel, the BTF checksum fixes the input, and running the script again gave the same header byte for byte.
* Good, because taking the newest kernel means a field that exists only in recent kernels is already declared, and fields of old kernels that were renamed or removed are handled the usual CO-RE way, with a local declaration of the old shape.
* Bad, because the header doubles in size, to 2.4 MB. It stays marked as vendored.
* Bad, because regenerating it needs a VM and Docker, and installs bpftool from the distribution at whatever version is current. A different bpftool may order the same types differently, so the version is recorded and a regeneration is reviewed like any other change. The build of the object is not affected: it never runs bpftool.
* Bad, because the kernel images are published by another project, which may remove an old digest. The header and the checksum of the BTF remain in the repository; only the ability to regenerate that exact header would be lost.

### Confirmation

`make vmlinux` regenerates the header and prints the values recorded in `bpf/vmlinux/README.md`; with the recorded image and bpftool version it reproduces the committed file. The `Generated code` job in CI rebuilds the object from the committed header and fails if it differs. The kernel matrix loads that object on every supported kernel.

## Pros and Cons of the Options

### Keep the published header and declare the missing types by hand

* Good, because the origin stays a well-known project.
* Bad, because `task_struct` cannot be extended from outside: a second declaration of it with a `cgroups` member conflicts with the one in the header. Each missing structure would need a renamed copy, kept correct by hand.
* Bad, because the list of hand-written types grows with every hook.

### Dump from the kernel of the build machine

* Good, because it is one command.
* Bad, because it is exactly what ADR 0005 rules out: two machines produce two objects.

### Dump from a distribution kernel package

* Good, because distribution kernels enable everything the sensor reads.
* Bad, because packages are replaced with every update and old versions disappear from the mirrors, and extracting BTF from a package takes more tooling than reading a file in a running kernel.

### Dump from a kernel of the test matrix

* Good, because the image is content-addressed, already part of the project's testing and configured for eBPF work.
* Bad, because of the VM step and the dependency on those images staying available.

## More Information

* Origin and checksums: `bpf/vmlinux/README.md`. Script: `build/vmlinux.sh`.
* Kernel images: <https://github.com/cilium/ci-kernels>
