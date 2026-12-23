---
status: accepted
date: 2026-12-23
---

# Commit the kernel object and build it with a pinned toolchain

## Context and Problem Statement

The Go binary embeds a compiled eBPF object. That object is the part of the sensor that runs inside the kernel, so anyone auditing a release needs to know it is what the C sources produce.

The usual recipe works against that. The kernel type definitions (`vmlinux.h`) are typically dumped from whatever kernel the build machine is running, the libbpf headers come from whatever the distribution installed, and the compiler is whichever clang is on the path. Two machines then produce two different objects from the same commit, and neither can be checked against the other.

How is the kernel object built so that it can be reproduced and verified?

## Decision Drivers

* The same commit must produce the same object on a developer's machine and in CI, byte for byte.
* Building the binary should need only Go, so that it can be built and audited without an eBPF toolchain.
* A change in the compiler or in a header must be a visible, reviewed change, not a side effect of updating a laptop.
* Formatting checks must not depend on the machine either.

## Considered Options

1. Generate everything at build time on each machine
2. Commit an object built on a developer's machine
3. Pin the toolchain and the headers, commit the output and let CI rebuild and compare
4. Download a prebuilt object at run time

## Decision Outcome

Chosen option: "Pin the toolchain and the headers, commit the output and let CI rebuild and compare".

* **Compiler.** The object is compiled only inside the image described by `build/Dockerfile`: an official Go image referenced by digest, with clang, llvm-strip and clang-format 19.1.7 installed at an exact package version. If that version disappears from the distribution, the image fails to build instead of picking another.
* **Kernel types.** `bpf/vmlinux/x86/vmlinux.h` is a fixed file taken from the libbpf/vmlinux.h project at a recorded commit, generated from a 6.19 kernel, with its checksum noted next to it. It is never regenerated from the running kernel.
* **libbpf headers.** The five headers the programs include are vendored in `bpf/include/bpf` from the libbpf v1.8.0 tag, with their checksums.
* **Output.** The object and the Go bindings that `bpf2go` writes are committed. `make generate` rebuilds them inside the image; `make check-generate` fails if the result differs from what is committed, and CI runs it on every pull request.
* **Formatting.** `make lint-c` and `make fmt-c` use the clang-format of the same image.

### Consequences

* Good, because `go build` works with nothing but Go, and the object in a release can be reproduced from its tag with Docker alone.
* Good, because a compiler or header update is a commit that changes a pinned version and, in the same diff, the object it produces.
* Good, because CO-RE makes the age of `vmlinux.h` mostly irrelevant: offsets are relocated against the BTF of the kernel the object is loaded into. The header only has to name the fields that are read.
* Bad, because a 1.2 MB generated header lives in the repository. It is marked as vendored so it does not distort the language statistics.
* Bad, because a field that only exists in kernels newer than 6.19 is not in the header and has to be declared by hand until the header is updated.
* Bad, because regenerating needs Docker and a few tens of seconds, which is slower than calling clang directly.

### Confirmation

The `Generated code` job in CI runs `make check-generate`. A release is built by `go build` from the committed object, after that job has passed on the same commit.

## Pros and Cons of the Options

### Generate at build time on each machine

* Good, because nothing generated is committed.
* Bad, because every build needs clang, libbpf headers and a kernel with BTF, and no two builds are comparable.

### Commit an object built on a developer's machine

* Good, because `go build` needs only Go.
* Bad, because nobody else can reproduce the object, so it has to be trusted.

### Pin, commit and compare in CI

* Good, because it gives a Go-only build and a verifiable object.
* Bad, because of the vendored files and the slower regeneration.

### Download a prebuilt object at run time

* Good, because the binary could pick an object per kernel.
* Bad, because a security sensor that fetches the code it loads into the kernel at run time adds a supply chain it does not need.

## More Information

* Origin and checksums of the vendored files: `bpf/vmlinux/README.md` and `bpf/include/README.md`.
* libbpf/vmlinux.h: <https://github.com/libbpf/vmlinux.h>
