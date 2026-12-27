---
status: accepted
date: 2026-12-27
---

# Support arm64 from Linux 6.4, the first kernel there that attaches a program to a kernel function

## Context and Problem Statement

[ADR 0001](0001-supported-kernels.md) left arm64 out and said why in one line: the trampolines that `fentry` programs run from exist there only from 6.0, so it would have another floor. Servers of arm64 are common now, in the clouds and outside them, and a sensor that cannot run on them is not installed on a fleet that has some.

The kernel programs have nothing of x86 in them. No program reads a register or a `struct pt_regs`, none is attached to a system call, and every field of a kernel structure is read through CO-RE. What an architecture changes is which kernels can run them, how that is tested, and what a release has to ship.

What does it mean that shellwatch supports arm64, which is the oldest kernel there, and how much of it is tested?

## Decision Drivers

* The same sources for both architectures. A second copy of a detection is a detection that drifts.
* The object of x86-64 must not change: every measurement and every recording so far was made with it.
* [ADR 0001](0001-supported-kernels.md) says that supported means tested on every pull request. On arm64 the means are fewer: GitHub's arm64 runners have no KVM, so a kernel of arm64 other than the one of the runner can only be emulated.
* A kernel that cannot run the sensor must be told so in a sentence, by `doctor` and at the start, and not with what the verifier or a system call answered.
* What cannot be tested on arm64 must be said, in the README, next to what was.

## Considered Options

1. arm64 from 6.4, with an object of its own built from the same sources and the kernel types of an arm64 kernel
2. arm64 from 6.0, the first kernel with the trampolines
3. arm64 with the same floor as x86-64, 5.15, and the function hooks replaced by kprobes on kernels that cannot attach them
4. One object for both architectures, built from the types of the x86-64 kernel
5. Stay on x86-64

## Decision Outcome

Chosen option: "arm64 from 6.4, with an object of its own built from the same sources", because 6.4 is the first kernel on which the whole sensor attaches on arm64, and below it most of the sensor is missing and not a part of it.

### Why 6.4

Of the 49 programs of the object, 29 are `fentry` or `fexit` programs on a function of the kernel, and the two that refuse an execution are LSM programs, which are attached the same way. The other 18 are typed tracepoints (`tp_btf`) and iterators, which need no trampoline and would work on older kernels.

* The trampolines came to arm64 in 6.0, with commit [`efc9909fdce0`](https://github.com/torvalds/linux/commit/efc9909fdce00a827a37609628223cd45bf95d0b), "bpf, arm64: Add bpf trampoline for arm64". `arch_prepare_bpf_trampoline` is in `arch/arm64/net/bpf_jit_comp.c` of v6.0 and not of v5.19.
* In 6.0 to 6.3 a trampoline can be put only on another BPF program. `bpf_arch_text_poke` of the same file says so in v6.0 and still in v6.3: "Only poking bpf text is supported. Since kernel function entry is set up by ftrace, we reply on ftrace to poke kernel functions", and returns `-ENOTSUPP`. A function of the kernel is patched by ftrace, and ftrace could not call a trampoline directly on arm64.
* That came in 6.4, with commit [`2aa6ac03516d`](https://github.com/torvalds/linux/commit/2aa6ac03516d078cf0c35aaa273b5cd11ea9734c), "arm64: ftrace: Add direct call support". `arch/arm64/Kconfig` of v6.4 selects `HAVE_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` and that of v6.3 does not.
* It is an option of the build and not only a version. The same file selects it only `if DYNAMIC_FTRACE_WITH_ARGS && DYNAMIC_FTRACE_WITH_CALL_OPS`, and the second of those is left out with `CFI_CLANG` and with `CC_OPTIMIZE_FOR_SIZE`. A kernel of 6.4 or newer that was built without it answers as 6.1 does.

So the floor has two parts. The release is compared before anything is loaded: `doctor` fails its kernel check and `run` ends with "Linux "6.1.x" is older than 6.4, the first kernel of this architecture that can". The option cannot be read from a release, and loading the programs does not show it either, because the kernel refuses only when one is attached. So on arm64 `doctor` also attaches a program that does nothing to `commit_creds` and detaches it at once, and a refusal there, or when the sensor starts, is reported as a kernel that takes 6.4 or newer built with `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`. On x86-64 neither is done and nothing changes.

### What supported means on arm64

Less than on x86-64, and the README says how much:

* **On every pull request, on a real arm64 machine:** the unit tests, the kernel tests and the attack corpus on the kernel of GitHub's arm64 runner, and the installation of the Debian package with the service under systemd.
* **On every pull request, emulated on an x86-64 runner:** an arm64 kernel of 6.6, the first long-term series above the floor, and one of 6.1, the last one below it, where the tests check that the sensor refuses to start and says why. Emulation is many times slower than a virtual machine with KVM, so this is two kernels and not the matrix.
* **Not at all:** the escalations of the lab and every test that loads the module of the lab. That module is compiled for the running kernel without its headers, in a way written for x86-64 alone, and it is loaded only in the virtual machines of the tests, which on arm64 would be emulated. On arm64 it refuses to build, and the tests that need it say that they did not run. The detections of a change of credentials are the same programs on both architectures, and on arm64 they are exercised by the kernel tests that need no module.
* **Not at all:** the DaemonSet on a cluster with arm64 nodes, and the comparison with other tools.

The matrix of x86-64 kernels stays the claim of [ADR 0001](0001-supported-kernels.md). For arm64 the claim is the list above and nothing more.

### How it is built

* One line more in `gen.go`: `bpf2go -target arm64`, with the same flags and the same sources, and `bpf/vmlinux/arm64/vmlinux.h` in place of the x86 one. The header comes from the arm64 kernel of the same image, at the same digest, that the x86 one comes from ([ADR 0006](0006-kernel-types-from-the-test-matrix.md)). `make generate` rebuilds both objects and the `Generated code` job compares both.
* The line of x86-64 is untouched, and so is its object: its SHA-256 is the same before and after.
* The Go bindings that bpf2go writes have the same names for both, so no Go code knows which object it loaded. What differs by architecture in Go is one variable, the floor.
* A release builds the program, the archive and the packages of arm64 on the x86-64 runner. It is Go with no C and the kernel object is the committed one, so nothing of arm64 runs there. The image starts from nothing and no command runs while it is built, so the image of arm64 is made the same way, and the tag of a version is a list of the two.

### Consequences

* Good, because there is still one set of sources and one set of detections.
* Good, because nothing that was measured on x86-64 has to be measured again.
* Good, because a kernel that cannot run the sensor is told so before a single program is loaded.
* Bad, because the stock kernels of Debian 12 (6.1) and of Ubuntu 22.04 (5.15) are below the floor on arm64, while both run the sensor on x86-64. Ubuntu 24.04 (6.8) and Debian 13 (6.12) are above it.
* Bad, because the claim on arm64 rests on one distribution kernel and two emulated ones, and on no test of the escalations.
* Bad, because the repository carries a second header of 2.9 MB and a second object.
* Bad, because the release ships programs for arm64 that the release workflow itself never runs. What ran them is the pull request that the tag was made from.

### Confirmation

The jobs `Kernel (runner, arm64)`, `Test (arm64)`, `Lint (arm64)`, `Service (runner, arm64)` and `Kernel (6.1, arm64, emulated)` and `Kernel (6.6, arm64, emulated)` of `.github/workflows/ci.yml`, and `Corpus (runner, arm64)` of `.github/workflows/lab.yml`. `TestTheKernelAgreesWithTheFloor` checks on whatever kernel it runs that the floor and the kernel agree: below it the sensor refuses with the reason and the kernel refuses the attachment by itself, and from it on the attachment works.

What was measured before the first of those jobs ran is in the [README](../../README.md#arm64).

## Pros and Cons of the Options

### arm64 from 6.4, with its own object

* Good, because every hook the sensor has is there.
* Good, because the types the object is compiled against are those of an arm64 kernel, as the x86 object's are those of an x86 one.
* Bad, because it leaves out two long-term series, 5.15 and 6.1, that are still installed.

### arm64 from 6.0

* Good, because it is the number that ADR 0001 gave.
* Bad, because it is wrong for this sensor: on 6.0 to 6.3 not one of its `fentry` programs attaches. It was tried on 6.1, and the kernel refuses.

### arm64 from 5.15, with kprobes below 6.4

* Good, because it reaches the kernels that are installed.
* Bad, because a kprobe reads its arguments from registers, without types, and a `fexit` program that reads the arguments and the result together has no equal there. It is a second implementation of 29 programs, for kernels that go out of use, which [ADR 0001](0001-supported-kernels.md) refused for x86-64 already.
* Bad, because refusing an execution has no fallback at all: an LSM program is attached with a trampoline or not at all.

### One object for both, from the x86-64 types

* Good, because there is one header and one object less.
* Bad, because bpf2go builds an object for a target, and the headers of libbpf are told the architecture; a single object would have to be the x86 one loaded on arm64. It would probably load, since CO-RE moves the offsets, and nobody could say what it was compiled against.

### Stay on x86-64

* Good, because it is no work.
* Bad, because it rules the sensor out wherever a part of the machines is arm64.

## More Information

* The trampoline for arm64: <https://github.com/torvalds/linux/commit/efc9909fdce00a827a37609628223cd45bf95d0b>
* Direct calls of ftrace on arm64: <https://github.com/torvalds/linux/commit/2aa6ac03516d078cf0c35aaa273b5cd11ea9734c>
* `arch/arm64/Kconfig` of v6.3 and of v6.4: <https://github.com/torvalds/linux/blob/v6.3/arch/arm64/Kconfig>, <https://github.com/torvalds/linux/blob/v6.4/arch/arm64/Kconfig>
* `arch/arm64/net/bpf_jit_comp.c` of v6.0: <https://github.com/torvalds/linux/blob/v6.0/arch/arm64/net/bpf_jit_comp.c>
* GitHub's runners and their kernels: <https://github.com/actions/runner-images>. On 2026-12-27 `ubuntu-24.04-arm` ran 7.0.0-1020-azure.
* That the arm64 runners have no KVM: <https://github.com/actions/runner-images/issues/14062>
* Cross-architecture guests in vimto: <https://github.com/go-vimto/vimto#cross-architecture-tests>
