---
status: accepted
date: 2026-12-23
---

# Support x86-64 kernels from 5.15 and claim only what the test matrix covers

## Context and Problem Statement

What an eBPF program may do depends on the kernel it is loaded into: which program types exist, which helpers, what the verifier accepts and how kernel structures are laid out. A sensor that only loads on the developer's kernel is a demo. A sensor that tries to load everywhere spends its effort on fallbacks.

Which kernels and architectures does shellwatch support, and what does "support" mean?

## Decision Drivers

* The design needs BTF-typed tracing programs (`tp_btf`, `fentry`), the BPF ring buffer, `CAP_BPF`, BPF iterators and task-local storage usable from tracing programs. The last of these arrived in 5.11.
* It should run on what people actually have installed: the current long-term-support releases of the main distributions.
* Every kernel that is claimed must be tested automatically. An untested claim is worth nothing in a security tool.
* One person maintains this. Each extra kernel generation and each extra architecture is permanent work.

## Considered Options

1. x86-64, kernel 5.15 or newer, BTF required
2. x86-64, kernel 6.1 or newer, BTF required
3. Kernels from 4.19 or 5.4, with kprobes, a perf buffer and external BTF for kernels that do not ship it
4. Only the newest kernels, to use every recent feature

## Decision Outcome

Chosen option: "x86-64, kernel 5.15 or newer, BTF required", because it is the oldest kernel on which the whole design works without a second code path, and it is the stock kernel of Ubuntu 22.04.

kernel.org ended support for the 5.15 series on 2026-12-01, but distributions that ship it keep maintaining their own builds. If carrying 5.15 turns out to cost more than it is worth, the floor moves to 6.1 in a new record.

"Supported" means exactly one thing: the kernel programs are loaded and exercised on that kernel series by CI on every pull request. The matrix is 5.15, 6.1, 6.6, 6.12, 6.18 and 7.3, taken from the upstream stable kernels published by cilium/ci-kernels, plus the kernel of the CI runner. Anything else may work and is not claimed.

### Consequences

* Good, because there is a single implementation: no perf-buffer fallback, no kprobe fallback for the hooks in use, no out-of-tree BTF.
* Good, because the claim in the README is the CI matrix, not an estimate.
* Bad, because distribution kernels carry patches and backports that the upstream stable kernels do not. RHEL 9 ships a 5.14 with large backports and is not covered. Testing real distribution images comes later and will get its own entry in the matrix.
* Bad, because arm64 is left out. BPF trampolines, which `fentry` and `tp_btf` rely on, only exist there from 6.0, so it would have a different floor.
* Bad, because some conveniences are off limits while 5.15 is in the matrix: for example `bpf_loop` (5.17) and filtering BPF iterators by pid (6.1). Code that wants them needs a fallback or a feature probe.

### Confirmation

The `Kernel (...)` jobs in `.github/workflows/ci.yml` load the programs on each series with `make test-vm` and fail the pull request if any kernel rejects them or reports something wrong. On 2026-12-23 the same object loaded and passed on 5.15.221, 6.1.196, 6.6.166, 6.12.123, 6.18.70 and 7.3.10.

## Pros and Cons of the Options

### x86-64, 5.15 or newer

* Good, because every feature the design needs is present.
* Good, because it includes the stock kernel of Ubuntu 22.04, which is still widely deployed.
* Bad, because the series is past its upstream end of life, and its verifier is the strictest one in the matrix.

### x86-64, 6.1 or newer

* Good, because the verifier is more capable and iterators can be filtered by pid.
* Bad, because it drops the stock kernel of Ubuntu 22.04 for no present need.

### From 4.19 or 5.4, with fallbacks

* Good, because it reaches old enterprise distributions.
* Bad, because it needs a perf buffer, which does not keep a global order of events, kprobes in place of typed tracing programs, and BTF shipped per kernel build. That is a second implementation of the capture layer.

### Only the newest kernels

* Good, because it is the least work.
* Bad, because it would not run on any long-term-support distribution, which is where a sensor is needed.

## More Information

* Kernel releases and end-of-life dates: <https://www.kernel.org/category/releases.html>
* Kernel images used by the matrix: <https://github.com/cilium/ci-kernels>
* Which kernel introduced each program type and helper: <https://docs.ebpf.io>
