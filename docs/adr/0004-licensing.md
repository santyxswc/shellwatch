---
status: accepted
date: 2026-12-23
---

# License the eBPF programs as GPL-2.0-only OR BSD-2-Clause and the rest as Apache-2.0

## Context and Problem Statement

The repository contains two kinds of code with different constraints. The eBPF programs are loaded into the kernel, which checks the license string they declare: helpers marked as GPL-only, among them the ones used to read kernel memory and to submit records to a ring buffer, are refused to programs whose license is not GPL-compatible. The user-space program is an ordinary Go binary with no such constraint.

Under which licenses is each part published?

## Decision Drivers

* The kernel must accept the programs, so their declared license has to be one it treats as GPL-compatible.
* The user-space code should be usable in the widest range of projects, with an explicit patent grant.
* Other eBPF projects should be able to reuse the kernel-side code without relicensing questions.
* The licenses of files taken from other projects must be respected and visible.

## Considered Options

1. eBPF programs dual licensed `GPL-2.0-only OR BSD-2-Clause`; everything else Apache-2.0
2. Everything under GPL-2.0-only
3. Everything under Apache-2.0

## Decision Outcome

Chosen option: "eBPF programs dual licensed `GPL-2.0-only OR BSD-2-Clause`; everything else Apache-2.0".

Each file in `bpf/` written for this project starts with `SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)`, and the object declares `Dual BSD/GPL`, one of the strings the kernel accepts as GPL-compatible. The texts are in `bpf/LICENSE.GPL-2.0` and `bpf/LICENSE.BSD-2-Clause`. Everything outside `bpf/` is under the Apache-2.0 text in `LICENSE`.

Files that come from other projects keep their own terms:

* `bpf/include/bpf/` holds headers from libbpf, licensed `LGPL-2.1 OR BSD-2-Clause`.
* `bpf/vmlinux/` holds type definitions generated from the BTF of a Linux kernel, which is GPL-2.0.

The compiled object embedded in the binary is built from these sources. The sources are in the same repository and in every source archive, at the tag of each release.

### Consequences

* Good, because the kernel accepts the programs and the choice of GPL or BSD is left to whoever reuses them, which is the convention in libbpf, Cilium and Tetragon.
* Good, because user space carries no copyleft obligation and has a patent grant.
* Bad, because a single repository with three sets of terms needs care: every file states its license and vendored directories document where they came from.

### Confirmation

Every C file under `bpf/` carries an SPDX identifier. The READMEs in `bpf/include` and `bpf/vmlinux` record the origin, the exact upstream commit and the checksum of each vendored file.

## Pros and Cons of the Options

### Dual license for eBPF, Apache-2.0 for the rest

* Good, because each part gets the license its constraints call for.
* Bad, because of the bookkeeping.

### Everything under GPL-2.0-only

* Good, because there is one license.
* Bad, because it makes the user-space code, which nothing forces to be GPL, harder to adopt.

### Everything under Apache-2.0

* Good, because there is one license.
* Bad, because the kernel does not treat Apache-2.0 as GPL-compatible and would refuse the programs the helpers they need.

## More Information

* The license strings the kernel accepts: `include/linux/license.h` in the kernel tree.
* Kernel documentation, "eBPF licensing": <https://docs.kernel.org/bpf/bpf_licensing.html>
