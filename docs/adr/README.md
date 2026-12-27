# Architecture decision records

Decisions that shape shellwatch, written in the [MADR](https://adr.github.io/madr/) format. Each record states the problem, the options that were considered, the choice and what it costs.

| ADR | Decision |
| --- | --- |
| [0001](0001-supported-kernels.md) | Support x86-64 kernels from 5.15 and claim only what the test matrix covers |
| [0002](0002-invariants-not-sequences.md) | Detect with invariants of kernel state at chokepoints, not with sequences of system calls |
| [0003](0003-kernel-user-boundary.md) | Capture facts in the kernel and decide in user space |
| [0004](0004-licensing.md) | License the eBPF programs as GPL-2.0-only OR BSD-2-Clause and the rest as Apache-2.0 |
| [0005](0005-reproducible-kernel-object.md) | Commit the kernel object and build it with a pinned toolchain |
| [0006](0006-kernel-types-from-the-test-matrix.md) | Generate the kernel type header from a kernel of the test matrix, named by digest |
| [0007](0007-direct-shell-is-a-state-of-the-standard-descriptors.md) | A direct shell is any internet socket on a standard descriptor that is not listening, whatever the program is called |
| [0008](0008-one-alert-per-incident.md) | Group signals into incidents rooted at a process, and alert when one opens or gets worse |
| [0009](0009-exceptions-by-file-identity.md) | An exception names a program by the identity of its executable and by where it runs |
| [0010](0010-the-other-end-of-a-file-is-asked-for.md) | The other end of a file is asked for when it is needed, and the answer is an event |
| [0011](0011-a-relayed-shell-is-a-shell-whose-two-sides-lead-to-a-connection.md) | A relayed shell is a shell started to read its commands from a pipe or a terminal whose two sides lead to a connection |
| [0012](0012-a-privilege-is-judged-by-the-credentials-it-came-from.md) | A privilege is judged by the credentials it came from, not by the program that has it |
| [0013](0013-credentials-are-compared-with-the-last-ones-installed.md) | Credentials are compared with the last ones that were installed on the task |
| [0014](0014-every-hook-is-attached-twice-and-checked.md) | Every hook of the life of a process is attached twice, and checked |
| [0015](0015-code-with-given-privileges-must-be-of-root.md) | The code that runs with privileges given by a program must be of root |
| [0016](0016-a-program-that-gives-root-must-be-under-the-control-of-root.md) | A program that gives root away must be under the control of root |
| [0017](0017-the-kernel-may-only-start-what-it-was-set-up-to.md) | The kernel may only start by itself the programs it was set up to start |
| [0018](0018-alerts-for-other-tools-use-the-elastic-common-schema.md) | Alerts for other tools use the Elastic Common Schema |
| [0019](0019-the-sensor-gives-up-its-privileges-once-it-watches.md) | The sensor gives up its privileges once it watches |
| [0020](0020-equal-alerts-are-counted-after-the-third.md) | Equal alerts that are not urgent are counted after the third |
| [0021](0021-a-program-in-a-container-is-named-by-the-file-of-its-layer.md) | A program in a container is named by the file of its layer |
| [0022](0022-a-copy-of-a-shell-is-told-by-its-size.md) | A copy of a shell is told by its size |
| [0023](0023-a-shell-on-a-connection-can-be-refused-before-it-runs.md) | A shell on a connection can be refused before it runs |
| [0024](0024-alerts-are-also-written-as-detection-findings-of-ocsf.md) | Alerts are also written as Detection Findings of OCSF |
| [0025](0025-a-pod-is-named-from-the-files-of-its-node.md) | A pod is named from the files of its node |
| [0026](0026-a-program-that-runs-is-a-file-with-a-name.md) | A program that runs is a file with a name |
| [0027](0027-code-in-the-kernel-is-the-kernels-own-or-is-reported.md) | Code in the kernel is the kernel's own, or is reported |
| [0028](0028-the-files-of-the-accounts-change-the-way-a-system-changes-them.md) | The files of the accounts change the way a system changes them, or it is reported |
| [0029](0029-arm64-from-the-first-kernel-that-attaches-to-a-function.md) | Support arm64 from Linux 6.4, the first kernel there that attaches a program to a kernel function |

A record is not edited once accepted, except to fix errors. A decision that changes gets a new record that supersedes the old one.
