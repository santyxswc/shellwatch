# shellwatch

**English** | [Español](README.es.md)

A runtime security sensor for Linux built on eBPF. Small programs in the kernel capture what processes do; a static Go binary decides what it means.

The goal is to detect reverse shells and privilege escalation by checking invariants of kernel state at the points an attacker cannot avoid (exec, fork, a change of credentials), instead of matching sequences of system calls that have a dozen equivalent spellings.

> **Status: early (v0.1).** The pipeline works end to end: executions are captured in the kernel, delivered in order, recorded and replayed, and the kernel side is tested on six kernel series. The detections are being built on top of it; see [where it is going](#where-it-is-going). Nothing here should be relied on to protect a machine yet.

## Try it

Building needs only Go. The kernel object is committed, so no C compiler is involved.

```console
$ make build
$ sudo bin/shellwatch run
08:14:19.415870 exec pid=69 ppid=60 uid=0 euid=0 comm="ls" file="/bin/ls"
08:14:19.424514 exec pid=70 ppid=60 uid=0 euid=0 comm="sh" file="/bin/sh"
08:14:19.441280 exec pid=71 ppid=70 uid=0 euid=0 comm="uname" file="/usr/bin/uname"
```

Every string that comes from the monitored system is quoted and escaped before it reaches the terminal: a file name cannot repaint the screen or forge a line.

Record what the kernel reports and replay it later, on any machine, without privileges:

```console
$ sudo bin/shellwatch record -o events.jsonl
$ bin/shellwatch replay events.jsonl
$ bin/shellwatch replay -output jsonl events.jsonl
```

A recording is JSON Lines with a format version, written in printable ASCII only, so a hostile file name cannot smuggle a terminal escape or a text-reordering character into it. The reader accepts a line only in the exact form the writer produces, which leaves no room for two tools to read the same line differently. `record` never writes through a path that already exists. Replaying goes through the same code as live events, which is what lets the logic above the kernel be tested in CI with neither a kernel nor root. When the kernel had to drop events because the ring buffer was full, `run` and `record` say so: output with holes must not look complete.

Requirements to run: Linux on x86-64, kernel 5.15 or newer with BTF (`/sys/kernel/btf/vmlinux` exists), and `CAP_BPF` plus `CAP_PERFMON`, or root. `doctor` checks them, and with privileges it also loads the programs, without attaching them, to prove that this kernel's verifier accepts them:

```console
$ sudo bin/shellwatch doctor
[ok]   Architecture             x86-64
[ok]   Kernel release           "6.12.123" is 5.15 or newer
[ok]   Kernel BTF               /sys/kernel/btf/vmlinux exists
[ok]   Capabilities             CAP_SYS_ADMIN is effective
...
[ok]   Sensor programs          the kernel verifier accepts them

The sensor can run here.
```

It exits with status 1 and names the failed check when the sensor cannot run, so a deployment can refuse to start blind instead of finding out later.

## How it is built

- **Facts in the kernel, decisions in user space.** The eBPF programs read kernel state at the instant something happens, where there is no window for the process to change it, and send it up. What is legitimate, what is an exception and how things correlate is decided in Go, where it can be tested and changed without fighting the verifier. [ADR 0003](docs/adr/0003-kernel-user-boundary.md)
- **Invariants at chokepoints, not syscall sequences.** No program hooks a system-call tracepoint. Those do not see 32-bit system calls on x86-64 or operations made through io_uring, and every sequence has equivalents. [ADR 0002](docs/adr/0002-invariants-not-sequences.md)
- **Process identity is pid plus start time.** The kernel reuses pids; the pair is unique while the machine is up.
- **One ordered ring.** Events travel through a BPF ring buffer shared by all CPUs, which keeps a single global order, and losses are counted per kind of event.
- **A reproducible kernel object.** The object embedded in the binary is built by a pinned compiler from pinned headers, and CI rebuilds it and fails on any difference. [ADR 0005](docs/adr/0005-reproducible-kernel-object.md)

All decisions are in [docs/adr](docs/adr/README.md).

## Tested kernels

The kernel programs are loaded and exercised inside virtual machines, on every pull request, on these kernels:

| Series | Version tested on 2026-12-23 |
| --- | --- |
| 5.15 | 5.15.221 |
| 6.1 | 6.1.196 |
| 6.6 | 6.6.166 |
| 6.12 | 6.12.123 |
| 6.18 | 6.18.70 |
| 7.3 | 7.3.10 |

They are the upstream stable kernels published by [cilium/ci-kernels](https://github.com/cilium/ci-kernels), plus the kernel of the CI runner itself. Only what this matrix tests is claimed as supported; distribution kernels with their own patches are not in it yet. [ADR 0001](docs/adr/0001-supported-kernels.md)

## Where it is going

| Detection | What is checked | State |
| --- | --- | --- |
| Direct shell | At every exec and fork: is standard input, output or error a network socket, whatever the binary is called | planned |
| Relayed shell | An interpreter reading commands from a pipe, FIFO, socket pair or pty whose other end is held by a process with a network connection | planned |
| Root without a legitimate path | A transition to uid 0 that is neither the exec of a setuid binary nor a change the old credentials allowed | planned |
| Credential integrity | Credentials that changed without going through the kernel's own commit path | planned |
| Foreign code in a setuid process | A setuid-root process mapping or executing a file that does not belong to root | planned |

Alongside the detections: an evasion matrix that records, technique by technique, what gets past the sensor; a comparison with Falco, Tetragon and Tracee on the same set of attacks; and the measured cost per event.

## Limitations today

- Only executions are reported, with the path as it was given to `execve` (it can be relative) and no arguments yet.
- x86-64 only, and the kernel must expose BTF.
- An attacker who is already root can stop the sensor or detach its programs. It is a sensor, not a guarantee.

## Development

```console
$ make test                  # unit tests, no privileges needed
$ make test-vm KERNEL=6.12   # load and exercise the kernel programs in a VM
$ make generate              # rebuild the kernel object after touching bpf/
$ make lint
```

`make test-vm` uses [vimto](https://github.com/go-vimto/vimto) and QEMU to boot the requested kernel over the host file system; with KVM a run takes a few seconds. `make generate` and the C formatting check run inside the builder image in `build/`, so they need Docker and nothing else. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Responsible use

Run attack tooling only in disposable virtual machines you own, and run the sensor only on systems you are authorised to monitor. Accessing or intercepting systems without permission is a crime in most places; in Colombia, Ley 1273 de 2009.

## License

User space is licensed under [Apache-2.0](LICENSE). The eBPF programs in `bpf/` are dual licensed `GPL-2.0-only OR BSD-2-Clause`, because the kernel only lets GPL-compatible programs call the helpers they need. The headers in `bpf/include` and `bpf/vmlinux` come from other projects and keep their own licenses. [ADR 0004](docs/adr/0004-licensing.md)
