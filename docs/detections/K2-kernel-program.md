# K2: kernel-program

## Goal

Find a process that loads a BPF program that can see or change the whole machine: one that runs inside the functions of the kernel, or on the path of every packet. Implants are written as such programs. They hide files and processes, read what others type, change what a program reads, and wait for a packet from their operator, and they need no module.

## ATT&CK

- [T1014](https://attack.mitre.org/techniques/T1014/), Rootkit

ATT&CK has no technique for the load of a BPF program. This is the closest one: it is what such a program is loaded for.

## Strategy

When the kernel takes a BPF program, read its type. The type is what the program can be attached to, and the kernel holds it to that. A type for one socket or one control group sees what belongs to whoever attaches it, and raises nothing. A type for the kernel or for the network of the machine is the finding, whoever loads it. No loader is named, and the name of the program decides nothing ([ADR 0027](../adr/0027-code-in-the-kernel-is-the-kernels-own-or-is-reported.md), [`kernelprogram.go`](../../internal/app/detect/kernelprogram.go)).

## Technical context

- The program is noted when the verifier has accepted it (`bpf_prog_kallsyms_add`) and reported when the kernel is about to hand its descriptor to the task that loaded it (`security_bpf_prog`). A program that the verifier refuses is not reported.
- A program with several functions is one program, and one report.
- A task that asks for a descriptor of a program that somebody else loaded is not a load.
- Nothing is raised for `socket_filter`, the `cgroup_*` types, `sock_ops`, `sk_skb`, `sk_msg`, `sk_reuseport`, `lirc_mode2` and `syscall`.
- `medium` for `kprobe`, `tracepoint`, `raw_tracepoint`, `perf_event`, `tracing` (fentry, fexit, iterators), `lsm`, `struct_ops` and `ext`, and for `xdp`, `sched_cls`, `sched_act`, the `lwt_*` types, `flow_dissector`, `sk_lookup` and `netfilter`.
- A type that the sensor does not know is `medium`. Only what is known to be narrow is left alone.
- `high` when somebody other than root can change the file of the program that loaded it, or when the process is in a container.
- The alert carries the number of the program, its type, the name that its loader gave it and the function of the kernel that it says it is for. The last two are the choice of the loader.
- The programs of the sensor itself are not reported. It is told its own process id and pid namespace before it is loaded.
- A tool that loads forty programs is one incident and one alert.
- With `-block` nothing is refused because of this rule.

## Blind spots

- A classic filter, given to a socket with `SO_ATTACH_FILTER`. It is not loaded as a program. BPFDoor waits behind one.
- A program of a narrow type that is attached where it sees more: a socket filter on a socket that receives every packet of the machine, or a control group program on the root group. Where a program is attached is not looked at.
- A program that was loaded before the sensor started, and one that is pinned in the BPF file system and attached later by another process.
- A program that a tool with an exception loads for somebody else. An exception for `bpftool` or `bpftrace` covers whatever they are told to load.
- A loader that injects itself into the process of the sensor. The sensor reports nothing about its own process.
- What the program does. A tracing program that only counts and one that writes to the memory of other processes are both `medium`.

See [evasion.md](../evasion.md#code-in-the-kernel).

## False positives

- Every tool that traces the kernel: `bpftrace`, the tools of `bcc`, `perf` with BPF, Falco, Tetragon, Tracee, Datadog and other agents. `medium`, once for each run of the tool.
- Network software that puts programs on devices: Cilium, Calico with its BPF data plane, Katran, and `tc` or `ip` when they are given a program. `medium`, or `high` from a pod.
- systemd, on a kernel that runs the BPF security module, when a unit restricts file systems: it loads one program for a security hook. Read in the source of systemd and not measured.
- An agent of that kind that runs as a pod: `high`, because it is in a container.

Write an [exception](../exceptions.md#exceptions-for-kernel-code) that names the tool, in the service or the pod where it runs.

## Validation

```console
$ make test                    # kernelprogram_test.go
$ make test-vm KERNEL=6.12     # kernelcode_kernel_test.go
$ make lab KERNEL=6.12         # the loads, with the attack corpus and the benign suite
```

- Unit: `TestEveryKnownTypeOfProgramHasAReach`, `TestWhichProgramsAreAFinding`, `TestTheAlertOfK2CarriesTheProgram`, `TestProgramsThatSeeOnlyTheirOwnRaiseNothing`, `TestTheProgramsOfOneLoaderAreOneIncident`, `TestAnExceptionForKernelCodeNamesTheProgramThatLoads`.
- Kernel: `TestABPFProgramIsReportedOnceTheKernelTakesIt`, `TestAskingForAProgramThatIsThereIsNotALoad`, `TestTheProgramsOfTheSensorItselfAreNotReported`, `TestAKernelProgramRaisesAnAlertByWhatItCanSee`, `TestASocketFilterOfAnOrdinaryUserRaisesNothing`, `TestAnExceptionForTheLoaderSilencesKernelCode`, `TestASensorThatRefusesLetsKernelCodeIn`.
- Must alert: [`python-bpf-kprobe`](../../test/corpus/loads/python-bpf-kprobe.sh), [`python-bpf-xdp`](../../test/corpus/loads/python-bpf-xdp.sh), [`bpf-by-a-program-of-a-user`](../../test/corpus/loads/bpf-by-a-program-of-a-user.sh).
- Benign: [`cgroup-device-program`](../../test/corpus/loads/cgroup-device-program.sh), [`socket-filter-program`](../../test/corpus/loads/socket-filter-program.sh).
- Missed, and measured: [`classic-socket-filter`](../../test/corpus/loads/classic-socket-filter.sh), [`sniff-with-a-socket-filter`](../../test/corpus/loads/sniff-with-a-socket-filter.sh).

## Priority

- `high`: a program for the kernel or for the network of the machine, loaded by a program that somebody other than root can change, or from a container.
- `medium`: a program for the kernel or for the network of the machine, or of a type that the sensor does not know.

`medium` alerts that say exactly the same are written three times and then only counted ([alerts.md](../alerts.md#the-same-alert-again)).

## Response

A BPF program stays in the kernel for as long as something holds it: a descriptor, an attachment, or a file in the BPF file system. It can outlive the process that loaded it.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line. Keep the copy on another machine.
2. Read `shellwatch.reasons` and `shellwatch.bpf_program`: its number, its type, its name and what it is for. Then `process.executable`, `process.command_line`, `process.user.id`, `shellwatch.lineage` and `container.id`.
3. Is the loader a tool that this machine is known to run, started by whoever is known to start it? Compare the inode of `process.executable` with the file on disk. If it is, write an exception or stop here.
4. If not, look at the program while it is there, as root: `bpftool prog show id N` with the number, then `bpftool prog dump xlated id N`, `bpftool link show`, `bpftool net show`, and the pinned files under `/sys/fs/bpf`. A program that hides things can hide itself from these too.
5. Copy the file of the loader, and take its hash. Do not run it.
6. Isolate the machine or the container from the network, from outside it where possible.
7. Find what brought the loader and who became root: the processes of `shellwatch.lineage`, and earlier lines of P1 to P5 in the same incident.
8. Then stop the loader, and check that the program is gone. If the machine cannot be trusted to say so, rebuild it.
