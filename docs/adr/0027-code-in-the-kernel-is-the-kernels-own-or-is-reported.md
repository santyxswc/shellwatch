---
status: accepted
date: 2026-12-26
---

# Code in the kernel is the kernel's own, or is reported

## Context and Problem Statement

Eight detections look at processes: a shell on a connection, root that the rules do not give, a program with no name. An intruder who is root does not need any of that again. They put code of their own into the kernel, and from there they hide processes and files, read what others type and wait for orders. There are two ways in that the kernel offers by design: a module, and a BPF program. The plan called the next detection "loading of modules and of BPF programs by something that is not expected to do it".

"Not expected" is a list of names waiting to be written: `modprobe` is expected, `insmod` in a shell is not, `bpftool` is a tool and `python3` is not. A name is the choice of whoever starts the program, and [ADR 0002](0002-invariants-not-sequences.md) asks for something that holds whatever the technique is.

What is true of the code that a system puts into its own kernel in its ordinary work, and false of what an intruder puts there?

## Decision Drivers

* An invariant, and not a list of loaders, of modules or of names of programs.
* A system loads modules at every boot and a container runtime loads a BPF program for every container. A detection that speaks every time is not acceptable above `low`, and should say nothing.
* A socket filter that an ordinary user loads must not be noise.
* The report comes after the kernel has accepted the code, and not for an attempt.
* The same hooks on the six kernels of the matrix, attached twice ([ADR 0014](0014-every-hook-is-attached-twice-and-checked.md)).
* The sensor loads BPF programs itself, and must not report them.
* It only reports. `-block` refuses nothing because of it.
* The eight detections must say exactly what they said.

## Considered Options

1. Report every load by a program that is not on a list of loaders
2. Report the system calls `init_module`, `finit_module` and `bpf` when they are entered
3. Ask the kernel what it says about a module it took and which file it read, and ask what a BPF program it took can be attached to
4. Read what the code does: the helpers a BPF program calls, the symbols a module uses

## Decision Outcome

Chosen option: "Ask the kernel what it says about a module it took and which file it read, and ask what a BPF program it took can be attached to".

They are two rules, because they are two questions with two different answers. K stands for kernel code. `K1` is the ninth detection, `foreign-module`. `K2` is the tenth, `kernel-program`.

### K1: a module is the kernel's own, and comes from where its modules are kept

**The invariant.** The modules of a system came with its kernel. They are files of root under a directory with the name of the release of that kernel, inside one called `modules`, and the tools that load them look nowhere else. The kernel itself marks a module that was not built with it, and one that has no signature it trusts. A module that the kernel holds nothing against, read from a file of root that is kept there, is the kernel's own. Anything else is the finding.

**What the kernel says.** Three hooks, each attached twice:

* `module_load`, the tracepoint. It fires once the kernel has checked the module, placed it and applied its marks, and before the code of the module runs. It fires in the task that asked. The name, the marks (`taints`) and whether the kernel verified a signature are read there. A module that the kernel refuses never gets to it.
* `security_kernel_read_file`, when the kernel reads the file that `finit_module` was given. The identity of the file, its owner and mode, whether it has a name, and the directories above it are noted on the task.
* `security_kernel_load_data`, when `init_module` hands the module over from the memory of the process. It is noted that there is no file.

The walk up the directories goes to the root and crosses mounts. It notes two things. Whether a directory with the name of the release of the running kernel is inside one called `modules`. And the first directory on the way that somebody other than root can write to: a tree of that shape under `/tmp` is told apart by it.

**How bad.**

| What the kernel says | Severity |
| --- | --- |
| It verified a signature on the module, and the module was not forced in | nothing |
| No mark, read from a file of root that is kept with the modules of the kernel | nothing |
| A mark, read from a file of root that is kept with the modules of the kernel | `low` |
| No mark, handed over from memory | `low` |
| A mark, handed over from memory, or the sensor did not see where it came from | `medium` |
| Read from a file with no name, a file that is not of root, a file under a directory that others can write to, or a file that is not kept with the modules of the kernel | `high` |
| Any of the findings above, when the process is in a container | `high` |

The marks that count are three: not built with the kernel (out-of-tree), no signature that the kernel trusts, and forced in against its version.

`low` is what a driver that DKMS built on the machine looks like where modules are not signed. It is counted after the third ([ADR 0020](0020-equal-alerts-are-counted-after-the-third.md)), and the name of the module is part of what must be equal.

### K2: a BPF program sees only what belongs to whoever loaded it

**The invariant.** What a BPF program can be attached to is its type, and the kernel holds it to that. A program for a socket sees the packets of that socket. A program for a control group sees the processes of that group. A service filters its own traffic with them, systemd the devices of each unit, a container runtime those of each container. A program for the functions of the kernel, its tracepoints or its security hooks reads the memory of the kernel and of every process, and one for a network device sees every packet of the machine. That is the finding: a program that can see more than what is its loader's.

The kernel draws nearly the same line when it decides which capability a type needs.

**What the kernel says.** Two hooks, each attached twice:

* `bpf_prog_kallsyms_add`. `bpf(BPF_PROG_LOAD)` calls it once the verifier has accepted the program. The program is noted on the task.
* `security_bpf_prog`. The kernel calls it when it is about to hand the task a descriptor for a program, which is the last thing a load does. If the program is the one noted, it is reported, with its number, its type, its name and the function it says it is for.

The second hook is there for the number of the program. Kernel 6.12.123 had not given the program its number yet at the first hook.

**How bad.**

| The type of the program | Severity |
| --- | --- |
| For a socket or a control group: `socket_filter`, `cgroup_*`, `sock_ops`, `sk_skb`, `sk_msg`, `sk_reuseport`, `lirc_mode2`, `syscall` | nothing |
| For the kernel: `kprobe`, `tracepoint`, `raw_tracepoint`, `perf_event`, `tracing`, `lsm`, `struct_ops`, `ext` | `medium` |
| For the network of the machine: `xdp`, `sched_cls`, `sched_act`, `lwt_*`, `flow_dissector`, `sk_lookup`, `netfilter` | `medium` |
| A type that the sensor does not know | `medium` |
| Any of the three above, when somebody other than root can change the program that loaded it, or when the process is in a container | `high` |

`medium` and not more, because a tool that watches a machine loads the same types that an implant does, and the kernel cannot tell them apart. An [exception](../exceptions.md#exceptions-for-kernel-code) names the tools that a machine is known to run.

### The sensor itself

The kernel side is told, before it is loaded, the process id of the sensor and the pid namespace that it is in. The two hooks of K2 report nothing for that process. It is asked through the namespace, so that a sensor in a pod with a pid namespace of its own is recognised as well. That case was not tested. `TestTheProgramsOfTheSensorItselfAreNotReported` loads the whole sensor a second and a third time, the third with `-block`, and a program by hand, and checks that none is reported while that of another process is.

### What it does not change

It only reports. No hook of this decision can refuse anything, and `TestASensorThatRefusesLetsKernelCodeIn` checks that a sensor with `-block` lets a module and a program in and refuses nothing.

Two new kinds of event, `module` and `bpf`. The format of a recording stays 7: a recording from before has none of them, and reads as it did. The three recordings of the repository replay to the same bytes.

`baseline` lists the program that loaded and proposes nothing, as for X1: only a person can say that a loader does it by design.

### ATT&CK

K1 is [T1547.006](https://attack.mitre.org/techniques/T1547/006/), Kernel Modules and Extensions, and [T1014](https://attack.mitre.org/techniques/T1014/), Rootkit. K2 is T1014 alone. ATT&CK has no technique for the load of a BPF program. T1014 is the closest: it is what such a program is loaded for. [T1205.002](https://attack.mitre.org/techniques/T1205/002/), Socket Filters, is about the classic filters, which this decision does not see.

### Consequences

* Good, because nothing is raised for the modules that a system loads at boot, for the BPF programs of systemd and of a container runtime, or for a socket filter of any user.
* Good, because the place of a module is judged by who controls every directory above it, and not by its path.
* Good, because a module that is handed over from memory, or from a file with no name, is told from one that `modprobe` loads without knowing the name of any loader.
* Bad, because on a kernel that verifies no signatures the mark "not built with the kernel" is what the module says about itself. A module that says it is the kernel's own, in a file of root that is kept with the others, raises nothing. Root can make that. It is in [evasion.md](../evasion.md#code-in-the-kernel).
* Bad, because every tool that traces the kernel is `medium` until an exception names it: `bpftrace`, `bcc`, Falco, Tetragon, Cilium.
* Bad, because a classic filter given to a socket with `SO_ATTACH_FILTER` is not seen. That is what BPFDoor uses.
* Bad, because a program of a narrow type can be attached where it sees more: a socket filter on a socket that receives every packet, a control group program on the root group. The attachment is not looked at.
* Bad, because what was loaded before the sensor started is not reported.
* Bad, because the path where the kernel verified a signature could not be tested: the six kernels of the lab are built without `CONFIG_MODULE_SIG`.

## Pros and Cons of the Options

### Report every load by a program that is not on a list of loaders

* Good, because it is what most rules of this kind do, and it is easy to explain.
* Bad, because the name of a program is chosen by whoever starts it, and a copy of `kmod` is `kmod`.
* Bad, because `modprobe` loads whatever it is told to, from wherever: the loader says nothing about the module.

### Report the system calls when they are entered

* Good, because the tracepoints of system calls are the same on every kernel.
* Bad, because an attempt is reported like a load.
* Bad, because what the kernel decided about the module, its marks and its signature, is not known yet.
* Bad, because the arguments are read from the memory of the process, which can change them after they are read.

### Ask the kernel what it took

* Good, because every fact is one that the kernel established, after it accepted the code.
* Good, because it names no loader and no module.
* Bad, because it needs eleven programs in the kernel side: two copies of each of the five hooks, and one that checks `module_load`.

### Read what the code does

* Good, because a program that calls `bpf_probe_write_user` or `bpf_override_return` says more than its type.
* Bad, because the kernel does not keep the list of helpers of a program once it is verified, and reading the instructions is an analysis that an attacker writes around.
* Bad, because a module is native code.

## More Information

**Hooks that were tried and left.**

* `perf_event_bpf_event`: it is not a function that can be hooked on the 5.15 kernel of the lab.
* `security_bpf_prog_load`: it exists only on 6.18 and 7.3 of the six, and it is called before the verifier.
* `bpf_prog_new_fd`: a hook on it did not run for a load on 5.15, 6.1, 6.6 and 7.3. It is in the same file as the load. `security_bpf_prog`, which it calls, is in another.
* `bpf_prog_alloc_id` and `bpf_audit_prog`: they cannot be hooked on any of the six.
* `do_init_module`: the tracepoint says the same and is part of what the kernel keeps stable.
* `sig_ok` is a field of `struct module` only on a kernel built with `CONFIG_MODULE_SIG`. It is read when it is there.

**What legitimate software does.** Measured in the lab: a module that says it is the kernel's own, loaded from a tree of root, raises nothing, and a program for the devices of a control group and a socket filter raise nothing ([loads.md](../loads.md)). Read in the source and not measured: `kmod` uses `finit_module`, and `init_module` from memory for a compressed module when the kernel cannot decompress it; `runc` loads one `cgroup_device` program for each container; systemd loads control group programs for its units, and one for a security hook when it is asked to restrict file systems on a kernel with the BPF security module.

The rules are in [`module.go`](../../internal/app/detect/module.go) and [`kernelprogram.go`](../../internal/app/detect/kernelprogram.go), the kernel side in [`kernelcode.bpf.h`](../../bpf/kernelcode.bpf.h), and the sheets in [K1](../detections/K1-foreign-module.md) and [K2](../detections/K2-kernel-program.md).
