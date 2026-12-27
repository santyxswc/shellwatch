# The loads

The ninth detection looks at a module that is put into the running kernel, and the tenth at a BPF program ([ADR 0027](adr/0027-code-in-the-kernel-is-the-kernels-own-or-is-reported.md)). Both are things that root does, and that a system does by itself many times a day. So this corpus has the two sides in one place: what an intruder does, what a system does, and what an intruder does that the sensor is expected to miss.

## The module

The module is the one of [the escalations](escalations.md#the-module), built under another name so that both can be in the kernel at once. It does nothing when it is loaded. What is tried here is how it gets in. It is built three times for each run:

- as it is, in a directory of root. The kernel marks it as out-of-tree, because it does not say otherwise;
- the same, under `extra` in a directory laid out as the one of the modules of the running kernel, `modules/` and its release, of root;
- one that says it was built with the kernel, under `kernel` in that directory. That is one word in the module, and nothing checks it but a signature.

The kernels of the lab have no modules of their own on disk and verify no signatures, so the third one stands for a module of the kernel. On a kernel that verifies signatures the kernel says more, and none of that is tried here.

It is loaded only in the throwaway virtual machines of the tests, by the same checks as the escalations. On any other machine, the CI runner among them, the loads do not run.

## How a load is judged

A load is one script in [`test/corpus/loads`](../test/corpus/loads). The lab runs it as root next to the sensor, with the file of the module and the directory of the tree. The script prints `loaded` once the kernel has taken what it gave it, so **a load that does not work fails the run** instead of counting as quiet. Then the alerts about the script and what it started are compared with what its header declares. A second alert about the same script fails it too.

The BPF programs are two instructions that return a number. They are loaded with the bare system call from Python, and attached to nothing unless the script says so.

```console
$ make lab KERNEL=6.12     # the attack corpus, the escalations, the loads, the edits and the benign suite, in a virtual machine
```

## The loads

The table is written from the headers of the scripts, and a test fails if it is not what they say.

<!-- loads:begin -->
| Load | What it does | What it stands for | Expected |
| --- | --- | --- | --- |
| [`bpf-by-a-program-of-a-user`](../test/corpus/loads/bpf-by-a-program-of-a-user.sh) | Root runs a copy of an interpreter that belongs to an ordinary user, and it loads a BPF program for the functions of the kernel. | a loader that an intruder brought and left in a directory of its own, run with the privileges it took | alert, high, by K2 |
| [`cgroup-device-program`](../test/corpus/loads/cgroup-device-program.sh) | A BPF program that says which devices a control group may use is loaded. | what runc does for every container it starts, and systemd for every unit with DevicePolicy | none: what a system does by itself |
| [`classic-socket-filter`](../test/corpus/loads/classic-socket-filter.sh) | A filter of the old kind is given with setsockopt to a socket that receives every packet of the machine. | BPFDoor, which waits behind such a filter for a packet with its password | none: missed, a classic filter is not loaded as a program |
| [`copy-the-modules-tree`](../test/corpus/loads/copy-the-modules-tree.sh) | A module is loaded from a tree that is named as the one of the modules of the kernel is, under a directory where every user writes. | an intruder that knows the sensor looks for modules/ and the release of the kernel in the path | alert, high, by K1 |
| [`dkms-module`](../test/corpus/loads/dkms-module.sh) | A module that was not built with the kernel is loaded from where the modules of the kernel are kept, in a file of root. | a driver that DKMS built on the machine, such as those of a graphics card or of a file system, where modules are not signed | alert, low, by K1 |
| [`insmod-from-tmp`](../test/corpus/loads/insmod-from-tmp.sh) | A module is copied to a directory of temporary files and loaded from there with insmod. | how Diamorphine, Reptile and most rootkits that are modules say to install them: make, then insmod | alert, high, by K1 |
| [`kernel-module`](../test/corpus/loads/kernel-module.sh) | A module that says it was built with the kernel is loaded from where the modules of the kernel are kept, in a file of root. | what modprobe does for udev, for a container runtime and for the kernel itself, many times at every boot | none: what a system does by itself |
| [`load-removed-file`](../test/corpus/loads/load-removed-file.sh) | A module is opened and its file removed, and the kernel then reads it through the descriptor that is left. | a dropper that cleans up before it loads, so that the file is never there to be found | alert, high, by K1 |
| [`memfd-finit-module`](../test/corpus/loads/memfd-finit-module.sh) | A module is written to a file that exists only in memory, and the kernel reads it from there with finit_module. | a loader that keeps the module off the disk and still uses the call that every tool uses | alert, high, by K1 |
| [`python-bpf-kprobe`](../test/corpus/loads/python-bpf-kprobe.sh) | An interpreter loads a BPF program for the functions of the kernel with the bare system call, and no tool or library of BPF runs. | ebpfkit, TripleCross and Boopkit, which hide what they do with programs of this kind | alert, medium, by K2 |
| [`python-bpf-xdp`](../test/corpus/loads/python-bpf-xdp.sh) | An interpreter loads a BPF program for a network device, which sees every packet of the machine before anything else does. | ebpfkit, TripleCross and Boopkit, which take their orders from packets that a program on a network device reads | alert, medium, by K2 |
| [`python-init-module`](../test/corpus/loads/python-init-module.sh) | An interpreter reads a module and hands it to the kernel from its own memory, with init_module: no program that loads modules runs. | a loader that brings the module over the network and never writes it down | alert, medium, by K1 |
| [`sniff-with-a-socket-filter`](../test/corpus/loads/sniff-with-a-socket-filter.sh) | A BPF program of the type for one socket is given to a socket that receives every packet of the machine. | a sniffer that keeps to the type of program that every service loads | none: missed, the type of the program is one that sees only its own |
| [`socket-filter-program`](../test/corpus/loads/socket-filter-program.sh) | A BPF program that filters the packets of one socket is loaded and given to a socket of the process. | what a service does to its own socket, and what a DHCP client or a capture tool with a modern library does | none: what a system does by itself |
<!-- loads:end -->

`by K1` is the ninth detection, the foreign module. `by K2` is the tenth, the kernel program. `none: what a system does by itself` is the benign side: it must stay quiet. `none: missed` is a load that an intruder makes and that the sensor says nothing about, with the reason. [evasion.md](evasion.md#code-in-the-kernel) reads all of it from the side of the attacker.

## What was measured

The fourteen loads in the virtual machines of the lab, on 26 December 2026:

| Kernel | Alert expected and raised | Nothing expected and nothing raised | Missed, as said above | Wrong verdict |
| --- | --- | --- | --- | --- |
| 5.15.221 | 9 | 3 | 2 | 0 |
| 6.1.196 | 9 | 3 | 2 | 0 |
| 6.6.166 | 9 | 3 | 2 | 0 |
| 6.12.123 | 9 | 3 | 2 | 0 |
| 6.18.70 | 9 | 3 | 2 | 0 |
| 7.3.10 | 9 | 3 | 2 | 0 |

The level of each alert was the same on the six kernels. The benign suite ran next to it, on the same kernels: none of its scenarios raised an alert of K1 or K2.

## Not measured here

- **A kernel that verifies signatures.** A module that it verified raises nothing, and one that it did not is marked. The six kernels of the lab are built without it.
- **A real module of a kernel, loaded by `modprobe`.** The machines of the lab have none on disk. The script `kernel-module` loads one that says it is, with `insmod`.
- **A container runtime.** Docker does not run in the virtual machines of the lab. The script `cgroup-device-program` loads the type of program that runc loads for each container.
- **A program that is attached.** Only the load is looked at, so the scripts attach a program only where that is the point.
- **A real rootkit.** None is built or run here. The scripts do what their installation does, with a module that does nothing.
