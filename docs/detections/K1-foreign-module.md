# K1: foreign-module

## Goal

Find a process that puts a module into the running kernel that is not one of the kernel's own, or that did not come from where the modules of the kernel are kept. A module is code that runs as the kernel. A rootkit that is a module hides processes, files and connections from every tool that asks the kernel, this sensor included.

## ATT&CK

- [T1547.006](https://attack.mitre.org/techniques/T1547/006/), Boot or Logon Autostart Execution: Kernel Modules and Extensions
- [T1014](https://attack.mitre.org/techniques/T1014/), Rootkit

## Strategy

When the kernel takes a module, ask it what it holds against the module and which file it read. A module with no mark of the kernel, read from a file of root that is kept with the modules of the running kernel, is the kernel's own. Anything else is the finding. No loader and no module is named ([ADR 0027](../adr/0027-code-in-the-kernel-is-the-kernels-own-or-is-reported.md), [`module.go`](../../internal/app/detect/module.go)).

## Technical context

- Read at the tracepoint `module_load`: the kernel has checked the module, placed it and marked it, and the code of the module has not run yet. A module that the kernel refuses is not reported.
- The file is noted when the kernel reads it for `finit_module` (`security_kernel_read_file`). A module that `init_module` hands over from the memory of the process is noted as such (`security_kernel_load_data`).
- The marks are the taints that the kernel puts on the module. Three count: out-of-tree, no signature that the kernel trusts, and forced in.
- On a kernel that verifies signatures, a module that it verified raises nothing, wherever it came from. A kernel that is built to check them, and one that is not, is told apart in the alert: `shellwatch.module.signature` is `valid`, `none`, or missing.
- "Kept with the modules of the kernel" means under a directory with the name of the release of the running kernel, inside one called `modules`, with no directory on the way up to the root that somebody other than root can write to. Mounts are crossed.
- The file itself must be of root, and nobody else may write to it.
- The count of names of the file is read as in [X1](X1-nameless-program.md): a file of `memfd_create`, and one that was removed, have none.
- The alert is about the process that asked for the load. It carries the name of the module, and the path, the inode, the owner and the mode of the file.
- A process in a container: any finding is `high`.
- The alert joins the incident of its process and of what it descends from.
- With `-block` nothing is refused because of this rule.

## Blind spots

- A module that says it was built with the kernel, in a file of root that is kept with the others, on a kernel that verifies no signatures. The mark is what the module says about itself. Root can make all of it.
- A module that is signed with a key that the kernel trusts. That is what a signature is for, and a stolen key is outside what a sensor sees.
- A module that was loaded before the sensor started. A rootkit that is loaded at boot, from a file it left in the tree of modules, is there already.
- A module that is loaded once the sensor is gone, or by a kernel that an intruder already controls: it can remove the hooks.
- Code that gets into the kernel with no load: a write to kernel memory, or a BPF program, which is [K2](K2-kernel-program.md).
- A lost event. It is counted and reported as a loss.

See [evasion.md](../evasion.md#code-in-the-kernel).

## False positives

- A driver that was built on the machine, as DKMS does for graphics cards, VirtualBox, ZFS or WireGuard on older kernels, where modules are not signed: `low`, about the program that loaded it, and counted after the third. Where the distribution signs what DKMS builds with a key of the machine that the kernel trusts, nothing is raised. Read in the documentation of DKMS and not measured.
- A compressed module on a kernel that cannot decompress it: `kmod` decompresses it and hands it over from memory. With a signature that the kernel verifies nothing is raised. Without one it is `low`, or `medium` for an out-of-tree module. Read in the source of `kmod` and not measured.
- A developer who builds a module and loads it with `insmod` from the directory of the build: `high`. That is what the rule is for, and what an intruder does.
- A privileged container that loads a module, as some storage and network plugins do: `high`.

Write an [exception](../exceptions.md#exceptions-for-kernel-code) that names the program that loads, where it does it.

## Validation

```console
$ make test                    # module_test.go
$ make test-vm KERNEL=6.12     # kernelcode_kernel_test.go
$ make lab KERNEL=6.12         # the loads, with the attack corpus and the benign suite
```

- Unit: `TestWhichModulesAreAFinding`, `TestTheAlertOfK1CarriesTheModule`, `TestAModuleOfTheKernelRaisesNothing`, `TestAModuleLoadedInAContainerIsHigh`, `TestAnotherModuleIsNotARepeatOfTheFirst`, `TestAnExceptionForKernelCodeNamesTheProgramThatLoads`.
- Kernel: `TestAModuleIsReportedWithWhereItCameFrom`, `TestAModuleThatTheKernelRefusesIsNotReported`, `TestTheSameModuleLoadedAgainIsReportedAgain`, `TestAForeignModuleRaisesAnAlertByWhereItCameFrom`, `TestAnExceptionForTheLoaderSilencesKernelCode`, `TestASensorThatRefusesLetsKernelCodeIn`.
- Must alert: [`insmod-from-tmp`](../../test/corpus/loads/insmod-from-tmp.sh), [`python-init-module`](../../test/corpus/loads/python-init-module.sh), [`memfd-finit-module`](../../test/corpus/loads/memfd-finit-module.sh), [`load-removed-file`](../../test/corpus/loads/load-removed-file.sh), [`copy-the-modules-tree`](../../test/corpus/loads/copy-the-modules-tree.sh), and as `low` [`dkms-module`](../../test/corpus/loads/dkms-module.sh).
- Benign: [`kernel-module`](../../test/corpus/loads/kernel-module.sh).

The module of these tests is the one of the lab, built under another name. It is loaded only in the throwaway virtual machines ([escalations.md](../escalations.md#the-module)).

## Priority

- `high`: the file has no name, is not of root, is under a directory that others can write to, or is not kept with the modules of the running kernel. Or any finding in a container.
- `medium`: the module came from the memory of the process, or the sensor did not see from where, and the kernel has a mark on it.
- `low`: the module is kept with those of the kernel, in a file of root, and the kernel has a mark on it. Or it came from memory with no mark, on a kernel that verified no signature.

`low` and `medium` alerts that say exactly the same are written three times and then only counted ([alerts.md](../alerts.md#the-same-alert-again)). The name of the module is part of what must be the same.

## Response

A module that is in the kernel can hide itself and everything else. What the machine says about itself from then on is not evidence.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line. Keep the copy on another machine.
2. Read `shellwatch.reasons` and `shellwatch.module`: the name, where it came from and what the kernel holds against it. Then `file.path`, `file.inode`, `file.uid`, and `process.command_line`, `process.user.id`, `shellwatch.lineage` and `container.id`.
3. Is it a driver that this machine is known to build, loaded by the tool that is known to load it? Compare `file.inode` with the file on disk. If it is, write an exception or stop here.
4. If not, copy the file of `file.path` if it is still there, and take its hash. Do not load it anywhere.
5. Look for the module from outside the machine where possible: an image of its memory, or its disk mounted on another system. `lsmod` and `/sys/module` are answered by the kernel that has the module in it.
6. Isolate the machine from the network, from outside it. Keep it running if its memory is going to be taken.
7. Find what brought the file and who became root: the processes of `shellwatch.lineage`, and earlier lines of P1 to P5 in the same incident.
8. A machine that ran a foreign module as its kernel is rebuilt, not cleaned.
