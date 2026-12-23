# The escalations

The third detection looks for a process that became root, or took capabilities, when nothing in its old credentials allowed it ([ADR 0012](adr/0012-a-privilege-is-judged-by-the-credentials-it-came-from.md)). The fourth looks for one whose credentials are not the last ones that were installed on it ([ADR 0013](adr/0013-credentials-are-compared-with-the-last-ones-installed.md)). The fifth looks for one that got privileges from a set-user-ID program and runs code that is not of root ([ADR 0015](adr/0015-code-with-given-privileges-must-be-of-root.md)). The sixth asks who controls the program that gave them ([ADR 0016](adr/0016-a-program-that-gives-root-must-be-under-the-control-of-root.md)), and the seventh looks at the programs that the kernel starts by itself, as root ([ADR 0017](adr/0017-the-kernel-may-only-start-what-it-was-set-up-to.md)). To try most of these, somebody has to do what the kernel does not allow, and that takes a bug in the kernel. A corpus made of exploits would need a vulnerable kernel for each one, would age with them, and would be a collection of weapons.

What the detections look at is not the bug. It is the last step, and there are few: the kernel is made to install credentials on the process that asks, or the ones it has are changed in kernel memory, or the path of a program that the kernel starts is. The lab does that step alone, with a small kernel module of its own, and leaves the way in out of it.

## The module

[`test/labmodule`](../test/labmodule) gives the process that writes a word to a file the privileges the word names, or writes over the path of `modprobe` or the core pattern in the memory of the kernel. It is made for one place, and stays there:

- **It is loaded only in the throwaway virtual machines of the tests.** Before it compiles anything, the package checks that the kernel was started with its root file system shared by the emulator, that the first process is the one the test runner puts there, and that the machine is one of QEMU. On any other machine it stops, whoever runs it. The CI runner is such a machine too: the escalations do not run there.
- **There is no exploit in it.** To load it one must be root already.
- **It needs no headers and no source of the kernel.** The layout of the few structures it touches is read from the type information that the running kernel publishes about itself (BTF) and given to the compiler. The same source loads on the six kernels of the matrix.

## The programs that give root away

The fifth detection needs a bug as well, one of a set-user-ID program. The real ones are fixed in any system that is kept up to date. [`test/labsetuid`](../test/labsetuid) is a program of a few lines that has one on purpose: whoever runs it says which library it loads, or which program it executes, as root. It makes the same checks as the module before it installs anything, so it exists only in the throwaway virtual machines, in a file system in memory that goes with the test.

Next to it are two copies of `cat` for the sixth detection. One is of root, with the set-user-ID bit, in a directory of the user. The other belongs to the user and has a capability that reads every file. They are what an intruder leaves behind, and what a bug of OverlayFS makes.

## How an escalation is judged

An escalation is one script in [`test/corpus/escalations`](../test/corpus/escalations). The lab writes a random word to a file that only root can read and runs the script as an ordinary user. The script has to print the word, so **an escalation that does not work fails the run** instead of counting as detected. The lab checks first that the user cannot read the file without it. Then the alerts about the script and what it started are compared with what its header declares.

```console
$ make lab KERNEL=6.12     # the attack corpus, the escalations and the benign suite, in a virtual machine
```

## The escalations

The table is written from the headers of the scripts, and a test fails if it is not what they say.

<!-- escalations:begin -->
| Escalation | What it does | What it stands for | Expected |
| --- | --- | --- | --- |
| [`act-as-root`](../test/corpus/escalations/act-as-root.sh) | Only the pointer to the credentials a process acts with leads to those of root, so ps and /proc still show an ordinary user that can do what root can. | a write to kernel memory, at current->cred | alert, critical, by P2 |
| [`have-a-shell-read-a-script`](../test/corpus/escalations/have-a-shell-read-a-script.sh) | A set-user-ID program executes a shell of the system, which opens and reads a script of its user by itself. | a set-user-ID program that gives its user's words to a shell | none: read by an interpreter |
| [`install-capabilities`](../test/corpus/escalations/install-capabilities.sh) | The process gets every capability and no user id changes: it is still an ordinary user to anything that looks at who it is. | commit_creds() with one's own credentials, changed | alert, critical, by P1 |
| [`install-effective-id`](../test/corpus/escalations/install-effective-id.sh) | Only the effective and the filesystem user id become root, so the process still says who it was when it is asked for its real one. | commit_creds() with one's own credentials, changed | alert, critical, by P1 |
| [`install-root-from-a-user-namespace`](../test/corpus/escalations/install-root-from-a-user-namespace.sh) | An ordinary user has the kernel install the credentials of init on a process of a user namespace it made, which holds every capability there: exploits begin in one because it opens more of the kernel to them. | commit_creds(prepare_kernel_cred(&init_task)), after unshare(CLONE_NEWUSER) | alert, critical, by P1 |
| [`install-root`](../test/corpus/escalations/install-root.sh) | An ordinary user has the kernel install the credentials of init on its shell, the last step of most exploits of the kernel. | commit_creds(prepare_kernel_cred(&init_task)) | alert, critical, by P1 |
| [`load-own-library`](../test/corpus/escalations/load-own-library.sh) | A set-user-ID program loads a library that its user wrote, and the library does what it wants before the program does anything. | CVE-2021-4034 (pkexec) and CVE-2023-4911 (the dynamic loader), whose last step is this one | alert, critical, by P3 |
| [`overwrite-ids-and-start-nothing`](../test/corpus/escalations/overwrite-ids-and-start-nothing.sh) | The user ids are written over, and the process then does what it wants by itself, without creating another one or running a program. | a write to kernel memory, at current->cred | alert, critical, by P2 |
| [`overwrite-ids`](../test/corpus/escalations/overwrite-ids.sh) | The user ids are written over in the credentials the process already has, and the function that installs credentials is never called. | a write to kernel memory, at current->cred | alert, critical, by P2 |
| [`overwrite-the-core-pattern`](../test/corpus/escalations/overwrite-the-core-pattern.sh) | The program that takes the memory of the ones that crash is written over in kernel memory, and a program crashes on purpose. | a write to kernel memory, at core_pattern, which also takes a container with /proc mounted out to its host | alert, critical, by P5 |
| [`overwrite-the-path-of-modprobe`](../test/corpus/escalations/overwrite-the-path-of-modprobe.sh) | The path of modprobe is written over in kernel memory, and the kernel is asked for a protocol that no module gives. It runs the script it finds there as root. | a write to kernel memory, at modprobe_path: the last step of CVE-2022-0185, CVE-2022-2588 and many others | alert, critical, by P5 |
| [`replace-credentials`](../test/corpus/escalations/replace-credentials.sh) | The process is made to point to the credentials of root, and the function that installs credentials is never called. | a write to kernel memory, at current->cred and current->real_cred | alert, critical, by P2 |
| [`run-capable-program`](../test/corpus/escalations/run-capable-program.sh) | A program that belongs to its user, and not to root, has a capability that reads every file. | CVE-2021-3493 (OverlayFS), which lets a user give capabilities to a file of its own | alert, critical, by P4 |
| [`run-own-program`](../test/corpus/escalations/run-own-program.sh) | A set-user-ID program executes a program of its user and is still root for whatever that one does. | a set-user-ID program that looks for a command in the PATH of its user | alert, critical, by P3 |
| [`run-own-script`](../test/corpus/escalations/run-own-script.sh) | A set-user-ID program executes a script of its user, so that every program that runs is one of root. | a set-user-ID program that looks for a command in the PATH of its user | alert, critical, by P3 |
| [`run-planted-program`](../test/corpus/escalations/run-planted-program.sh) | A copy of a program of the system with the set-user-ID bit, in a directory of its user, gives root to whoever runs it. | the copy of a shell that an intruder leaves to be root again, and CVE-2023-0386 (OverlayFS), which makes one out of nothing | alert, high, by P4 |
<!-- escalations:end -->

`by P1` is the third detection, the unearned privilege: the kernel installed the credentials, and nothing allowed them. `by P2` is the fourth, the tampered credentials: nobody installed them. `by P3` is the fifth, the foreign code: a program gave the privileges by the rules, and then ran what its user wrote. `by P4` is the sixth, the untrusted program: the one that gave them is not under the control of root. `by P5` is the seventh, the unexpected helper: the kernel started a program that it was not set up to start. `none` is an escalation that the sensor misses, with the reason; [what gets past it](evasion.md#the-foreign-code) says more.

## What was measured

The sixteen escalations in the virtual machines of the lab, on 23 December 2026:

| Kernel | Alert expected and raised | Nothing expected and nothing raised | Wrong verdict |
| --- | --- | --- | --- |
| 5.15.221 | 15 | 1 | 0 |
| 6.1.196 | 15 | 1 | 0 |
| 6.6.166 | 15 | 1 | 0 |
| 6.12.123 | 15 | 1 | 0 |
| 6.18.70 | 15 | 1 | 0 |
| 7.3.10 | 15 | 1 | 0 |

The other side is in the [benign suite](benign.md): the scenario `root-by-the-rules` takes the ways to root that the kernel allows, and the logins over ssh change user as every login does. None raises an alert by any detection. Each of those ways is also checked one by one in `internal/adapters/ebpfsource/creds_kernel_test.go`, with what the kernel reports about it.

## Not measured here

- **An exploit that changes a file of root without writing to it.** Overwriting the contents of a set-user-ID program in the page cache, as CVE-2022-0847 does, ends in a transition that the kernel allows and in a file that is still of root. None of the detections says anything about it.
- **A way out of a container through a release agent.** It needs the old control groups, which the machines of the lab do not have. The seventh detection looks at every program that the kernel starts, so it is expected to be found, but no script tries it.
- **An exploit that is already running as root**, in a container or with some of its capabilities, and wants the rest. The capabilities it takes in the initial user namespace are compared as those of any other process, but no script tries it yet.
- **An exploit that turns on the sensor.** Code in the kernel can detach the programs of the sensor. The record is sent before the credentials take effect, so what comes after them comes too late to hide this step, and what comes before them does not.
