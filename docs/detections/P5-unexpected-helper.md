# P5: unexpected-helper

## Goal

Find a program that the kernel starts by itself, as root, and that it was not set up to start or that somebody other than root controls. Many exploits end by writing over `modprobe_path` or `core_pattern`, and a container can escape through them.

## ATT&CK

- [T1068](https://attack.mitre.org/techniques/T1068/), Exploitation for Privilege Escalation
- [T1611](https://attack.mitre.org/techniques/T1611/), Escape to Host

## Strategy

Compare each program that the kernel starts with the list of those it was set up to start when the sensor did, and check who controls the file. It does not matter how the string was changed ([ADR 0017](../adr/0017-the-kernel-may-only-start-what-it-was-set-up-to.md), [`helper.go`](../../internal/app/detect/helper.go)).

## Technical context

- A helper is a process whose parent is a kernel thread and that has executed nothing before. What a helper then executes is its own choice and is not checked.
- At start the sensor reads `modprobe`, `core_pattern` and `poweroff_cmd` under `/proc/sys/kernel`, `uevent_helper`, the release agents of the old control groups and the parameters of a few modules. The list is the `helpers` event.
- Paths that the kernel source has with no setting, such as `/sbin/request-key`, are in the rule.
- The path is checked at exec (`sched_process_exec`). The control of the file is checked earlier, at `security_bprm_creds_for_exec` and `security_mmap_file`, before its code runs.

## Blind spots

- A string changed before the sensor started. Only a file that is not under the control of root is then reported.
- The words after the path, in `core_pattern` or for `modprobe`: only the path is compared.
- A helper of the system that runs something because its configuration was changed.
- Nothing is said when a string is changed, only when it is used.
- Nothing is said by the path check until the list is known.

See [evasion.md](../evasion.md#the-unexpected-helper).

## False positives

A crash handler installed, or a setting changed by root, after the sensor started. Restart the sensor after changing `core_pattern` or `modprobe`. [P5 takes no exceptions](../exceptions.md#the-unexpected-helper-takes-none).

## Validation

```console
$ make test                    # helper_test.go
$ make test-vm KERNEL=6.12     # programs_kernel_test.go
$ make lab KERNEL=6.12         # the escalations and the benign suite
```

- Unit: `TestWhichProgramsTheKernelStartsAreUnexpected`, `TestWhichFilesAHelperMustNotRun`, `TestAHelperSeenAtItsFileAndAtItsExecutionGivesOneAlert`.
- Kernel: `TestAProgramThatTheKernelStartsMustBeOneItWasSetUpTo`, `TestWhatAHelperExecutesIsNotTheChoiceOfTheKernel`, `TestWhatTheKernelWouldStartIsTheFirstThingReported`.
- Escalations: [`overwrite-the-path-of-modprobe`](../../test/corpus/escalations/overwrite-the-path-of-modprobe.sh), [`overwrite-the-core-pattern`](../../test/corpus/escalations/overwrite-the-core-pattern.sh).

## Priority

- `critical`: the file belongs to someone other than root or someone else can write it, whatever its path.
- `critical`: the path is not an expected one and what runs is a shell, another interpreter or a script for one.
- `high`: the path is not an expected one, for any other program.

Both levels are always written.

## Response

The program runs as root, outside any container. Assume the machine and the sensor can be tampered with from now on.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line, from outside this machine if they were forwarded.
2. Check `shellwatch.started_by_kernel` and `shellwatch.reasons`. Then read `process.executable`, `shellwatch.file`, `shellwatch.image` and `process.command_line`.
3. When the reason is who controls the file, read `file.path`, `file.inode`, `file.uid`, `file.gid` and `file.mode`. Here `file.path` names the file, and the `process` fields may not. There are no `file` fields when only the path was unexpected.
4. Copy the program or script now, with owner, mode and times, and take its hash. Do not run or remove it.
5. Did somebody with the right to do so change a setting or install a crash handler? If so, restart the sensor and stop here.
6. If not, isolate the machine from the network, from outside it.
7. Read the current `modprobe`, `core_pattern` and the other settings, and record them before you change anything. An exploit can put the old value back at once, so a normal value proves nothing.
8. Capture memory, processes, open files and connections, then the disk, before you kill or reboot.
9. Find who could write the setting: a kernel bug, root, or a container with write access to `/proc`. Check `shellwatch.incident.rules` and the earlier alerts.
10. Rebuild the machine, patch, and change the credentials and keys that were on it.
