# P1: unearned-privilege

## Goal

Find a process that became root, or took capabilities, when nothing in its old credentials allowed it. This is the usual last step of a local exploit of the kernel.

## ATT&CK

- [T1068](https://attack.mitre.org/techniques/T1068/), Exploitation for Privilege Escalation

## Strategy

Compare the old and the new credentials where the kernel installs them, and apply the rules of the kernel again. There is no list of programs that may become root, so `sudo`, `su` and a login pass by construction ([ADR 0012](../adr/0012-a-privilege-is-judged-by-the-credentials-it-came-from.md), [`unearned.go`](../../internal/app/detect/unearned.go)).

## Technical context

- `commit_creds` is the function through which the kernel changes the credentials of a task. It is hooked at entry, when both sets are available. The hook is attached twice.
- `security_bprm_creds_from_file` notes which file an execution takes its privileges from, its mode, and the user it runs as.
- A record is sent when a user id becomes 0, a capability appears that was not permitted, or the user namespace becomes less deep.

A user id may become 0 only if one of these holds:

- the old credentials had `CAP_SETUID` effective, in a user namespace where the root of the machine has an id;
- the old real, effective or saved user id was 0;
- an execution prepared them for a set-user-ID program that runs as root, and the real user id does not change.

A capability that was not permitted may appear only through an execution. A process may leave its user namespace only for a deeper one.

## Blind spots

- Credentials written in place in kernel memory. That is [P2](P2-tampered-credentials.md).
- An exploit that has the kernel run a program as root, as through `modprobe_path` ([P5](P5-unexpected-helper.md)), or that changes a set-user-ID program in the page cache (no rule).
- A process that is already root may take any id.
- Group ids are not judged.
- During an execution a capability is accepted without reading what gave it.
- Code in the kernel can detach the sensor or change what it reads.

See [evasion.md](../evasion.md#the-unearned-privilege).

## False positives

No program is known that needs an exception. A kernel module that changes the credentials of a process on purpose would raise this alert. See [exceptions.md](../exceptions.md#exceptions-for-an-unearned-privilege).

## Validation

```console
$ make test                    # unearned_test.go
$ make test-vm KERNEL=6.12     # creds_kernel_test.go
$ make lab KERNEL=6.12         # the escalations and the benign suite
```

- Unit: `TestAPrivilegeNothingAllowedIsACriticalFinding`, `TestWhatTheOldCredentialsAllowIsNotAFinding`.
- Kernel: `TestTakingRootWithTheCapabilityIsReportedWithIt`, `TestRootOfItsOwnUserNamespaceIsNotReported`, `TestAMissedInstallationIsJudgedByWhatTheExecutionPrepared`.
- Escalations: [`install-root`](../../test/corpus/escalations/install-root.sh), [`install-root-from-a-user-namespace`](../../test/corpus/escalations/install-root-from-a-user-namespace.sh), [`install-effective-id`](../../test/corpus/escalations/install-effective-id.sh), [`install-capabilities`](../../test/corpus/escalations/install-capabilities.sh).
- Benign: [`root-by-the-rules`](../../test/corpus/benign/root-by-the-rules.sh).

The escalations use a [lab module](../escalations.md#the-module) that loads only in throwaway virtual machines.

## Priority

Always `critical`. The rule has no lower level. A critical alert is always written.

## Response

Assume the process is root. Root can change the machine, its logs and the sensor. The record is sent before the new credentials take effect, but everything after it can be tampered with.

1. Save the alert, every line with the same `shellwatch.incident.id` and `agent.ephemeral_id`, and any `shellwatch.loss` line, from outside this machine if they were forwarded.
2. Read `shellwatch.reasons`, then `shellwatch.credentials`: `old`, `new`, `gained` and `during_exec`. `user.id` is who it was and `user.effective.id` who it became.
3. Identify the process: `process.pid`, `process.entity_id`, `process.executable`, `shellwatch.program`, `process.command_line`, `container.id`. `process.executable` can be missing in the middle of an execution.
4. Read `shellwatch.lineage` to see how the user got there. An earlier R1 or R2 in `shellwatch.incident.rules` means the way in was from the network.
5. Isolate the machine from the network, from outside it.
6. Do not reboot, kill or clean yet. Capture memory first, then the processes, open files and connections, then an image of the disk. A reboot loses the trace of the exploit in the kernel.
7. Check that the sensor lines still arrive. If they stopped, take it as interference.
8. Find out which bug was used: the kernel version, loaded modules, and the program in `process.executable`. The rule does not name it.
9. Rebuild the machine from a source you trust and patch it. Change the credentials and keys that were on it.
