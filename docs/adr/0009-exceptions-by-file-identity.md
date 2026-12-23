---
status: accepted
date: 2026-12-23
---

# An exception names a program by the identity of its executable and by where it runs

## Context and Problem Statement

The first detection raises an alert for any program whose standard descriptors are a network socket. Some programs are in that state by design: inetd and systemd start services on the accepted connection. [ADR 0007](0007-direct-shell-is-a-state-of-the-standard-descriptors.md) left them to exceptions.

An exception is the most dangerous setting of a sensor, because it is the supported way of making it say nothing. How should an operator name what is legitimate, so that the name cannot be borrowed by something that is not?

## Decision Drivers

* An attacker chooses the names and the paths of what they run.
* A path means different files in different mount namespaces, and something can be mounted over it.
* The same legitimate program can be started by anyone, anywhere.
* The exceptions that were in force must be knowable afterwards.
* A mistake in the file must stop the sensor, not weaken it silently.

## Considered Options

1. The name of the process
2. The path of the executable
3. The identity of the executable, device and inode, together with where it runs

## Decision Outcome

Chosen option: "The identity of the executable, device and inode, together with where it runs".

The operator writes paths. When the sensor starts, each one is turned into the device and inode of the file behind it, and from then on events are compared with that identity. The kernel programs report the file a process is running from its memory map, so the comparison is with what runs, not with what was asked for.

Three conditions go with the identity:

* **The file belongs to root and nobody else may write to it.** Checked when the exceptions are loaded, where failing it is an error, and again on every event with the owner and mode the kernel reports for the running file. The owner and mode are now sent with every process event for this.
* **The place is mandatory.** An exception also says what the program descends from, which control group it is in, or both. A program alone is never excepted.
* **A reason is mandatory.**

Getting the device right needed care. The kernel programs report the device of the superblock, and `stat` gives a different number for the same file on overlayfs and on btrfs. The device of the superblock is the one the list of mounts shows, so the sensor asks `statx` which mount the file is on and reads the device from `/proc/self/mountinfo`.

The file itself is treated as part of the attack surface: it must belong to root or to the user the sensor runs as, be writable by nobody else, and not be reached through a symbolic link; it is read strictly, so an unknown field is an error; and its SHA-256 is printed at startup.

A signal covered by an exception is counted per exception and reported when the sensor stops.

### Consequences

* Good, because renaming a program, linking to it or mounting over its path does not create or defeat an exception.
* Good, because an exception for an interpreter can be narrowed to one service instead of covering every use of the interpreter.
* Good, because two files that share a device and an inode number on btrfs or overlayfs are told apart by who owns them.
* Good, because the exceptions are in the sensor process and not in a BPF map that another privileged process could change.
* Bad, because an upgrade that replaces an excepted program changes its inode, and the exception stops applying until the sensor is restarted.
* Bad, because a recording cannot be replayed with exceptions: the identities belong to the machine that made it.
* Bad, because a program inside a container cannot be named by its path yet: paths are resolved where the sensor runs.
* Bad, because an exception trusts the program it names. If that program can be made to run commands for whoever connects, what it does on its own descriptors is not seen. What it starts is checked again as any other program.

### Confirmation

`internal/adapters/ebpfsource/exception_kernel_test.go` runs on every kernel of the matrix: it checks that a path resolves to exactly the device and inode the kernel reports for a process running that file, then loads a file of exceptions as the sensor does and checks that the program it covers raises nothing, that another program in the same place still does, that the same program elsewhere still does, and that a control group can be the place. The loader has a fuzz target and unit tests for each refusal.

## Pros and Cons of the Options

### The name of the process

* Good, because it is what an operator sees.
* Bad, because a process sets its own name.

### The path of the executable

* Good, because it is stable across upgrades.
* Bad, because the path given to `execve` is chosen by the caller and can be relative or a link.
* Bad, because the same path is another file in another mount namespace or under a bind mount.

### The identity of the executable together with where it runs

* Good, because it is compared with what the kernel says is running.
* Bad, because identities have to be taken again when files are replaced.
* Bad, because the device a tool shows is not always the one the kernel uses, which has to be handled.
