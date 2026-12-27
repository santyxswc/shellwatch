# Exceptions

Some programs trip a rule by design. A service that inetd or systemd starts on an accepted connection has that connection as its standard input, and that is exactly what the first detection looks for. A login over ssh is a shell that sshd drives from a connection, and that is exactly what the second looks for. An exception tells the sensor that one program, in one place, is expected to do so.

```console
$ sudo shellwatch run -exceptions /etc/shellwatch/exceptions.yaml
shellwatch run: 2 exception(s) from "/etc/shellwatch/exceptions.yaml", sha256 6f1c…
```

## The file

```yaml
version: 1

exceptions:
  - id: tftpd-under-xinetd
    rule: R1
    reason: xinetd starts in.tftpd with the socket of the client as its standard input
    executable: /usr/sbin/in.tftpd
    descends_from: /usr/sbin/xinetd

  - id: git-daemon-per-connection
    rule: R1
    reason: git-daemon@.service is started by systemd on the accepted connection, by design
    executable: /usr/lib/git-core/git-daemon
    cgroup: /system.slice/system-git\x2ddaemon.slice/*
```

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Name of the exception in what the sensor reports. Lower-case letters, digits, `-` and `_`, at most 63, unique in the file |
| `rule` | yes | The rule it applies to: `R1`, the direct shell, `R2`, the [relayed shell](#exceptions-for-a-relayed-shell), `P1` and `P2`, the [unearned privilege and the tampered credentials](#exceptions-for-an-unearned-privilege), `P3`, the [foreign code](#exceptions-for-foreign-code), `P4`, the [untrusted program](#exceptions-for-an-untrusted-program), `X1`, the [nameless program](#exceptions-for-a-nameless-program), `K1` and `K2`, the [foreign module and the kernel program](#exceptions-for-kernel-code), or `A1`, the [account change](#exceptions-for-the-files-of-the-accounts). `P5`, the unexpected helper, [takes none](#the-unexpected-helper-takes-none) |
| `reason` | yes | Why this is legitimate, in one line |
| `executable` | yes | Absolute path of the program: for `R1` the one that has the connection on its standard descriptors, for `R2` the one that holds the connection and drives the shell, for `P1`, `P2` and `P3` the one whose process has the privilege, for `P4` the one that gives root, for `X1` the one that asked for the execution, for `K1` and `K2` the one that loaded the module or the BPF program, for `A1` the one that changed the file |
| `descends_from` | one of the two | Absolute path of a program that one of the processes it descends from must be running |
| `cgroup` | one of the two | The control group it must be in: a path, or a path followed by `/*` for every group below it |

When both `descends_from` and `cgroup` are given, both must hold. A complete example is in [examples/exceptions.yaml](../examples/exceptions.yaml) and the format is published as a JSON Schema in [exceptions.schema.json](exceptions.schema.json).

The file is read strictly. A field the sensor does not know, a second document in the file or a version it does not support is an error, and the sensor does not start: a misspelt field must not become a setting that silently does nothing.

## Starting from a recording

On a machine that has been running for a while the first exceptions can be proposed from what it does. Record it during ordinary use, and have the recording read:

```console
$ sudo shellwatch record -o week.jsonl
$ shellwatch baseline week.jsonl > exceptions.yaml
```

Every program that tripped `R1` or `R2` gets an entry, with what was seen in comments above it: how often and when, with which arguments, what it descends from and who it was connected to.

**The reasons are empty, and the sensor does not load a file with an exception that has none.** Somebody has to look at each entry, and either write why it is legitimate or delete it. This is on purpose. The recording can hold an attack, and a sensor that learned by itself what is normal would be told by the intruder what to ignore.

Some things are listed at the top and never proposed: a shell or an interpreter that has the connection itself, whatever such a shell started, a program that somebody other than root can change, whatever the rules on privileges found, a file with no name, under the program that asked for it, and what nothing says the place of. Look at those first.

Run it on the machine that was recorded. It compares each path with the file that ran, and says when they are not the same.

## What an exception matches

A path is only how the operator names a program. When the sensor starts, each path is turned into the identity of the file behind it, its device and inode, and that identity is what the events from the kernel are compared with. The kernel reports the file a process is really running, whatever path was used to start it.

- **A program under another name is the same program.** A hard link to an excepted program is that program, and is matched.
- **Another file at the same path is not.** Mounting something over the path, or starting a process in a mount namespace where the path leads elsewhere, gives a different file, and it is not matched.
- **Only files that root controls.** The executable, and the program named in `descends_from`, must belong to root and be writable by nobody else. This is checked when the file is loaded, where it is an error, and again on every event with what the kernel says about the file that is running. The second check matters on filesystems where two files can share a device and an inode number, as on btrfs subvolumes and on overlayfs: a file made by another user never passes for the one that was meant.
- **The program alone is never enough.** The same program can be started by anyone. So an exception must also say where it is expected: below which program, in which control group, or both.
- **A file that is many programs is excepted as a whole.** BusyBox is one file whatever name it is run by, and so are the core utilities on systems that ship them as one program. An exception for one of those names is an exception for all of them in that place.

`descends_from` looks at every process the subject descends from, as far as the sensor knows them. If the chain has a hole because events were lost, the exception does not apply and the alert is raised: an exception fails towards the alert.

Choose an ancestor that says something. Nearly everything descends from the init system, and a great deal descends from a shell, so naming one of them narrows nothing. The program that hands out the connection, such as `xinetd` or a job runner, is the useful one.

The ancestor can be a program that anyone may start, and sshd is one: a user can run an sshd of their own, and it is the same file as the one of the system. Where that is so, name the control group of the service too. The [benign suite](benign.md#the-exception-for-sshd) measures both cases, and [`examples/exceptions.yaml`](../examples/exceptions.yaml) has the entries for sshd, which needs two for the first detection and one for the second.

`cgroup` is compared with the path of the control group in the unified hierarchy. A group is named by whoever may create it. Groups under `/system.slice` are created by systemd as root; a pattern under `/user.slice` names groups that users make for themselves, and deserves the reason it is given.

## Programs inside containers

A container has a file system of its own, and the path of a program in it means nothing outside. The file is on the machine all the same: in the directory where the container engine keeps the layers of the image. That is the file to name.

An alert about a program in a container says its inode in the layer, in `layer_inode` of each process of `shellwatch.lineage` and `shellwatch.relays`. Look for it where the engine keeps its layers:

```console
$ sudo find /var/lib/containerd /var/lib/docker -xdev -inum 1234567 -path '*sshd-session'
/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs/usr/lib/ssh/sshd-session
```

```yaml
  - id: test-sshd-connection
    rule: R1
    reason: the integration tests start an sshd in a container and log in to it
    executable: /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs/usr/lib/ssh/sshd-session
    descends_from: /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs/usr/sbin/sshd
```

- **It covers every container that has that layer**, those that do not exist yet included, and those of other images built on it.
- **It stops covering a container that changes the program.** The first write to a file of a layer makes a copy for that container, and the copy is another file. A change of its owner or its mode alone does the same.
- **A new image needs a new entry.** When the image is pulled again with another version of that layer, or removed, the file is another one or none. An entry with a file that is not there is reported at the start and left out.
- **Only overlayfs is known**, which is what Docker, containerd and Podman use unless told otherwise. On a machine where it is a module, the module has to be loaded before the sensor starts; the [service](service.md) sees to that.
- An overlay on top of another, as in Docker inside Docker, is followed one step and no further.

The reasons are in [ADR 0021](adr/0021-a-program-in-a-container-is-named-by-the-file-of-its-layer.md).

## Exceptions for a relayed shell

The second detection raises its alert about a shell: one that reads its commands from a pipe or a terminal whose other end is held by a process with a connection. The shell is `bash` or `sh` whoever drives it, so its executable says nothing about whether this is legitimate. What says it is who holds the connection. An exception for `R2` therefore names the relay:

```yaml
  - id: sshd-session-shells
    rule: R2
    reason: sshd-session holds the connection of a session and runs the shell of the account on a terminal or on pipes
    executable: /usr/lib/ssh/sshd-session
    descends_from: /usr/bin/sshd
```

Everything above holds for it: the relay is matched by the identity of its file, the file must be one that root controls, and `descends_from` and `cgroup` are about the relay, not about the shell.

- **A relay that is covered is taken out.** The alert needs both what the shell reads and what it writes to lead to a process with a connection. With the covered relays gone, a side that leads to nothing else leads nowhere, and nothing is raised. A shell that has another process with a connection at both ends still raises its alert, and the alert names that process alone.
- **It covers the shells that the relay drives, and nothing else.** A shell reached through `nc`, through `socat` or through a program nobody has seen is not driven by `sshd-session`, wherever it was started from, including from inside an ssh session.
- **It counts once per shell and relay**, not once every time the sensor looks at the shell again.
- **The control group of a service is often the wrong place to name.** A login manager moves the processes of a session into a control group of the user, so the `sshd-session` that drives the shell is not in `/system.slice/sshd.service` by then. The entry for sshd names the lineage alone. An sshd that a user starts is the same file and passes for it here, but its `sshd-session` is handed the connection outside the service, which the first detection reports when its own exceptions name the control group, as those of the [example](../examples/exceptions.yaml) do.

A web terminal, an agent that pipes each job into a shell and a remote-management tool have the same shape as sshd: a program that holds a connection and types into a shell. They are remote shells by design, and this is how the sensor is told so. One that is installed in the home directory of a user cannot be named, because its file is not one that root controls.

## Exceptions for an unearned privilege

The third detection raises its alert about a process that became root, or took capabilities, when nothing in its old credentials allowed it, and the fourth about one whose credentials are not the last ones that were installed on it. `sudo`, `su` and every other program that becomes root by the rules of the kernel raise nothing, so none of them needs an exception.

No program is known that needs one. A kernel module that changes the credentials of a process on purpose would, and the exception names the program that asks the module for it.

## Exceptions for foreign code

The fifth detection raises its alert about a process that a set-user-ID program, or one with capabilities, gave privileges to, and that runs code from a file that is not of root. The set-user-ID programs that a system comes with raise nothing.

What can need one is a program that was given capabilities with `setcap` and loads extensions that a user installed, such as an interpreter with `cap_net_bind_service`. Look twice before writing it. The alert is right: whoever can write the extension has the capability. If the program belongs to the same user as its extensions nothing is raised, because that user decides about its code already.

The program to name is the one whose process runs the code. When the code is a program or a script that is executed, that is the program that asks for the execution.

## Exceptions for an untrusted program

The sixth detection raises its alert about a program that gave root to the process that executed it, when the program or its directory is not under the control of root. The programs that a system installs raise nothing.

What can need one is a program that somebody built in their home and made set-user-ID by hand. The exception names that program, and it works only for the `high` finding, where the program is of root and its directory is not. When the program itself belongs to somebody else the finding is `critical` and there is no exception for it: an exception names a file that only root controls. Give the program to root, and move it to a directory of root while at it. Then nothing is raised.

## Exceptions for a nameless program

The eighth detection raises its alert about a process that runs a file with no name in any directory. That file has no path that could be written here, and its identity is another one every time. What stays the same is the program that asked for the execution: the one the process was running when it called `execve`. The alert names it in `asked_by`, and an exception for `X1` names it too:

```yaml
  - id: runc-clones-itself
    rule: X1
    reason: runc without root runs a copy of itself from memory before it goes into a container
    executable: /usr/bin/runc
    cgroup: /user.slice/*
```

Everything above holds for it: the program that asked is matched by the identity of its file, and the file must be one that root controls. `descends_from` and `cgroup` are about the process, which is the same one before and after the execution.

- **It covers every file with no name that the program runs**, not only a copy of itself. The sensor cannot tell one from another by more than its size. Name a program that does this and nothing else, in the place where it does it. An exception that names an interpreter covers every script that somebody feeds it.
- **A process that the sensor has not seen execute anything has nobody to name.** Its alert says no `asked_by`, and no exception applies to it. That is a process that was created before the sensor started, or whose creation was lost.
- **Few programs need one.** A copy of the program that asked is reported as `low` already, and the counting of [equal alerts](adr/0020-equal-alerts-are-counted-after-the-third.md) keeps it to a few lines. Write the exception when those lines are in the way.

## Exceptions for kernel code

The ninth and the tenth detection raise their alerts about the process that put a module or a BPF program into the kernel. An exception names the program that process runs, by the identity of its file as everywhere else, and where it runs:

```yaml
  - id: falco-probes
    rule: K2
    reason: Falco loads its probes when it starts
    executable: /usr/bin/falco
    cgroup: /system.slice/falco.service
  - id: dkms-drivers
    rule: K1
    reason: the graphics driver that DKMS builds is loaded at boot
    executable: /usr/bin/kmod
    descends_from: /usr/lib/systemd/systemd-udevd
```

- **It covers everything that the program loads there**, and not one module or one program. The sensor does not know what the code does. An exception for `kmod`, `bpftool` or `bpftrace` covers whatever somebody tells them to load in that place, so name the service that runs them, and never a shell above them.
- **The program must be one that root controls.** For `K2` a loader that somebody else can change is the `high` finding, and no exception applies to it.
- **One exception is for one rule.** A tool that loads both a module and BPF programs needs two.
- **`baseline` proposes none.** It lists the program that loaded and says that the exception is written by hand: a tool that watches the machine and an implant load the same things.

## Exceptions for the files of the accounts

The eleventh detection raises its alerts about the process that changed a file that says who may log in or who may become root. An exception names the program that process runs, by the identity of its file as everywhere else, and where it runs:

```yaml
  - id: sudoers-from-configuration-management
    rule: A1
    reason: the configuration management writes the rules of sudo for the administrators
    executable: /usr/bin/visudo
    cgroup: /system.slice/config-management.service
  - id: users-of-the-image
    rule: A1
    reason: the provisioning script edits passwd at the first boot
    executable: /usr/bin/sed
    descends_from: /usr/bin/cloud-init
```

- **It covers every change that the program makes there**, to any file of the list and in any way. The sensor does not read what was written. An exception for `sed`, a shell or an interpreter covers whatever somebody tells them to write in that place, so name the service or the tool that runs them, and never a login shell above them.
- **Most machines need none.** The tools of the system raise nothing, and `visudo` and a package raise `low`, which is counted after the third.
- **The program must be one that root controls.** A program that somebody else can change is the `high` finding, and no exception applies to it.
- **`baseline` proposes none.** It lists the program that made the change and says that the exception is written by hand: a tool that manages the accounts and an intruder change the same files.

## The unexpected helper takes none

The seventh detection compares what the kernel starts by itself with what it was set up to start when the sensor did. That setting is the exception. Set the machine up first and start the sensor after it. A file of exceptions that names `P5` is refused.

## What is done with it

A signal that an exception covers is counted and nothing else: no alert, no incident. It is not hidden, though. When the sensor stops it says how many times each exception applied:

```console
shellwatch run: 4120 event(s), 0 alert(s) in 0 incident(s), 12 signal(s) covered by an exception
shellwatch run: exception tftpd-under-xinetd applied 12 time(s)
shellwatch run: exception git-daemon-per-connection applied 0 time(s)
```

An exception that never applies is worth removing. One that applies far more often than the service is used is worth a second look.

An exception covers the program it names, not what that program starts. If the excepted program then executes a shell on the same connection, that shell is another program and the alert is raised.

Nor does it cover what starts the program. A launcher like inetd creates a process and only then puts the connection on its descriptors, so the program is the first thing seen with it. Some shells do it the other way round for a redirection such as `program <&3 >&3`: they put the connection in place first and then create the process, and for an instant it is a copy of the shell that holds the connection. That copy is what the alert is about, and an exception for the program does not silence it.

## The file as an attack surface

Whoever can write this file chooses what the sensor ignores. So:

- The file must belong to root, or to the user the sensor runs as, and must not be writable by its group or by everyone. Otherwise the sensor does not start.
- A symbolic link is refused. Give the path of the file itself.
- These checks are made on the open file, so what is checked is what is read.
- The sensor prints the SHA-256 of what it loaded. Keep it with your deployment records to answer later which exceptions were in force.
- Exceptions live in the sensor process, not in a BPF map, so there is no allow-list in the kernel that someone with `CAP_BPF` could extend from outside.

A program named in the file that does not exist on the machine is reported and left out, without stopping the sensor. The same file can then be deployed to machines that do not all have the same programs.

## Limits

- Identities are taken when the sensor starts. When a package upgrade replaces an excepted program, the new file has a new inode and the exception stops applying until the sensor is restarted. The alerts that follow are the reminder.
- `replay` takes no exceptions. They name files by the identity they have on one machine, and a recording can come from another.
- With `run -block`, the kernel is told only the programs that the exceptions of R1 name, not where each one is expected. Such a program is never refused, wherever it runs, and neither is what it runs. Where the exception does not cover it the alert is still raised. An exception that names a shell turns the refusal off for that shell, and the sensor warns about it when it starts. See [refusing the shell](detections/R1-direct-shell.md#refusing-the-shell).
- Programs are resolved in the mount namespace of the sensor. A program in a container is named by [the file of its layer](#programs-inside-containers), not by its path inside.
