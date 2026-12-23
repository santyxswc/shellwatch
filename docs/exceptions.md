# Exceptions

Some programs trip a rule by design. A service that inetd or systemd starts on an accepted connection has that connection as its standard input, and that is exactly what the first detection looks for. An exception tells the sensor that one program, in one place, is expected to do so.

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
| `rule` | yes | The rule it applies to. `R1` is the only one so far |
| `reason` | yes | Why this is legitimate, in one line |
| `executable` | yes | Absolute path of the program |
| `descends_from` | one of the two | Absolute path of a program that one of the processes it descends from must be running |
| `cgroup` | one of the two | The control group it must be in: a path, or a path followed by `/*` for every group below it |

When both `descends_from` and `cgroup` are given, both must hold. A complete example is in [examples/exceptions.yaml](../examples/exceptions.yaml) and the format is published as a JSON Schema in [exceptions.schema.json](exceptions.schema.json).

The file is read strictly. A field the sensor does not know, a second document in the file or a version it does not support is an error, and the sensor does not start: a misspelt field must not become a setting that silently does nothing.

## What an exception matches

A path is only how the operator names a program. When the sensor starts, each path is turned into the identity of the file behind it, its device and inode, and that identity is what the events from the kernel are compared with. The kernel reports the file a process is really running, whatever path was used to start it.

- **A program under another name is the same program.** A hard link to an excepted program is that program, and is matched.
- **Another file at the same path is not.** Mounting something over the path, or starting a process in a mount namespace where the path leads elsewhere, gives a different file, and it is not matched.
- **Only files that root controls.** The executable, and the program named in `descends_from`, must belong to root and be writable by nobody else. This is checked when the file is loaded, where it is an error, and again on every event with what the kernel says about the file that is running. The second check matters on filesystems where two files can share a device and an inode number, as on btrfs subvolumes and on overlayfs: a file made by another user never passes for the one that was meant.
- **The program alone is never enough.** The same program can be started by anyone. So an exception must also say where it is expected: below which program, in which control group, or both.
- **A file that is many programs is excepted as a whole.** BusyBox is one file whatever name it is run by, and so are the core utilities on systems that ship them as one program. An exception for one of those names is an exception for all of them in that place.

`descends_from` looks at every process the subject descends from, as far as the sensor knows them. If the chain has a hole because events were lost, the exception does not apply and the alert is raised: an exception fails towards the alert.

Choose an ancestor that says something. Nearly everything descends from the init system, and a great deal descends from a shell, so naming one of them narrows nothing. The program that hands out the connection, such as `xinetd` or a job runner, is the useful one.

The ancestor can be a program that anyone may start, and sshd is one: a user can run an sshd of their own, and it is the same file as the one of the system. Where that is so, name the control group of the service too. The [benign suite](benign.md#the-exception-for-sshd) measures both cases, and [`examples/exceptions.yaml`](../examples/exceptions.yaml) has the entries for sshd, which needs two.

`cgroup` is compared with the path of the control group in the unified hierarchy. A group is named by whoever may create it. Groups under `/system.slice` are created by systemd as root; a pattern under `/user.slice` names groups that users make for themselves, and deserves the reason it is given.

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
- Programs are resolved in the mount namespace of the sensor. An exception cannot yet name a program by its path inside a container.
