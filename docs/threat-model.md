# Threat model

What shellwatch protects, from whom, what it trusts to do it, and what an attacker can do to the sensor itself. How to get past each detection is another question, and [evasion.md](evasion.md) answers it row by row.

## What it is for

It tells somebody that a machine was broken into, at two moments that most intrusions go through: a shell that is driven over the network, and an ordinary user who becomes root in a way that nothing allowed. It also tells of one thing that is done to leave no trace: a program that runs from a file with no name in any directory. And of what an intruder who is root does to stay and to hide: code of their own put into the running kernel, as a module or as a BPF program, and a change to the files that say who may log in and who may become root. It watches and reports, and it is no replacement for updates. It stops one thing, and only when asked to with `run -block`: [the execution of a shell whose standard input and output are a connection](detections/R1-direct-shell.md#refusing-the-shell). Everything else it only tells about.

## Who the attacker is

| Attacker | What they can do | What to expect |
| --- | --- | --- |
| **Remote, with code execution in a service** | Run programs as the user of the service, in a container or out of it, and open connections | The main case. The shell is reported, with the program it came from and the other end of the connection. With `run -block` the most direct ones do not start, and the attacker still has the code execution they began with |
| **Local, with no privileges** | Run anything as an ordinary user, choose every name, path and argument, make user namespaces, keep the machine busy | The escalation is reported. They cannot stop the sensor or read what it sees |
| **Local, with a bug of the kernel** | Write to kernel memory for a moment | What they do to become root is reported, if it is one of the steps in [escalations.md](escalations.md) |
| **Root, or anyone who can load BPF programs or modules** | Everything | **Out of reach.** They can stop the sensor, or make it lie. What was said before that is what remains, if it left the machine in time. The load of a module or of a BPF program is itself reported ([K1](detections/K1-foreign-module.md), [K2](detections/K2-kernel-program.md)): it is the last line to believe. So is a change to the files of the accounts ([A1](detections/A1-account-change.md)), when it is not made the way the tools of the system make it |

## What it trusts

- **The kernel**, and the type information (BTF) that it publishes about itself.
- **Root, and what only root can write:** the program, its unit and the file of exceptions. On Kubernetes that is also whoever may change the DaemonSet of the sensor or its ConfigMap, and the kubelet of the node.
- **What was there before.** A process that already runs on a connection is found when the sensor starts. One that is already root is not questioned, and what the kernel was set up to start by itself is taken as right.
- **The place where the alerts go.** The sensor writes lines to its standard output. Who keeps them, and who can delete them, is up to the machine.

It does not trust anything that a process says about itself. Names, paths and arguments are shown, and a name can make an alert more severe. The one place where a name and the arguments decide something is [who the second detection asks about](evasion.md#the-relayed-shell), and that is why there are ways around it.

## Where hostile data comes in

```mermaid
flowchart LR
  P["Processes: names, paths,<br/>arguments, open files"] --> K["BPF programs<br/>in the kernel"]
  K -->|ring buffer| S["The sensor,<br/>with no capabilities"]
  F["/proc, once,<br/>at the start"] --> S
  N["The names of the directories<br/>of the logs of the pods"] --> S
  E["exceptions.yaml,<br/>written by root"] --> S
  S -->|standard output| J["Journal, file<br/>or log platform"]
```

Everything on the left can be chosen by an attacker, except the file of exceptions. The part of the sensor that reads it is written in Go. As a service it has a user of its own, no network, no file to write to and no capabilities ([ADR 0019](adr/0019-the-sensor-gives-up-its-privileges-once-it-watches.md)). Below kernel 6.1 it keeps `CAP_BPF`. In [a pod](kubernetes.md#what-the-pod-may-do) it is the same, with a network of its own that a policy closes, and with no token for the API server.

## Attacks on the sensor

| What the attacker tries | What there is against it | What is left |
| --- | --- | --- |
| **Flood it**, so that events are lost while the real thing happens | Losses are counted in the kernel and [reported as an event of their own](alerts.md). Up to 5,875 programs a second [none was lost](performance.md) | The attack can be among what was lost. The sensor says that it was blind, and not what it missed |
| **Have the kernel skip its programs**, by keeping the processors busy | Each hook is attached twice, and what both miss is counted ([ADR 0014](adr/0014-every-hook-is-attached-twice-and-checked.md)) | The same |
| **Fill its memory** with processes, incidents or suspects | Every table has a limit. What is given up is counted | An incident that was given up is reported again if it goes on. A shell that is no longer asked about can be missed by the second detection |
| **Tire whoever reads the alerts** | One alert for each incident. Low and medium ones that are equal are counted after the third ([ADR 0020](adr/0020-equal-alerts-are-counted-after-the-third.md)) | High and critical ones are always written, so whoever can cause them can cause many |
| **Break or forge a line of the log** with control characters in a name | Text of others is escaped, and long lines are cut and marked before the journal would break them ([ADR 0018](adr/0018-alerts-for-other-tools-use-the-elastic-common-schema.md)) | A name can still lie to the person who reads it. The device and inode of the file do not |
| **Pass for something that has an exception** | An exception is the identity of a file that only root can write, together with where it runs ([ADR 0009](adr/0009-exceptions-by-file-identity.md)) | An exception that is too wide. `sshd` below `sshd` alone also covers one that a user starts |
| **Give a pod the name of another**, or of none | The uid of the pod and the id of the container come from the kernel. A name that Kubernetes would not allow is not shown, and two claims for one uid give no name ([ADR 0025](adr/0025-a-pod-is-named-from-the-files-of-its-node.md)) | Root on the node, and a pod that may write to `/var/log` of the node, can make a directory with any allowed name. The names say where to look |
| **Take the sensor over** through a mistake in what it reads | It has no capabilities by then, no network, and no program it may execute but itself | The files it has open: whoever takes it over can blind it, and read what it sees. On a node of Kubernetes one of them is the directory of the logs of the pods, which gives the names of the pods of the node and not their logs |
| **Turn the refusal on what should run**, when `run -block` is on | A process is refused for what it holds itself: its own descriptors, and the name of the file it asks for. Nobody can have the process of somebody else refused. Only what the first detection calls critical is refused, and a program named by an exception never is ([ADR 0023](adr/0023-a-shell-on-a-connection-can-be-refused-before-it-runs.md)) | A service that is by design a shell on an accepted connection does not start until an exception names it |
| **Blind it from the kernel**, with a module or a BPF program of their own | The load is reported when the kernel takes the code. For a module that is before any of its code runs | Only root can do it, and the line has to leave the machine before the code hides it. What the code does afterwards, to the hooks of the sensor or to anything else, is not seen. The sensor says nothing about its own process, so a loader that gets inside it is not reported |
| **Stop it** | An ordinary user cannot. If it ends for another reason, systemd starts it again, and so does the kubelet | Root can, and so can whoever may delete the DaemonSet |

## What follows for whoever runs it

1. **Send the alerts to another machine as they come.** After an intruder is root, the ones on this machine are theirs.
2. **Be told when they stop coming.** With `-metrics` the sensor writes a line at a fixed interval, so silence means something.
3. **Treat lost events as an alert.** So is a start of the service that nobody asked for.
4. **Write narrow exceptions**, with the control group of the service where that is possible.
5. **Start it on a machine that you trust.** It does not look for what happened before.

## Out of scope

- Stealing or changing data without a shell and without becoming root.
- An implant that takes commands and never puts a shell or an interpreter on the network.
- Machines without BTF, kernels older than 5.15, kernels of arm64 older than 6.4, and anything that is not x86-64 or arm64.
- The other machines. One that is attacked from here is seen only as the other end of a connection.

To report a way of hurting the sensor itself, see [SECURITY.md](../SECURITY.md).
