---
status: accepted
date: 2026-12-26
---

# A pod is named from the files of its node

## Context and Problem Statement

An alert says the container of a process by its id, which comes from the path of the control group. On a node of Kubernetes that is not what somebody looks for. They look for a namespace, a pod and the name of a container, and the id is of no use once the container is gone.

The sensor talks to nobody ([ADR 0019](0019-the-sensor-gives-up-its-privileges-once-it-watches.md)): it has no network, and by the time it reads what an attacker chose it has no privileges. Where can the names come from, and how does the sensor run on every node without giving that up?

## Decision Drivers

* No connection: not to the API server, and not to the socket of the container runtime. The first needs a network and a token. The second lets its holder start a container with any privilege, which is root on the node.
* The names must be found by a process that is no longer root and has no capability.
* A recording must replay to the same alerts, with the same names, on a machine that is not a node.
* A machine with no Kubernetes behaves as before.
* The pod of the sensor asks for as little as the systemd service does.

## Considered Options

1. Ask the API server, with a service account that may list pods
2. Ask the container runtime over its socket
3. Read the kubelet's own records under `/var/lib/kubelet/pods`
4. Read the names of the directories where the kubelet keeps the logs of the pods

## Decision Outcome

Chosen option: "Read the names of the directories where the kubelet keeps the logs of the pods".

**The uid of the pod comes from the kernel.** The kubelet puts every pod in a control group that is called after its uid: `kubepods-burstable-pod<uid>.slice` with the systemd driver, where the dashes of the uid are underscores, and `kubepods/burstable/pod<uid>` with the other. The sensor already has the path of every control group. It reads the uid from it, next to the id of the container.

**The names come from two directories.** The kubelet makes `/var/log/pods/<namespace>_<pod>_<uid>` before the first container of a pod, and after it has started a container it makes the link `/var/log/containers/<pod>_<namespace>_<container>-<container id>.log`. The first says the namespace and the name of a pod with a uid. The second says which container of that pod has an id, and it counts only if it leads into the directory of that pod. None of the three names can have an underscore, so a name splits one way only. Whatever is not a name that Kubernetes allows is skipped, and when two entries answer one question there is no answer.

**No longer root.** The kubelet makes `/var/log/pods` for root alone. The sensor opens that one directory while it starts and keeps it open. With it, it can list the names in the directory, and nothing else: the kernel checks the right to pass through a directory at every use, and that right is gone. `/var/log/containers` can be read by every user of the node. If the first directory was not there, or could not be opened, the links of the second say the pod as well, once a container of it has started.

**The names are events.** When a process shows up in a pod whose names are not known, the sensor looks them up and writes an event of a new kind, `pod`, before the event of the process. The table of processes learns the names from that event and from nothing else, and so does a replay. The names stay with the control group and go when it is removed. A lookup that finds nothing is tried again when the group is seen again, after 1, 2, 4 and 8 seconds, five times in all. The kubelet makes the link of a container a moment after the container starts, so the first lookup often has the pod and not yet the container.

**The format of a recording is version 7.** It has one more kind of line, `pod`, with the id of the control group, the uid, the namespace, the name of the pod and, if it is known, the name of the container. A sensor of an older version refuses the file instead of skipping lines that it does not know.

**The DaemonSet starts as root and does not stay root.** Kubernetes gives capabilities only to a container whose user is root. The container drops every capability and adds five: `BPF` and `PERFMON` to load the programs, `SYS_PTRACE` to read the path of what was already running, and `SETUID` and `SETGID` for one use: with `-user`, the sensor becomes a user that nothing else is, in every thread, before it gives up all capabilities. Root with no capabilities would still own the files of root and could signal its processes, because the pod shares the process ids of the node.

### Consequences

* Good, because the pod has no token, no network that it uses, no socket of the runtime, and no volume it can write to.
* Good, because the names are in the recording: a replay on a laptop names the pod.
* Good, because the lookup costs a listing of one or two directories, a few times for each container, and nothing for a process outside a pod.
* Good, because the same code names pods under the systemd service, when the machine is a node.
* Bad, because the names are a pointer and not proof. Whoever is root on the node can make a directory in `/var/log/pods`, and so can a pod that was given `/var/log` to write. The kubelet does not protect those names, and the sensor cannot do it for it. The uid and the id of the container come from the kernel, through the path of the control group, and that path is chosen by whoever may create groups. `docs/kubernetes.md` says what each field rests on.
* Bad, because a shell that starts in the first moment of a container can be reported with the pod and without the name of the container. The id of the container is always there.
* Bad, because the container that holds the namespaces of a pod has no log and so no name, and names long enough to make the link pass 255 characters lose the end of the id, so the container is not named.
* Bad, because the links in `/var/log/containers` are called legacy in the code of the kubelet. If they go, the name of the container goes with them, and the pod and its namespace stay.
* Bad, because a kubelet that keeps the logs elsewhere (`podLogsDir`) needs that directory mounted at `/var/log/pods` in the pod of the sensor.
* Bad, because the namespace of the sensor must allow what the Pod Security Standards call privileged: the process ids of the node and three directories of it. The container itself is not privileged.
* Neutral, because the labels of a pod, its owner and its image are not in the alert. They are one query away with the uid.

Option 1 gives labels and owners too, at the cost of a network, a token that can list every pod of the cluster, and answers that a replay does not have unless they are recorded. Option 2 gives its holder the node. Option 3 has the uid and the names of the containers. The namespace is in no file there, and the name of the pod only as its hostname, which a pod can set to something else.

### Confirmation

`internal/app/proctable/pod_test.go` reads the uid from the paths of both drivers and of every class of pod. `internal/adapters/podlogs/podlogs_test.go` reads made-up nodes, with hostile names, with two claims for one uid, and with the directory of the pods closed to the user of the test. `internal/app/pods_test.go` checks when a lookup is tried again and when the names are forgotten. `internal/adapters/privilege/privilege_linux_test.go` checks, as root, that every thread changes its user and keeps no capability. The job `Kubernetes (runner)` of CI starts a cluster of one node with k3s on the runner, applies the manifests as they are, opens a shell from a pod, and checks the namespace, the pod, the uid, the name and the id of the container in the alert, and the user and the capabilities of every thread of the sensor.
