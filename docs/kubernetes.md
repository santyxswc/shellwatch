# Running it on Kubernetes

On a node of Kubernetes the sensor runs as a DaemonSet: one pod on every node, which watches every process of that node, in a pod or out of it. An alert about a process in a pod says its namespace, its pod and its container.

The pod of the sensor talks to nobody. It has no token for the API server, no socket of the container runtime and no network that it uses. The names come from files of the node. [ADR 0025](adr/0025-a-pod-is-named-from-the-files-of-its-node.md) has the reasons.

## Installing it

A release has the manifests in one file, with the image named by its digest. Check the file first, as [any other file of the release](service.md):

```console
$ sha256sum --check --ignore-missing checksums.txt
$ kubectl apply -f shellwatch_v1.1.0_kubernetes.yaml
$ kubectl -n shellwatch rollout status daemonset/shellwatch
$ kubectl -n shellwatch logs daemonset/shellwatch
```

The same manifests are in [`packaging/kubernetes`](../packaging/kubernetes), one file for each object, with the image named by its version:

| File | What it makes |
| --- | --- |
| `00-namespace.yaml` | The namespace `shellwatch` |
| `10-networkpolicy.yaml` | A policy that allows no connection to or from its pods |
| `20-exceptions.yaml` | A ConfigMap with the [exceptions](#exceptions), which has none |
| `30-daemonset.yaml` | The sensor, on every node |

The alerts are lines of JSON on the standard output of the pod, in the [Elastic Common Schema](alerts.md), so whatever collects the logs of the pods of the cluster collects them. `-output=ocsf` in the arguments of the DaemonSet writes [OCSF](alerts.md#the-same-alerts-in-ocsf) instead. Send them out of the cluster as they come: after an intruder is root on a node, what is kept on that node is theirs.

## The image

`ghcr.io/santyxswc/shellwatch` holds the program, the licenses of what is in it, and nothing else: no shell, no C library, no package. The program is the same file that the archive and the packages of the release hold. The image has a tag for each version and none called `latest`. From v1.1.0 on, that tag is a list of two images, one for x86-64 and one for arm64, and a node pulls the one of its architecture; each of the two also has a tag of its own, the version followed by `-amd64` or `-arm64`. The digest below is the one of the list, and so is the one that is signed and has the statement.

A tag can be moved to another image by whoever may push to the registry. A digest cannot. This prints the digest of a version, and the two commands after it check that the image with that digest was built and signed by the release workflow of this repository:

```console
$ docker buildx imagetools inspect ghcr.io/santyxswc/shellwatch:v1.1.0 --format '{{json .Manifest}}' | jq -r .digest
sha256:…
$ cosign verify ghcr.io/santyxswc/shellwatch@sha256:… \
    --certificate-identity https://github.com/santyxswc/shellwatch/.github/workflows/release.yml@refs/tags/v1.1.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
$ gh attestation verify oci://ghcr.io/santyxswc/shellwatch@sha256:… --repo santyxswc/shellwatch
```

Then name the image by it in the DaemonSet, as the file of the release already does:

```yaml
          image: ghcr.io/santyxswc/shellwatch:v1.1.0@sha256:…
```

## The alerts

A shell that a web service in a pod was made to start, on the terminal:

```text
10:10:24.114277 alert incident=1 change=opened severity=critical rule=R1 name=direct-shell pid=4821 … lineage=["containerd-shim" "node" "bash"] container=3f2a9c1d3f2a namespace="shop" pod="web-7c9d" container_name="app" why=[…]
```

and in a line of JSON:

```json
"container": {"id": "3f2a9c1d3f2a…", "name": "app"},
"orchestrator": {"type": "kubernetes", "namespace": "shop", "resource": {"type": "pod", "id": "0f6a3d52-…", "name": "web-7c9d"}}
```

[alerts.md](alerts.md) has the fields of both formats. They do not all rest on the same thing:

| What | Where it comes from | Who can make it lie |
| --- | --- | --- |
| The id of the container, and the uid of the pod | The path of the control group of the process, which the kernel reports | Whoever may create control groups on the node: root, and a container that was given that right |
| The namespace and the name of the pod | The name of the directory `/var/log/pods/<namespace>_<pod>_<uid>`, which the kubelet makes | Whoever can make a directory there: root on the node, and a pod that was given `/var/log` of the node to write |
| The name of the container | The link `/var/log/containers/<pod>_<namespace>_<container>-<container id>.log`, which the kubelet makes, and which must lead into the directory of that pod | The same |

So the names say where to look, and they are not proof. A name that Kubernetes would not allow is not shown, and when two directories claim one uid neither is believed. Text is escaped as everywhere else. What nobody inside an ordinary pod can change is the uid and the id: with them, `kubectl get pods --all-namespaces -o json` tells the rest.

Some alerts have less:

- **The pod and no name of the container.** The kubelet makes the link a moment after it starts the container. A shell in that moment is reported with the pod, its namespace and the id of the container. The sensor asks again when it next sees a process of the container, five times at most, the last one 15 seconds after the first.
- **The container that holds the namespaces of a pod** (the "pause" container) has no log, and so no name.
- **Very long names.** When the name of the pod, the namespace, the name of the container and the id together pass 255 characters, the kubelet cuts the link and the end of the id is lost. The pod and the namespace are still said.
- **Only `pod_uid`** (`orchestrator.resource.id` alone). The directory of the pod was not found: the kubelet keeps its logs somewhere else, or the pod was deleted before the sensor first saw a process of it. Names that the sensor has learned stay until the control group of the container is removed, so a pod that is deleted during an incident keeps its names in the alerts of that incident.
- **A machine with no Kubernetes** has none of these fields, and the alerts are what they were.

The names are written into a recording as events of the kind `pod`, so a replay on another machine names the pod as the node did.

## What the pod may do

The systemd service starts with four capabilities and ends with none, as a user of its own, with no network and no file to write to. The pod is held to the same, with what Kubernetes has for it:

| Setting | Why |
| --- | --- |
| `hostPID: true` | The kernel programs report the process ids of the node. The sensor reads the path of a program that was already running from `/proc`, and finds it only among the processes of the node |
| `hostNetwork: false`, `hostIPC: false`, and a NetworkPolicy that allows nothing | It opens no connection and accepts none |
| `automountServiceAccountToken: false` | It never asks the API server anything |
| `runAsUser: 0`, with `-user=62871` | Kubernetes gives capabilities only to a container that starts as root. Once the programs are loaded the sensor becomes user and group 62871, in no other group, in every thread. Choose another number if something on your nodes has that one |
| `capabilities.drop: [ALL]`, `add: [BPF, PERFMON, SYS_PTRACE, SETUID, SETGID]` | `BPF` and `PERFMON` load the programs. `SYS_PTRACE` reads the paths in `/proc`. `SETUID` and `SETGID` are for becoming the other user. All five are given up before the first event is read, and below kernel 6.1 `BPF` is kept, as in the service |
| `privileged: false`, `allowPrivilegeEscalation: false` | No device of the node, and no way to more privileges through a program that grants them |
| `readOnlyRootFilesystem: true` | It writes to no file. The image has nothing to change either |
| `seccompProfile: RuntimeDefault` | The filter of system calls of the runtime, which lets `bpf` through for a process with `CAP_BPF` |
| `appArmorProfile: Unconfined` | The profile of the runtime lets a container read `/proc` only for its own processes. The sensor is there to read it for the others. This field needs Kubernetes 1.30 |
| `/sys/fs/cgroup` of the node, read-only | A container sees only its own control group otherwise, and the path of a group is what ties a process to its container and its pod |
| `/var/log/pods` and `/var/log/containers` of the node, read-only | The names of the pods and of their containers. The sensor reads the names in the two directories. It opens no log |
| Requests of 50m and 64Mi, limits of 500m and 256Mi | It used at most 33 MiB, and a third of a processor at 5,875 programs a second, in [the measurements](performance.md) |
| `tolerations: [operator: Exists]`, `priorityClassName: system-node-critical` | It runs on every node, those of the control plane too, and is not the first pod to go when a node is short of memory |

There is no `privileged: true`, no socket of the runtime, no file system of the node to write to, and no volume that is not read-only.

`hostPID` and `hostPath` are forbidden by the baseline level of the [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/), and a container that starts as root with added capabilities by the restricted one. So the namespace of the sensor is labelled `privileged`, which is the level that checks nothing. The label says what the namespace is allowed to hold, not what the pod does: that is the table above. Put nothing else in that namespace, and let few people change it. Whoever can change the DaemonSet can run a pod with the process ids of every node.

After it has become the other user, the process holds the programs and maps that it loaded, its standard output, and `/var/log/pods` as an open directory. With that directory it can list the names in it. It cannot open a log: the kernel asks for the right to pass through the directory each time, and user 62871 does not have it.

`make scan` runs a scanner over the manifests. It reports ten of the settings above, and [`packaging/trivyignore.yaml`](../packaging/trivyignore.yaml) has the reason for each. Anything else that it finds fails the build.

## Exceptions

The [exceptions](exceptions.md) are in the ConfigMap `shellwatch-exceptions`. After a change, start the pods again:

```console
$ kubectl -n shellwatch edit configmap shellwatch-exceptions
$ kubectl -n shellwatch rollout restart daemonset/shellwatch
```

An exception names a program by the path of its file, and the sensor looks at that file when it starts. The pod sees no file of the node but the ones it was given. For an exception about a program of the node, or about [a program in a container](exceptions.md#programs-inside-containers), mount the directory of that file into the pod, read-only and at the same path:

```yaml
          volumeMounts:
            - name: node-sbin
              mountPath: /usr/sbin
              readOnly: true
      volumes:
        - name: node-sbin
          hostPath:
            path: /usr/sbin
            type: Directory
```

An exception whose file is not found is left out, and the sensor says so when it starts, as on any machine. The ConfigMap is mounted as a single file (`subPath`), because the sensor does not read its exceptions through a link, and a ConfigMap that is mounted as a directory is made of links.

An exception cannot name a namespace or a pod. It names a file and where it runs, and the file of an image is the same in every pod that uses it.

## Refusing the shell

The DaemonSet only reports. `run -block` makes the kernel [refuse a shell on a connection](detections/R1-direct-shell.md#refusing-the-shell) before it runs, in a pod as anywhere else on the node, and the alert about a refusal says the pod like any other. It is not turned on in the manifests, and it was not tried in a cluster. To turn it on, the DaemonSet needs two changes:

```yaml
          args:
            - run
            - -block
          # …
          volumeMounts:
            - name: security
              mountPath: /sys/kernel/security
              readOnly: true
      volumes:
        - name: security
          hostPath:
            path: /sys/kernel/security
            type: Directory
```

- **The node must have `bpf` among its active security modules**, in `/sys/kernel/security/lsm`. Many distributions leave it out, Ubuntu among them, and then it takes the `lsm=` parameter of the kernel and a restart of the node. `cat /sys/kernel/security/lsm` on the node tells.
- **The sensor reads that file before it loads anything**, and a container does not have it: the directory is a file system of its own, which the runtime does not mount. That is what the volume is for. It is read-only, and the sensor reads that one file.
- **No capability more.** The programs that refuse are loaded and attached with `BPF` and `PERFMON`, which the DaemonSet already has, and they stay attached after the sensor gives both up.
- **On a node that cannot, the sensor does not start.** It ends with an error that says why, and never watches without refusing. The kubelet starts it again and again, so the pod of that node shows `CrashLoopBackOff` and the node has no sensor at all until `-block` is taken out or the kernel is fixed. In a cluster where only some nodes can, use two DaemonSets with a `nodeSelector` each, and `-block` in one of them.
- Run without `-block` first, and write the [exceptions](#exceptions) that the alerts ask for, as [for the service](service.md). What is refused is refused for every pod of the node.

## What it needs, and what was not tried

- A kernel from 5.15 on with BTF, from 6.4 on a node of arm64, and the unified control group hierarchy (cgroup v2), as [everywhere](../README.md#limitations-today).
- A cluster with nodes of arm64 was not tried. The image of arm64 is built and its program passes the tests of the kernel on an arm64 runner, but the DaemonSet was only ever run on x86-64.
- The paths of the control groups that the kubelet makes with containerd and with CRI-O, with the systemd driver and with the other. A path longer than 255 characters is cut by the sensor, and then the container is not named.
- The logs of the pods in `/var/log/pods`. A kubelet that was told another place (`podLogsDir`) needs that directory as the `pod-logs` volume of the DaemonSet.
- The test in CI runs k3s, with containerd and the systemd driver, on Ubuntu. CRI-O, a node with SELinux, and pods with user namespaces were not tried. On a node with SELinux the container will probably need a type that may load BPF programs.
- A cluster whose nodes are containers, as kind makes them, is not a place for the sensor: the kernel programs report the process ids of the machine, and the pod would see those of the container that plays the node.
- The [eleventh detection](detections/A1-account-change.md) looks at the `/etc` of the node, and not at that of the pod: it takes the root directory of the first process of the node, which the pod sees because of `hostPID`. The `/etc` of the node is not mounted in the pod, and does not need to be. A pod that is given the `/etc` of the node and changes its accounts is `high`. None of this was tried on a cluster.
- `kubectl exec` into the pod of the sensor finds no shell to start. `kubectl logs` is how to look at it.

## Two flags that the DaemonSet uses

| Flag | What it does |
| --- | --- |
| `-user ID` | After the programs are loaded and before the first event is read, become the user and the group `ID`, in no other group, and then give up every capability. The process must be root with `CAP_SETUID` and `CAP_SETGID`. If it cannot change, it ends without reading an event |
| `-hostname NAME` | Write `NAME` as the machine in the alerts. A pod has a hostname of its own, which is the name of the pod. The DaemonSet gives the name of the node |

## How it is tested

The job `Kubernetes (runner)` of [the CI workflow](../.github/workflows/ci.yml) runs [`test/kubernetes/check.sh`](../test/kubernetes/check.sh). It starts k3s on the runner, so that the node is the machine and not a container, gives it the image that was just built, and applies the manifests of this directory as they are. Then it checks that every thread of the sensor is user 62871 with no capability and no way to new ones, that the pod is not on the network of the node, has no token and cannot write to its file system. It opens a shell from a pod of another namespace on a connection to the node, and checks that the alert says that namespace, that pod, its uid, the name of the container and its id.

The job `Image` scans the image for known vulnerabilities and the manifests for settings to question.
