# Running it as a service

A release has a Debian and an RPM package:

```console
$ sudo apt install ./shellwatch_v0.9.0_linux_amd64.deb    # or: sudo dnf install ./shellwatch_v0.9.0_linux_amd64.rpm
$ sudoedit /etc/shellwatch/exceptions.yaml
$ sudo systemctl enable --now shellwatch
```

The packages and the archive of arm64 have `arm64` in their names where these have `amd64`. They are there from v1.1.0 on, and what was tried on arm64 and what was not is in [the README](../README.md#arm64).

Before installing, check that the files are the ones that the release workflow of this repository built. `checksums.txt` lists every file of the release and is signed with the identity of that workflow, with no key that somebody keeps; each package also has a statement of where and how it was built:

```console
$ cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity https://github.com/santyxswc/shellwatch/.github/workflows/release.yml@refs/tags/v1.0.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
$ sha256sum --check --ignore-missing checksums.txt
$ gh attestation verify shellwatch_v1.0.0_linux_amd64.deb --repo santyxswc/shellwatch
```

The signature of the checksums is there from v1.0.0 on. The releases before it have the checksums and the statements.

The installation does not start the service: the [exceptions](exceptions.md) of the machine come first. The file that is installed has none, and there is an example in `/usr/share/doc/shellwatch`. An upgrade keeps your file, and starts the new version if the old one was running.

Without a package, [`packaging/systemd/shellwatch.service`](../packaging/systemd/shellwatch.service) runs the sensor under systemd. The archive of a release has it too.

```console
$ sudo install -m 0755 shellwatch /usr/bin/shellwatch
$ sudo install -D -m 0644 examples/exceptions.yaml /etc/shellwatch/exceptions.yaml
$ sudo install -m 0644 systemd/shellwatch.service /etc/systemd/system/shellwatch.service
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now shellwatch
```

Look at the [exceptions](exceptions.md) before you start it. The example has the three that sshd needs, with the paths and the name of the unit of one distribution. An exception for a program that is not on the machine is left out, and the sensor says so when it starts.

The service is started when the sensor is watching: `systemctl start` comes back once every program is attached and what was already running has been read.

## The alerts

Each one is a line of JSON in the journal, in the form that [alerts.md](alerts.md) describes:

```console
$ journalctl -u shellwatch -o cat -f | grep '^{' | jq '{rule: .rule.name, severity: .shellwatch.severity, process: .process.command_line}'
```

The other lines of the journal are messages for the operator. To have the alerts in a file, for a program that collects logs, add this with `systemctl edit shellwatch`:

```ini
[Service]
LogsDirectory=shellwatch
StandardOutput=append:/var/log/shellwatch/alerts.json
```

systemd opens the file and keeps it open, so a program that rotates it has to copy it and empty it (`copytruncate`), or start the service again.

## Refusing the shell

The service only reports. To have it [refuse a shell on a connection](detections/R1-direct-shell.md#refusing-the-shell) before it runs, add `-block` to its command with `systemctl edit shellwatch`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/shellwatch run -output ecs -metrics 5m -exceptions /etc/shellwatch/exceptions.yaml -block
```

- Look at `sudo shellwatch doctor` first. Its line `Blocking` says whether this kernel can. It needs `bpf` in `/sys/kernel/security/lsm`, which on many distributions means adding it to the `lsm=` parameter of the kernel and starting the machine again.
- The unit needs nothing more. The programs are loaded with the same two capabilities, and the list of security modules is a file that anybody can read.
- If the kernel cannot, the service does not start, and the journal says why. `Restart=always` tries again every two seconds, so take `-block` out or fix the kernel.
- Run it for some days without `-block` first, and write the [exceptions](exceptions.md) that the alerts ask for. A critical alert of the first detection that is expected on your machine is a program that `-block` would stop.
- While the service is stopped or starting again, nothing is refused.

This drop-in was not run under systemd here. The same sensor is tested without its capabilities and refusing, in a virtual machine, by `TestASourceGoesOnWithoutItsPrivileges/with-block`.

## What it may do

The sensor reads names, paths and arguments that an attacker has chosen. A mistake there should not be one in a process that can do anything. The reasons are in [ADR 0019](adr/0019-the-sensor-gives-up-its-privileges-once-it-watches.md).

| | At the start | Once it is watching |
| --- | --- | --- |
| User | One that exists only while the service runs | The same |
| Capabilities | `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH` | None. On a kernel older than 6.1, `CAP_BPF` |
| New privileges | Refused | Refused |
| Network | None: a namespace of its own with nothing in it | The same |
| Files | Read only, and no `/home` | The same |
| Programs | It can execute none but itself | The same |
| System calls | Those of an ordinary service, and `bpf` | The same |

`systemd-analyze security shellwatch` gives it 1.3 of 10, where 10 is a service with no protection.

- **The sensor gives up its capabilities by itself**, in the service and outside it. With `sudo shellwatch run` it is still user 0 afterwards, so it can still do what the owner of the files of root can.
- `CAP_SYS_PTRACE` is there to read the path of the programs that were already running. Without it the sensor works, and an alert about one of those has no path.
- `CAP_DAC_READ_SEARCH` is there to find the files that the [exceptions](exceptions.md#programs-inside-containers) name in the layers of the containers, in directories that only root can enter. Without it those exceptions are left out, and the sensor says so.
- If the sensor ends for any reason, a signal included, it is started again two seconds later. Only `systemctl stop` ends it.
- On a machine that is a node of Kubernetes, the service names the pod of a process as the [DaemonSet](kubernetes.md#the-alerts) does. It opens `/var/log/pods` while it starts and keeps it open, because the kubelet makes that directory for root alone. If the directory comes later, the pod is named from `/var/log/containers`, once one of its containers has started.

## What it does not protect from

Whoever is root can stop the service, replace the program or detach what is in the kernel, and with that what refuses a shell. Send the alerts to another machine as they come. An alert on the end of the alerts, or on the start of the service at an odd time, tells more than the sensor can.
