# Contributing

## Prerequisites

- Linux on amd64. The code also builds and runs on arm64, but the kernels of the test matrix run in virtual machines of amd64, and on arm64 they are emulated: see `make test-vm-arm64`.
- Go, at the version declared in `go.mod`.
- `make`.
- Docker, to regenerate the BPF objects and to check the formatting of the BPF sources.
- [vimto](https://github.com/go-vimto/vimto) and QEMU, to test against specific kernels. KVM makes it much faster.

## Build and test

```console
$ make build
$ make test
$ make test-vm KERNEL=6.12
```

`make test` needs no privileges. `make test-vm` loads the BPF programs in a virtual machine that runs the given kernel; run it for any change to what is captured or how it is loaded. CI repeats it on every supported kernel.

The kernel tests keep one sensor attached from the first test to the last. A test that asks for a sensor with no options, with `record` or `watch`, gets that one, started over: nothing from before is left to read, and the processes are described again as they are. A test about how a sensor starts or stops, one that takes a program off its hook or writes to the maps of the kernel side, and one that reads what a sensor counted since it was opened, asks for a sensor of its own with `recordAlone` or `watchAlone`. Any option gives one too. [`standing_kernel_test.go`](internal/adapters/ebpfsource/standing_kernel_test.go) says why.

`make lint` checks the Go and C sources, and CI also runs `govulncheck`.

## BPF code

The sources are in `bpf/`. The objects generated from them are committed, so after touching anything in `bpf/` run:

```console
$ make generate
```

and commit the result together with the change. There is one object for x86-64 and one for arm64, built from the same sources, and both are regenerated. CI fails if the committed files do not match the sources.

Userspace code is licensed under Apache-2.0. The BPF C code is dual licensed `GPL-2.0-only OR BSD-2-Clause`; contributions are accepted under the license of the files they change.

## Testing with attacks

Run attack tooling, such as reverse shells and privilege escalation exploits, **only in disposable virtual machines that you own**. Never run it on a machine that matters or on anyone else's system.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `ci:`, ...).
- Sign your commits.
- Open pull requests against `main`. CI must be green before merging.
- Keep a pull request focused on one change and include tests for it.

Report security problems privately as described in `SECURITY.md`.
