# @file Makefile
# @brief Developer entry points: build, tests, the kernel matrix and the pinned regeneration of the BPF object.
# @author Santiago Caicedo

SHELL := /bin/sh

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Kernel integration tests run inside a throwaway VM booted by vimto.
VIMTO_VERSION ?= v0.5.0
VIMTO ?= bin/vimto
KERNEL ?= 6.12
KERNEL_IMAGE ?= ghcr.io/cilium/ci-kernels:$(KERNEL)
KERNEL_PKGS := ./internal/adapters/ebpfsource/
# What only runs in a VM: the module of the lab is never loaded anywhere else.
VM_PKGS := $(KERNEL_PKGS) ./test/labmodule/

# The attack corpus can run inside a container of this image.
LAB_IMAGE_NAME ?= shellwatch-corpus
# What the lab runs: the attack corpus, the escalations, the benign suite, and what an exception does not cover.
LAB_TESTS ?= ^(TestTechniques|TestEscalations|TestLoads|TestAccounts|TestScenarios|TestExceptionForTheServiceDoesNotCoverAnotherSshd)$$

# The kernel object is compiled and formatted only with the pinned builder image.
BUILDER_IMAGE ?= shellwatch-builder
C_SOURCES := $(wildcard bpf/*.c bpf/*.h test/labmodule/src/*.c test/labsetuid/src/*.c)
GENERATED_DIR := internal/adapters/ebpfsource
IN_BUILDER = docker run --rm --user "$$(id -u):$$(id -g)" \
	-e HOME=/tmp -e GOCACHE=/tmp/go-build -e GOFLAGS=-buildvcs=false -e GOPROXY=off \
	-v "$$(go env GOMODCACHE):/go/pkg/mod:ro" -v "$(CURDIR):/src" -w /src $(BUILDER_IMAGE)

.PHONY: all build packages image scan test test-packages test-vm test-vm-arm64 test-host-root test-service test-kubernetes lab lab-host-root lab-image cve demo bench compare compare-container compare-host-root builder generate check-generate vmlinux lint lint-go lint-c fmt-c

all: build

# The architecture the program, the packages and the image are made for: amd64 or arm64. It is the one of this
# machine unless another is asked for, e.g. make packages ARCH=arm64. Nothing of the other one is run here.
ARCH ?= $(shell go env GOARCH)

## build: static binary in bin/shellwatch, for ARCH
build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/shellwatch ./cmd/shellwatch

# The tool that makes the packages, pinned.
NFPM_IMAGE ?= goreleaser/nfpm:v2.49.2@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61
# The dates inside a package are those of the commit, so that two builds of it are the same.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
# Every version has a directory of its own, with one package of each format.
PACKAGES := bin/packages/$(VERSION)

## packages: the program, and with it the Debian and the RPM package, in bin/packages/VERSION, for ARCH
packages: build
	mkdir -p "$(PACKAGES)"
	for format in deb rpm; do \
		docker run --rm --user "$$(id -u):$$(id -g)" --network none -e VERSION="$(VERSION)" -e ARCH="$(ARCH)" -e SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" \
			-v "$(CURDIR):/src" -w /src $(NFPM_IMAGE) package -f packaging/nfpm.yaml -p $$format -t "$(PACKAGES)/shellwatch.$$format" || exit 1; \
	done

# The container image of the sensor.
IMAGE ?= shellwatch:$(VERSION)

## image: the container image of the sensor, IMAGE, with the program of `make build` and nothing else, for ARCH
# The image starts from nothing and no command runs while it is built, so one of another architecture is made
# without emulating it.
image: build
	docker build -q --platform "linux/$(ARCH)" -f packaging/docker/Dockerfile --build-arg VERSION="$(VERSION)" \
		--build-arg REVISION="$$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
		--build-arg SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" -t "$(IMAGE)" .

# The scanner of the image and of the manifests, pinned.
TRIVY_IMAGE ?= ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
TRIVY = docker run --rm --user "$$(id -u):$$(id -g)" -e HOME=/tmp -v "$(CURDIR):/src:ro" -w /src/packaging $(TRIVY_IMAGE)

## scan: look for known vulnerabilities and secrets in the image, and for settings to question in the Dockerfile
## and the manifests; what is left as it is has its reason in packaging/trivyignore.yaml
scan: image
	docker save "$(IMAGE)" -o bin/shellwatch-image.tar
	$(TRIVY) image --quiet --exit-code 1 --severity HIGH,CRITICAL --scanners vuln,secret --input /src/bin/shellwatch-image.tar
	$(TRIVY) config --quiet --exit-code 1 --ignorefile trivyignore.yaml .

## test-packages: install, upgrade and remove both packages in throwaway containers; the sensor is not run
test-packages: packages
	docker run --rm -v "$(CURDIR)/$(PACKAGES):/p:ro" -v "$(CURDIR)/test/service:/t:ro" debian:13 sh /t/packages.sh /p/shellwatch.deb
	docker run --rm -v "$(CURDIR)/$(PACKAGES):/p:ro" -v "$(CURDIR)/test/service:/t:ro" fedora:43 sh /t/packages.sh /p/shellwatch.rpm

## test: unit tests; needs neither root nor a kernel
test:
	go test -race ./...

bin/vimto:
	GOBIN="$(CURDIR)/bin" CGO_ENABLED=0 go install github.com/go-vimto/vimto@$(VIMTO_VERSION)

## test-vm: kernel integration tests in a VM, e.g. make test-vm KERNEL=5.15
# Without cgo, like the binary of a release: only then can a program give up its privileges in all its threads.
test-vm: $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	CGO_ENABLED=0 SHELLWATCH_KERNEL_TESTS=1 $(VIMTO) -kernel $(KERNEL_IMAGE) -- go test -count=1 -v -timeout 15m $(VM_PKGS)

# What an emulated guest of arm64 runs instead of the programs of this machine, which it cannot run.
ARM64_USERLAND ?= docker.io/library/debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# The tests it runs: the one that compares the kernel with the oldest one that arm64 can use, and those of what
# is captured, of the descriptors of a process and of a relayed shell. Not all of them: emulated, each takes
# seconds where it took a fraction of one, and the files of the guest belong to whoever started it and not to
# root, which the tests of exceptions and of set-user-ID programs take, rightly, for a system that somebody
# else controls.
ARM64_TESTS ?= ^(TestTheKernelAgreesWithTheFloor|TestExec(IsReported|ReportsTheName.*)|Test(Long|Script|Fork|Exit|Threads|SnapshotDescribes|CgroupsAre|Loss|SocketOnStdio|Accepted|OtherSockets|Ordinary|Closed|Shell|SetUserIDBit).*|TestA(Link|CopyUnder|HardLink|NameOfAFile).*)$$

## test-vm-arm64: a part of the same tests on a kernel of arm64, e.g. make test-vm-arm64 KERNEL=6.6. On a
## machine of x86-64 the kernel is emulated, which is many times slower, and needs qemu-system-aarch64. On a
## kernel older than 6.4 every test but one says that the sensor cannot run there, and that one checks it.
test-vm-arm64: $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	GOARCH=arm64 CGO_ENABLED=0 SHELLWATCH_KERNEL_TESTS=1 $(VIMTO) -userland $(ARM64_USERLAND) -kernel $(KERNEL_IMAGE) -- \
		go test -count=1 -v -timeout 15m -run '$(ARM64_TESTS)' $(KERNEL_PKGS)

## test-host-root: kernel integration tests on the running kernel, with sudo (meant for CI runners);
## SHELLWATCH_DOCKER_TESTS=1 adds the ones that start a container
test-host-root:
	CGO_ENABLED=0 go test -c -o bin/ebpfsource.test $(KERNEL_PKGS)
	sudo SHELLWATCH_KERNEL_TESTS=1 SHELLWATCH_DOCKER_TESTS=$(SHELLWATCH_DOCKER_TESTS) bin/ebpfsource.test -test.v -test.count=1

## test-service: install the service on this machine, attack it and remove it, with sudo (only for CI runners)
test-service: packages
	sudo CI=$(CI) test/service/check.sh "$(CURDIR)/$(PACKAGES)/shellwatch.deb"

# The program of k3s, which the workflow downloads, and the image that the DaemonSet names.
K3S ?= bin/k3s
MANIFEST_IMAGE = $(shell sed -n 's/^ *image: *//p' packaging/kubernetes/30-daemonset.yaml)

## test-kubernetes: run the sensor in a Kubernetes of one node on this machine, as the manifests say, and open a
## shell from a pod, with sudo (only for CI runners)
test-kubernetes:
	$(MAKE) image IMAGE="$(MANIFEST_IMAGE)"
	docker save "$(MANIFEST_IMAGE)" -o bin/shellwatch-image.tar
	sudo CI=$(CI) test/kubernetes/check.sh "$(K3S)" bin/shellwatch-image.tar

## lab: the attack corpus and the benign suite against the sensor in a VM, e.g. make lab KERNEL=5.15
# More memory than the kernel tests get. The programs of the guest are those of this machine, read over 9p in
# messages of one megabyte, and the 9p of an old kernel asks for that megabyte in one piece with every request.
# Once, on 5.15, a program that only listed a directory was told "Cannot allocate memory".
lab: $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	SHELLWATCH_KERNEL_TESTS=1 $(VIMTO) -memory 1G -kernel $(KERNEL_IMAGE) -- go test -count=1 -v -timeout 30m -run '$(LAB_TESTS)' ./test/corpus/

## cve: public exploits of two real vulnerabilities against the sensor, each in a VM; see docs/cve.md
CVES ?= sudo glibc
cve: build $(if $(filter bin/vimto,$(VIMTO)),bin/vimto) $(CVES:%=bin/cve-%.tar)
	for name in $(CVES); do \
		$(VIMTO) -sudo -memory 3G -kernel $(KERNEL_IMAGE) exec -- \
			sh test/cve/guest.sh bin/shellwatch "bin/cve-$$name.tar" "$$name" || exit 1; \
	done

# A vulnerable system goes straight to an archive: no image of it is kept, and it is unpacked only in the VM.
bin/cve-%.tar: test/cve/%/Dockerfile $(wildcard test/cve/glibc/*)
	docker build --output type=tar,dest=$@ test/cve/$*

## demo: record an attack next to the sensor in a VM, and make the picture of the README from it
demo: build $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	$(VIMTO) -sudo -kernel $(KERNEL_IMAGE) exec -- \
		sh -c 'python3 test/demo/record.py bin/shellwatch /tmp/recording.json >&2 && cat /tmp/recording.json' > bin/recording.json
	cp bin/recording.json test/demo/recording.json
	python3 -I test/demo/render.py test/demo/recording.json docs/images/demo.svg

# The comparison with other tools: which one, in which of its two configurations, and where the results go.
TOOL ?= falco
CONFIG ?= default
COMPARE_DIR := $(CURDIR)/bin/cmp
COMPARE_RESULTS := $(COMPARE_DIR)/results

## bench: what the sensor costs, in a VM of KERNEL with BENCH_CPUS processors. Leave the computer alone meanwhile.
BENCH_CPUS ?= 2
bench: build $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	CGO_ENABLED=0 go build -o bin/bench ./test/bench
	$(VIMTO) -sudo -smp cpus=$(BENCH_CPUS) -kernel $(KERNEL_IMAGE) exec -- bin/bench $(BENCH_FLAGS)

## compare: the corpus and the benign suite next to another tool in a VM, e.g.
## make compare TOOL=falco CONFIG=closest KERNEL=6.12; TOOL is falco, tetragon, tracee or shellwatch.
## test/corpus/compare/fetch.sh downloads the tools first. Never run these tools outside a throwaway machine.
compare: $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	mkdir -p "$(COMPARE_RESULTS)"
	CGO_ENABLED=0 SHELLWATCH_KERNEL_TESTS=1 SHELLWATCH_COMPARE=$(TOOL) SHELLWATCH_COMPARE_CONFIG=$(CONFIG) \
		SHELLWATCH_COMPARE_DIR="$(COMPARE_DIR)" SHELLWATCH_COMPARE_REPORT="$(COMPARE_RESULTS)/$(TOOL)-$(CONFIG)-$(KERNEL)" \
		$(VIMTO) -memory 2G -kernel $(KERNEL_IMAGE) -- go test -count=1 -v -timeout 45m -run '^TestCompare$$' ./test/corpus/

## compare-container: the same with every technique inside a container, with an engine started in the VM;
## the image of `make lab-image` must exist
compare-container: $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	mkdir -p "$(COMPARE_RESULTS)"
	docker save $(LAB_IMAGE_NAME) -o "$(COMPARE_DIR)/lab-image.tar"
	CGO_ENABLED=0 go test -c -o bin/corpus.test ./test/corpus/
	SHELLWATCH_KERNEL_TESTS=1 SHELLWATCH_COMPARE=$(TOOL) SHELLWATCH_COMPARE_CONFIG=$(CONFIG) \
		SHELLWATCH_COMPARE_DIR="$(COMPARE_DIR)" SHELLWATCH_COMPARE_REPORT="$(COMPARE_RESULTS)/$(TOOL)-$(CONFIG)-$(KERNEL)-container" \
		$(VIMTO) -sudo -memory 5G -kernel $(KERNEL_IMAGE) exec -- sh "$(CURDIR)/test/corpus/compare/container.sh" \
		"$(COMPARE_DIR)/lab-image.tar" $(LAB_IMAGE_NAME) "$(CURDIR)/bin/corpus.test"

## compare-host-root: the same on the running kernel, with sudo (only for CI runners); LAB_IMAGE=name runs
## every technique inside a container of that image
compare-host-root:
	@[ "$(CI)" = true ] || { echo "this loads other sensors into the running kernel; it runs only in CI" >&2; exit 1; }
	mkdir -p "$(COMPARE_RESULTS)"
	CGO_ENABLED=0 go test -c -o bin/corpus.test ./test/corpus/
	cd test/corpus && sudo SHELLWATCH_KERNEL_TESTS=1 SHELLWATCH_LAB_IMAGE=$(LAB_IMAGE) \
		SHELLWATCH_COMPARE=$(TOOL) SHELLWATCH_COMPARE_CONFIG=$(CONFIG) SHELLWATCH_COMPARE_DIR="$(COMPARE_DIR)" \
		SHELLWATCH_COMPARE_REPORT="$(COMPARE_RESULTS)/$(TOOL)-$(CONFIG)-host" \
		"$(CURDIR)/bin/corpus.test" -test.v -test.count=1 -test.timeout 45m -test.run '^TestCompare$$'

## lab-image: the container image with the programs the techniques use
lab-image:
	docker build -q -t $(LAB_IMAGE_NAME) test/corpus

## lab-host-root: the attack corpus and the benign suite on the running kernel, with sudo (meant for CI
## runners); LAB_IMAGE=name runs every technique inside a container of that image and gives it to the
## scenarios that use containers, LAB_REPORT=file and BENIGN_REPORT=file write the results
lab-host-root:
	go test -c -o bin/corpus.test ./test/corpus/
	sudo SHELLWATCH_KERNEL_TESTS=1 SHELLWATCH_LAB_IMAGE=$(LAB_IMAGE) SHELLWATCH_LAB_REPORT=$(LAB_REPORT) \
		SHELLWATCH_BENIGN_REPORT=$(BENIGN_REPORT) \
		bin/corpus.test -test.v -test.count=1 -test.timeout 30m -test.run '$(LAB_TESTS)'

builder:
	docker build -q -t $(BUILDER_IMAGE) build

## generate: rebuild the BPF objects of both architectures and their Go bindings inside the builder image
generate: builder
	go mod download
	$(IN_BUILDER) go generate ./...

## check-generate: fail if the committed generated files differ from a fresh build
check-generate: generate
	@test -z "$$(git status --porcelain -- $(GENERATED_DIR))" || { \
		echo "generated files are stale; run 'make generate' and commit the result:"; \
		git status --short -- $(GENERATED_DIR); exit 1; }

# The architecture whose kernel types are regenerated, as the kernel names it: x86 or arm64.
VMLINUX_ARCH ?= x86

## vmlinux: regenerate the kernel type header of VMLINUX_ARCH from a kernel of the test matrix
## (see bpf/vmlinux/README.md)
vmlinux: builder $(if $(filter bin/vimto,$(VIMTO)),bin/vimto)
	VIMTO=$(VIMTO) BUILDER_IMAGE=$(BUILDER_IMAGE) build/vmlinux.sh $(VMLINUX_ARCH)

lint: lint-go lint-c

lint-go:
	golangci-lint run

## lint-c: check the formatting of the BPF sources with the pinned clang-format
lint-c: builder
	$(IN_BUILDER) clang-format --dry-run -Werror $(C_SOURCES)

## fmt-c: format the BPF sources in place
fmt-c: builder
	$(IN_BUILDER) clang-format -i $(C_SOURCES)
