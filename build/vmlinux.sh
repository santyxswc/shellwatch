#!/bin/sh
# @file vmlinux.sh
# @brief Regenerates bpf/vmlinux/<arch>/vmlinux.h from the type information of one kernel of the test matrix.
#        The kernel is booted in a VM only to copy its BTF out; the header is then dumped in a container.
# @author Santiago Caicedo
#
# Usage: build/vmlinux.sh [x86|arm64] [kernel image]
# Needs bin/vimto (make bin/vimto), Docker and the builder image (make builder). For an architecture that is
# not the one of this machine it also needs the QEMU of that architecture, and the kernel is emulated.
set -eu

arch="${1:-x86}"
# The kernel is named by digest: a tag moves with every point release. The digest is the one of the list of
# the image, which holds the kernel of both architectures.
image="${2:-ghcr.io/cilium/ci-kernels@sha256:04b7aaf16ebae99d14cc74789f533df69ee1cb74e2dee43d5f7409e89dfc9823}"
builder="${BUILDER_IMAGE:-shellwatch-builder}"
vimto="${VIMTO:-bin/vimto}"
# What the guest runs when it cannot run the programs of this machine: a shell and cp are all it takes.
userland="docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"

case "$arch" in
x86) goarch=amd64 ;;
arm64) goarch=arm64 ;;
*)
	echo "unknown architecture '$arch': x86 or arm64" >&2
	exit 2
	;;
esac
out="bpf/vmlinux/$arch/vmlinux.h"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# A guest of another architecture cannot run the shell of this machine, so it gets one of its own.
if [ "$goarch" = "$(go env GOHOSTARCH)" ]; then
	"$vimto" -kernel "$image" -volume "$work:/out" exec -- \
		sh -c 'cp /sys/kernel/btf/vmlinux /out/vmlinux.btf && uname -r > /out/release'
else
	GOARCH="$goarch" "$vimto" -userland "$userland" -kernel "$image" -volume "$work:/out" exec -- \
		sh -c 'cp /sys/kernel/btf/vmlinux /out/vmlinux.btf && uname -r > /out/release'
fi

# bpftool is not part of the builder image: its package version follows the kernel of the distribution and
# cannot be pinned for long. The version that was used is printed and recorded next to the header.
docker run --rm -v "$work:/work" "$builder" sh -ceu '
	apt-get update -qq
	apt-get install -qq -y --no-install-recommends bpftool > /dev/null
	bpftool btf dump file /work/vmlinux.btf format c > /work/vmlinux.h
	bpftool version > /work/bpftool
	dpkg-query -W -f "\${Version}\n" bpftool >> /work/bpftool
	chmod a+r /work/vmlinux.h /work/bpftool
'

mkdir -p "$(dirname "$out")"
cp "$work/vmlinux.h" "$out"
echo "kernel image:  $image"
echo "kernel:        $(cat "$work/release")"
echo "bpftool:       $(tr '\n' ' ' < "$work/bpftool")"
echo "BTF SHA-256:   $(sha256sum "$work/vmlinux.btf" | cut -d' ' -f1)"
echo "SHA-256:       $(sha256sum "$out" | cut -d' ' -f1)"
echo "Record these in bpf/vmlinux/README.md, then run 'make generate' and commit everything together."
