#!/bin/sh
# @file vmlinux.sh
# @brief Regenerates bpf/vmlinux/x86/vmlinux.h from the type information of one kernel of the test matrix.
#        The kernel is booted in a VM only to copy its BTF out; the header is then dumped in a container.
# @author Santiago Caicedo
#
# Usage: build/vmlinux.sh [kernel image]
# Needs bin/vimto (make bin/vimto), Docker and the builder image (make builder).
set -eu

# The kernel is named by digest: a tag moves with every point release.
image="${1:-ghcr.io/cilium/ci-kernels@sha256:04b7aaf16ebae99d14cc74789f533df69ee1cb74e2dee43d5f7409e89dfc9823}"
builder="${BUILDER_IMAGE:-shellwatch-builder}"
vimto="${VIMTO:-bin/vimto}"
out="bpf/vmlinux/x86/vmlinux.h"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$vimto" -kernel "$image" -volume "$work:/out" exec -- \
	sh -c 'cp /sys/kernel/btf/vmlinux /out/vmlinux.btf && uname -r > /out/release'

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

cp "$work/vmlinux.h" "$out"
echo "kernel image:  $image"
echo "kernel:        $(cat "$work/release")"
echo "bpftool:       $(tr '\n' ' ' < "$work/bpftool")"
echo "BTF SHA-256:   $(sha256sum "$work/vmlinux.btf" | cut -d' ' -f1)"
echo "SHA-256:       $(sha256sum "$out" | cut -d' ' -f1)"
echo "Record these in bpf/vmlinux/README.md, then run 'make generate' and commit everything together."
