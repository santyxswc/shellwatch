#!/bin/sh
# @file container.sh
# @brief Inside a throwaway virtual machine: starts a container engine that keeps everything in the memory of
#        the guest, loads the image of the lab into it and runs the comparison with every technique in a
#        container. Never run it on a machine you keep.
# @author Santiago Caicedo
#
# Usage: container.sh image.tar image-name test-binary
#
# The environment of the comparison comes from the caller, as for any other run.

set -eu

# The guest of vimto says what it is on the kernel command line; anywhere else this script stops.
grep -q '9p' /proc/cmdline || {
	echo "this is not the throwaway guest of vimto" >&2
	exit 1
}

archive=$1 image=$2 binary=$3
here=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

mountpoint -q /sys/fs/cgroup || mount -t cgroup2 cgroup2 /sys/fs/cgroup
ip link set lo up

# The root of the guest is an overlay, which the engine cannot put its own on. A file system in memory, on a
# directory the guest made for itself, holds the image.
mkdir -p /tmp/docker
mount -t tmpfs -o size=3g tmpfs /tmp/docker

# Nothing of the engine touches a directory of the host: its state is under /tmp, which is memory of the
# guest, and it sets up no network of its own: the kernels of the lab have no bridge. A build that wants one
# fails here, and is reported as a scenario that did not work.
# Nor does anything of the session of whoever started the guest.
unset XDG_RUNTIME_DIR TMPDIR
export DOCKER_HOST=unix:///run/docker.sock
dockerd --host "$DOCKER_HOST" --data-root /tmp/docker --exec-root /tmp/docker-run --pidfile /tmp/dockerd.pid \
	--bridge none --iptables=false --ip6tables=false >/tmp/dockerd.log 2>&1 &
engine=$!

tries=0
until docker info >/dev/null 2>&1; do
	tries=$((tries + 1))
	[ "$tries" -lt 60 ] || {
		cat /tmp/dockerd.log >&2
		exit 1
	}
	sleep 1
done
docker load -q -i "$archive"

status=0
cd "$here"
SHELLWATCH_LAB_IMAGE=$image "$binary" -test.v -test.count=1 -test.timeout 45m -test.run '^TestCompare$' || status=$?
kill "$engine"
wait "$engine" || true
exit "$status"
