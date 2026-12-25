#!/bin/sh
# @file guest.sh
# @brief Inside a throwaway virtual machine: runs a public exploit as an ordinary user next to the sensor, and
#        checks that it became root and that the sensor said so. Never run it on a machine you keep.
# @author Santiago Caicedo
#
# Usage: guest.sh sensor system.tar sudo|glibc

set -eu

# The guest of vimto says what it is on the kernel command line; anywhere else this script stops.
grep -q '9p' /proc/cmdline || {
	echo "this is not the throwaway guest of vimto" >&2
	exit 1
}

sensor=$1 archive=$2 name=$3

# The vulnerable system is unpacked in memory of the guest. It is never on the disk of the host.
system=/tmp/system
mkdir -p "$system"
mount -t tmpfs -o size=1g,mode=755 tmpfs "$system"
tar --numeric-owner -xf "$archive" -C "$system"
mkdir -p "$system/proc" "$system/dev"
mount -t proc proc "$system/proc"
mount -t devtmpfs dev "$system/dev"
hostname victim
printf '127.0.0.1 localhost\n127.0.1.1 victim\n' >"$system/etc/hosts"

secret=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
printf '%s\n' "$secret" >"$system/secret"
chmod 0400 "$system/secret"
printf 'cat /secret; sleep 2; exit\n' >/tmp/typed
: >/tmp/printed

# as_user runs the exploit as the ordinary user of that system. The shell it opens is told to read the secret.
as_user() {
	timeout -s KILL 240 chroot --userspec=1000:1000 --groups=1000 "$system" \
		/bin/sh -c "cd /home/user/exploit && exec $1" </tmp/typed >>/tmp/printed 2>&1 || true
}

# became_root reports whether the secret was read.
became_root() { grep -qF "$secret" /tmp/printed; }

"$sensor" run >/tmp/alerts 2>/tmp/said &
pid=$!
# It gives up its capabilities when it is watching. Kernels before 6.1 make it keep one of them.
until grep -Eq '^CapEff:[[:space:]]*000000[08]000000000$' "/proc/$pid/status"; do sleep 0.1; done

start=$(date +%s)
case $name in
sudo)
	# The last length depends on the kernel. One that does not fit does nothing.
	for length in 212 200; do
		became_root || as_user "./run 56 54 63 $length"
	done
	library='P0P_SH3LLZ_ .so.2'
	;;
glibc)
	# It guesses an address until it is right, some thousands of times.
	as_user ./run
	library='libc.so.6'
	;;
esac
took=$(($(date +%s) - start))
sleep 1
kill -INT "$pid"
wait "$pid" || true

became_root || {
	echo "NOT TRIED: the exploit of $name did not become root in $took s"
	tail -5 /tmp/printed
	exit 2
}
if ! grep 'severity=critical rule=P3 ' /tmp/alerts | grep -F '/home/user/exploit/' | grep -F "$library"; then
	echo "MISSED: the exploit of $name became root and there is no alert about its library"
	cat /tmp/alerts
	exit 1
fi
tail -1 /tmp/said
echo "DETECTED: $name, on Linux $(uname -r), root in $took s"
