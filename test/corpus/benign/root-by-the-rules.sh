#!/bin/sh
# @file root-by-the-rules.sh
# @brief An ordinary user becomes root with a set-user-ID program and is asked for a password by su, and makes a user namespace where it is root; root gives up its privileges for a command.
# @author Santiago Caicedo
#
# needs: unshare mount setpriv su id cp

. "$(dirname "$0")/lib/common.sh"
# The set-user-ID bit means nothing where a file system is mounted with nosuid, which the one of a virtual
# machine of the lab is. So the programs are copied to one that is not, in a view of its own.
dir=$(mktemp -d) && chmod 755 "$dir" || exit 1
unshare --mount --propagation private /bin/sh -c '
	mount -t tmpfs -o mode=755 tmpfs "$1" || exit 77
	for program in id su; do
		cp -L "$(command -v "$program")" "$1/$program" && chmod 4755 "$1/$program" || exit 1
	done
	user="setpriv --reuid 65534 --regid 65534 --clear-groups"

	[ "$($user "$1/id" -u)" = 0 ] || exit 1
	# Refused, but by a program that is root while it refuses.
	$user "$1/su" -c true < /dev/null > /dev/null 2>&1
	[ "$($user id -u)" = 65534 ] || exit 1
	# Not every system lets an ordinary user do this.
	$user unshare --map-root-user id -u
	exit 0' sh "$dir"
status=$?
rmdir "$dir"
exit "$status"
