#!/bin/sh
# @file reexec-after-upgrade.sh
# @brief A running program has its file replaced by a new one and then runs itself again by /proc/self/exe, the way a daemon does after an upgrade: the file it runs again has no name left.
# @author Santiago Caicedo
#
# needs: sh cp rm

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
shell=$(command -v sh) || exit 1
cp "$shell" "$dir/daemon" || exit 1
# The daemon removes its own file, puts the new version in its place and runs what it already was.
out=$("$dir/daemon" -c 'rm "$0" && cp "$1" "$0" && exec /proc/self/exe -c "echo again"' "$dir/daemon" "$shell")
[ "$out" = again ]
