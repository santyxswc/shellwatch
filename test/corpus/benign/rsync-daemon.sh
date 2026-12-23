#!/bin/sh
# @file rsync-daemon.sh
# @brief A directory fetched from an rsync daemon, which serves each connection from a process of its own.
# @author Santiago Caicedo
#
# needs: rsync python3

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
mkdir "$dir/share" && echo data > "$dir/share/a" || exit 1
cat > "$dir/rsyncd.conf" <<CONFIG
pid file = $dir/rsyncd.pid
use chroot = no
[share]
path = $dir/share
read only = yes
CONFIG
rsync --daemon --no-detach --address=127.0.0.1 --port="$port" --config="$dir/rsyncd.conf" &
daemon=$!
trap 'kill $daemon 2>/dev/null' EXIT
wait_listening "$port" || exit 1
rsync -a "rsync://127.0.0.1:$port/share/" "$dir/got/" || exit 1
cmp -s "$dir/share/a" "$dir/got/a"
