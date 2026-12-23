#!/bin/sh
# @file tmux-session.sh
# @brief A command run in a new tmux session, in the background.
# @author Santiago Caicedo
#
# needs: tmux

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
tmux -S "$dir/socket" new-session -d "id > '$dir/result'; sleep 0.2" || exit 1
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
	[ -s "$dir/result" ] && break
	sleep 0.1
done
tmux -S "$dir/socket" kill-server 2>/dev/null
[ -s "$dir/result" ]
