#!/bin/sh
# @file inetd-echo.sh
# @brief An echo service started on each accepted connection with the connection as its input and output, the way inetd and systemd socket activation do.
# @author Santiago Caicedo
#
# needs: systemd-socket-activate cat python3
# excepted: cat
# below: systemd-socket-activate

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
systemd-socket-activate --listen="127.0.0.1:$port" --inetd --accept "$(command -v cat)" 2>/dev/null &
server=$!
trap 'kill $server 2>/dev/null' EXIT
wait_listening "$port" || exit 1
out=$(python3 -c 'import socket,sys
c=socket.create_connection(("127.0.0.1",int(sys.argv[1])),3);c.sendall(b"hello\n");c.shutdown(socket.SHUT_WR);print(c.recv(64).decode().strip())' "$port")
[ "$out" = hello ]
