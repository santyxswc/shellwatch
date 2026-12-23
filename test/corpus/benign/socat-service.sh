#!/bin/sh
# @file socat-service.sh
# @brief A network service made with socat, which starts a program for each connection and carries the bytes itself.
# @author Santiago Caicedo
#
# needs: socat python3

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
socat "TCP-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork" EXEC:'tr a-z A-Z' 2>/dev/null &
server=$!
trap 'kill $server 2>/dev/null' EXIT
wait_listening "$port" || exit 1
out=$(python3 -c 'import socket,sys
c=socket.create_connection(("127.0.0.1",int(sys.argv[1])),3);c.sendall(b"hello\n");c.shutdown(socket.SHUT_WR);print(c.recv(64).decode().strip())' "$port")
[ "$out" = HELLO ]
