#!/bin/sh
# @file nc-client.sh
# @brief A request sent with nc from a pipeline, and the answer read back.
# @author Santiago Caicedo
#
# needs: nc python3

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
python3 -c 'import socket,sys
l=socket.socket();l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);l.bind(("127.0.0.1",int(sys.argv[1])));l.listen(4)
while True:
    c,_=l.accept();c.sendall(c.recv(64).upper());c.close()' "$port" &
server=$!
trap 'kill $server 2>/dev/null' EXIT
wait_listening "$port" || exit 1
out=$(echo hello | nc -w 3 127.0.0.1 "$port")
[ "$out" = HELLO ]
