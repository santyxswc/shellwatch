#!/bin/sh
# @file bash-health-check.sh
# @brief The health check of a container image that has no curl: bash opens the connection, and grep reads the answer straight from it.
# @author Santiago Caicedo
#
# needs: bash grep python3
# excepted: grep
# below: bash

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
(cd "$dir" && exec python3 -m http.server --bind 127.0.0.1 "$port" >/dev/null 2>&1) &
server=$!
trap 'kill $server 2>/dev/null; rm -r "$dir"' EXIT
wait_listening "$port" || exit 1
# shellcheck disable=SC2016 # bash expands it, not this shell
bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1" && printf "HEAD / HTTP/1.0\r\n\r\n" >&3 && grep -q " 200 " <&3' bash "$port"
