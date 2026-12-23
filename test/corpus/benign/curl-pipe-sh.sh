#!/bin/sh
# @file curl-pipe-sh.sh
# @brief An installer downloaded with curl and piped into sh, with what it prints kept by tee.
# @author Santiago Caicedo
#
# needs: curl python3

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
# An installer takes its time and says what it does.
mkdir "$dir/www" && printf 'echo installing\nsleep 1\necho installed > "%s/result"\nid >/dev/null\n' "$dir" > "$dir/www/install.sh" || exit 1
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$dir/www" >/dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null' EXIT
wait_listening "$port" || exit 1
curl -fsS "http://127.0.0.1:$port/install.sh" | sh | tee "$dir/log" >/dev/null || exit 1
[ "$(cat "$dir/result")" = installed ] && [ "$(cat "$dir/log")" = installing ]
