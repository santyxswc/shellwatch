#!/bin/sh
# @file git-clone-http.sh
# @brief A repository cloned with git over HTTP, then built and tested, as a CI job does.
# @author Santiago Caicedo
#
# needs: git make python3

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
port=$(free_port)
git init -q "$dir/origin" || exit 1
printf 'all:\n\t@echo built > out\ntest: all\n\t@test -s out\n' > "$dir/origin/Makefile"
git -C "$dir/origin" add Makefile && git -C "$dir/origin" -c user.name=lab -c user.email=lab@example.invalid commit -q -m first || exit 1
git clone -q --bare "$dir/origin" "$dir/www/project.git" && git -C "$dir/www/project.git" update-server-info || exit 1
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$dir/www" >/dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null' EXIT
wait_listening "$port" || exit 1
git clone -q "http://127.0.0.1:$port/project.git" "$dir/job" || exit 1
make -s -C "$dir/job" test
