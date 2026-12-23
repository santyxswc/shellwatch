#!/bin/sh
# @file docker-exec.sh
# @brief A container started with docker and commands run inside it, with a pipe and with a terminal.
# @author Santiago Caicedo
#
# needs: docker

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
[ -n "${BENIGN_IMAGE:-}" ] && docker image inspect "$BENIGN_IMAGE" >/dev/null 2>&1 || exit 77
name="shellwatch-benign-$$"
docker run -d --rm --name "$name" "$BENIGN_IMAGE" sleep 60 >/dev/null || exit 1
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
out=$(docker exec "$name" sh -c 'echo $((40 + 2))') || exit 1
[ "$out" = 42 ] || exit 1
out=$(echo 'echo $((1 + 1))' | docker exec -i "$name" sh) || exit 1
[ "$out" = 2 ] || exit 1
out=$(docker exec -t "$name" sh -c 'echo $((2 + 3))' | tr -d '\r') || exit 1
[ "$out" = 5 ]
