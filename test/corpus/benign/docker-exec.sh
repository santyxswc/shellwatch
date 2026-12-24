#!/bin/sh
# @file docker-exec.sh
# @brief A container started with docker and commands run inside it, with a pipe and with a terminal, also on a network with names.
# @author Santiago Caicedo
#
# needs: docker

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
[ -n "${BENIGN_IMAGE:-}" ] && docker image inspect "$BENIGN_IMAGE" >/dev/null 2>&1 || exit 77
name="shellwatch-benign-$$"
docker run -d --rm --name "$name" "$BENIGN_IMAGE" sleep 60 >/dev/null || exit 1
trap 'docker rm -f "$name" "$name-named" >/dev/null 2>&1; docker network rm "$name" >/dev/null 2>&1' EXIT
out=$(docker exec "$name" sh -c 'echo $((40 + 2))') || exit 1
[ "$out" = 42 ] || exit 1
out=$(echo 'echo $((1 + 1))' | docker exec -i "$name" sh) || exit 1
[ "$out" = 2 ] || exit 1
out=$(docker exec -t "$name" sh -c 'echo $((2 + 3))' | tr -d '\r') || exit 1
[ "$out" = 5 ] || exit 1

# On a network of its own Docker answers the DNS queries of the container, from sockets that dockerd holds.
docker network create "$name" >/dev/null || exit 1
docker run -d --rm --name "$name-named" --network "$name" "$BENIGN_IMAGE" sleep 60 >/dev/null || exit 1
out=$({ echo 'echo $((3 + 4))'; sleep 2; } | docker exec -i "$name-named" sh) || exit 1
[ "$out" = 7 ]
