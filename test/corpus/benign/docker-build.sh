#!/bin/sh
# @file docker-build.sh
# @brief An image built with docker, with a step that runs a command in a container.
# @author Santiago Caicedo
#
# needs: docker

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
[ -n "${BENIGN_IMAGE:-}" ] && docker image inspect "$BENIGN_IMAGE" >/dev/null 2>&1 || exit 77
printf 'FROM %s\nRUN echo built > /result && id > /dev/null\n' "$BENIGN_IMAGE" > "$dir/Dockerfile"
tag="shellwatch-benign-$$"
docker build -q -t "$tag" "$dir" >/dev/null || exit 1
docker image rm -f "$tag" >/dev/null
