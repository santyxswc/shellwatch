#!/bin/sh
# @file make-jobs.sh
# @brief A build with make running several jobs at once.
# @author Santiago Caicedo
#
# needs: make

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
cat > "$dir/Makefile" <<'RULES'
all: a b c d
a b c d:
	@echo $@ > $@.out && sleep 0.1
RULES
make -s -C "$dir" -j4 || exit 1
[ -f "$dir/a.out" ] && [ -f "$dir/d.out" ]
