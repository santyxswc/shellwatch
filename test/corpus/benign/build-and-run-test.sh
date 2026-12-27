#!/bin/sh
# @file build-and-run-test.sh
# @brief A program is compiled in a temporary directory and run from there, the way go test and a build system run what they have just built.
# @author Santiago Caicedo
#
# needs: cc

. "$(dirname "$0")/lib/common.sh"
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
cat > "$dir/check.c" <<'SOURCE'
#include <stdio.h>

int main(void)
{
	puts("ok");
	return 0;
}
SOURCE
cc -o "$dir/check.test" "$dir/check.c" || exit 1
out=$("$dir/check.test")
[ "$out" = ok ]
