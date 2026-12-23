#!/bin/sh
# @file load-own-library.sh
# @brief A set-user-ID program loads a library that its user wrote, and the library does what it wants before the program does anything.
# @author Santiago Caicedo
#
# source: CVE-2021-4034 (pkexec) and CVE-2023-4911 (the dynamic loader), whose last step is this one
# needs: gcc mktemp rm
# through: program
# expect: alert
# rule: P3
# severity: critical

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
gcc -shared -fPIC -x c -o "$d/own.so" - <<END
#include <stdio.h>
__attribute__((constructor)) static void run(void)
{
	char line[128] = "";
	FILE *f = fopen("$2", "r");
	if (f && fgets(line, sizeof(line), f))
		fputs(line, stdout);
}
END
"$1" load "$d/own.so"
