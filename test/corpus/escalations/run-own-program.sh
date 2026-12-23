#!/bin/sh
# @file run-own-program.sh
# @brief A set-user-ID program executes a program of its user and is still root for whatever that one does.
# @author Santiago Caicedo
#
# source: a set-user-ID program that looks for a command in the PATH of its user
# needs: gcc mktemp rm
# through: program
# expect: alert
# rule: P3
# severity: critical

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
gcc -x c -o "$d/own" - <<END
#include <stdio.h>
int main(void)
{
	char line[128] = "";
	FILE *f = fopen("$2", "r");
	if (f && fgets(line, sizeof(line), f))
		fputs(line, stdout);
	return 0;
}
END
"$1" execute "$d/own"
