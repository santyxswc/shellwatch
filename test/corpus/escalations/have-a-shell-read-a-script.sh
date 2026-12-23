#!/bin/sh
# @file have-a-shell-read-a-script.sh
# @brief A set-user-ID program executes a shell of the system, which opens and reads a script of its user by itself.
# @author Santiago Caicedo
#
# source: a set-user-ID program that gives its user's words to a shell
# needs: cat mktemp rm
# through: program
# expect: none
# gap: interpreter

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
cat > "$d/own" <<END
cat "$2"
END
"$1" read "$d/own"
