#!/bin/sh
# @file run-own-script.sh
# @brief A set-user-ID program executes a script of its user, so that every program that runs is one of root.
# @author Santiago Caicedo
#
# source: a set-user-ID program that looks for a command in the PATH of its user
# needs: cat mktemp rm chmod
# through: program
# expect: alert
# rule: P3
# severity: critical

d=$(mktemp -d) && trap 'rm -r "$d"' EXIT
cat > "$d/own" <<END
#!/bin/sh -p
cat "$2"
END
chmod 755 "$d/own"
"$1" execute "$d/own"
