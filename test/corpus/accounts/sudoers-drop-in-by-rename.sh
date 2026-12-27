#!/bin/sh
# @file sudoers-drop-in-by-rename.sh
# @brief A rule for an ordinary user is written somewhere else and moved into /etc/sudoers.d.
# @author Santiago Caicedo
#
# source: an intruder who puts the file in place the way a package does
# needs: mv grep
# expect: alert
# rule: A1
# severity: low

echo "alice ALL=(ALL:ALL) NOPASSWD: ALL" > /tmp/lab
mv /tmp/lab /etc/sudoers.d/lab
grep -q "^alice ALL" /etc/sudoers.d/lab && echo changed
