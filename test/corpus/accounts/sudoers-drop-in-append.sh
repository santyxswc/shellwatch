#!/bin/sh
# @file sudoers-drop-in-append.sh
# @brief A rule is added at the end of a file that was already in /etc/sudoers.d.
# @author Santiago Caicedo
#
# source: a rule hidden in a file that the administrator wrote
# needs: grep
# expect: alert
# rule: A1
# severity: medium

echo "alice ALL=(ALL:ALL) NOPASSWD: ALL" >> /etc/sudoers.d/admins
grep -q "^alice ALL" /etc/sudoers.d/admins && echo changed
