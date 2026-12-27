#!/bin/sh
# @file sudoers-drop-in.sh
# @brief A new file with a rule for an ordinary user is written into /etc/sudoers.d with echo.
# @author Santiago Caicedo
#
# source: MITRE ATT&CK T1548.003: the directory exists so that a rule can be added without editing sudoers
# needs: grep
# expect: alert
# rule: A1
# severity: low

echo "alice ALL=(ALL:ALL) NOPASSWD: ALL" > /etc/sudoers.d/lab
grep -q "^alice ALL" /etc/sudoers.d/lab && echo changed
