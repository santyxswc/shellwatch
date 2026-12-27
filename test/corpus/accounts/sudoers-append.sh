#!/bin/sh
# @file sudoers-append.sh
# @brief A line that lets an ordinary user run everything as root with no password is added at the end of /etc/sudoers.
# @author Santiago Caicedo
#
# source: MITRE ATT&CK T1548.003, and every guide to persistence with sudo
# needs: grep
# expect: alert
# rule: A1
# severity: medium

echo "alice ALL=(ALL:ALL) NOPASSWD: ALL" >> /etc/sudoers
grep -q "^alice ALL" /etc/sudoers && echo changed
