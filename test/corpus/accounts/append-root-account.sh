#!/bin/sh
# @file append-root-account.sh
# @brief A second account with user id 0 and a shell is added at the end of /etc/passwd with echo.
# @author Santiago Caicedo
#
# source: the one-liner of every guide to persistence on Linux, and MITRE ATT&CK T1136.001
# needs: grep
# expect: alert
# rule: A1
# severity: medium

echo "lab::0:0::/root:/bin/sh" >> /etc/passwd
grep -q "^lab::0:0:" /etc/passwd && echo changed
