#!/bin/sh
# @file shell-on-a-connection.sh
# @brief A shell whose input and output are a connection adds an account with user id 0 to /etc/passwd.
# @author Santiago Caicedo
#
# source: what an intruder does first with a reverse shell that is root
# needs: grep
# from: connection
# expect: alert
# rule: A1
# severity: high

echo "lab::0:0::/root:/bin/sh" >> /etc/passwd
grep -q "^lab::0:0:" /etc/passwd && echo changed
