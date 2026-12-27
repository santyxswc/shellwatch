#!/bin/sh
# @file sed-in-place.sh
# @brief The user id of an ordinary account is changed to 0 with sed -i, which writes a new file and gives it the name.
# @author Santiago Caicedo
#
# source: an edit that leaves the number of accounts as it was
# needs: sed grep
# expect: alert
# rule: A1
# severity: medium

sed -i "s/^alice:x:1000:1000:/alice:x:0:0:/" /etc/passwd
grep -q "^alice:x:0:0:" /etc/passwd && echo changed
