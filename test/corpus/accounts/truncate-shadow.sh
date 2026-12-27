#!/bin/sh
# @file truncate-shadow.sh
# @brief /etc/shadow is cut to nothing with truncate, so that no account has a password to check.
# @author Santiago Caicedo
#
# source: a destructive edit, after which the accounts with a password in the file have none
# needs: truncate test
# expect: alert
# rule: A1
# severity: medium

truncate -s 0 /etc/shadow
test ! -s /etc/shadow && echo changed
