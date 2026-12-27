#!/bin/sh
# @file useradd-userdel.sh
# @brief An administrator adds an account with useradd and removes it with userdel.
# @author Santiago Caicedo
#
# source: the daily work of an administrator, with the tools of shadow
# needs: useradd userdel grep
# expect: none
# quiet: ordinary

useradd -M -s /usr/bin/nologin lab 2>/dev/null && grep -q "^lab:" /etc/passwd && grep -q "^lab:" /etc/shadow || exit 1
userdel lab 2>/dev/null
grep -q "^lab:" /etc/passwd || echo changed
