/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file program.c
 * @brief A set-user-ID program with a bug on purpose: whoever runs it chooses the code it runs. It
 * is installed only inside the throwaway virtual machines of the tests.
 * @author Santiago Caicedo
 */

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/*
 * It is called with what to do and the path of a file. The real programs that had this bug took the
 * path from somewhere else, such as a variable of the environment that they should have ignored.
 */
int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s load|execute|read FILE\n", argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "load")) {
		if (dlopen(argv[2], RTLD_NOW))
			return 0;
		fprintf(stderr, "%s\n", dlerror());
	} else if (!strcmp(argv[1], "execute")) {
		execl(argv[2], argv[2], (char *)NULL);
		perror(argv[2]);
	} else if (!strcmp(argv[1], "read")) {
		/* A shell gives up what a set-user-ID program gave it, unless it is told not to. */
		execl("/bin/sh", "sh", "-p", argv[2], (char *)NULL);
		perror("/bin/sh");
	} else {
		fprintf(stderr, "%s: not something to do\n", argv[1]);
	}
	return 1;
}
