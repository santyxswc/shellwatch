/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file block.bpf.h
 * @brief Refuses the execution of a program by a task whose standard input and output are a
 * connection, when the program is a shell or the task was created as a copy of one that had the
 * connection. It is the one place where the kernel side decides, and it is loaded only when the
 * operator asks for it.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_BLOCK_BPF_H
#define SHELLWATCH_BLOCK_BPF_H

#include "common.h"

/* EPERM from include/uapi/asm-generic/errno-base.h. */
#define SW_EPERM 1

/* The state of a socket that waits for connections, from include/net/tcp_states.h. */
#define SW_TCP_LISTEN 10

/* The type of a datagram socket, from include/linux/net.h. */
#define SW_SOCK_DGRAM 2

/* The first byte of every loopback address of IPv4. */
#define SW_LOOPBACK_NET 127

/* A name longer than this is not that of a shell, and the names of shells fit in a key. */
#define SW_SHELL_NAME_MAX 32
#define SW_SHELL_NAME_LEN 16

/* The name of a shell or an interpreter, with zeros after it. */
struct sw_shell_name {
	char name[SW_SHELL_NAME_LEN];
};

/*
 * The names that say a program is a shell or a script interpreter. User space has the list and
 * writes it here before the hook is attached, so both sides read the same one.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct sw_shell_name);
	__type(value, __u8);
} sw_shell_names SEC(".maps");

/*
 * The programs that an exception names for the first detection. An exception also says where the
 * program runs, and that is judged in user space, with what it knows about the processes. Here the
 * program alone is enough to let an execution through: nothing is refused that an exception might
 * cover.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct sw_file_id);
	__type(value, __u8);
} sw_block_excepted SEC(".maps");

/*
 * The tasks that were created as a copy of a shell that already had a connection as its standard
 * input and output. That is a moment the first detection calls critical, and such a task is what a
 * shell on a connection runs every program in. The note goes away with the task.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} sw_block_born SEC(".maps");

/* sw_is_loopback reports whether the local address of a socket is one of the machine itself. */
static __always_inline bool sw_is_loopback(const struct sw_sock *s)
{
	const __u8 *a = s->laddr;
	int i;

	if (s->family == SW_AF_INET)
		return a[0] == SW_LOOPBACK_NET;
	/* An IPv4 address inside an IPv6 one: ten zeros, two bytes of ones and the address. */
	for (i = 0; i < 10; i++) {
		if (a[i])
			return false;
	}
	if (a[10] == 0xff && a[11] == 0xff)
		return a[12] == SW_LOOPBACK_NET;
	return !a[10] && !a[11] && !a[12] && !a[13] && !a[14] && a[15] == 1;
}

/*
 * sw_is_conduit reports whether a descriptor is something that commands or their output can travel
 * through to another machine. It is the rule of the first detection, word for word: a socket of an
 * internet family that does not wait for connections, and that is not a datagram socket on a
 * loopback address with no remote end.
 */
static __always_inline bool sw_is_conduit(const struct sw_fd *d)
{
	const struct sw_sock *s = &d->sock;

	if ((d->mode & SW_S_IFMT) != SW_S_IFSOCK)
		return false;
	if (s->family != SW_AF_INET && s->family != SW_AF_INET6)
		return false;
	if (s->state == SW_TCP_LISTEN)
		return false;
	return !(s->type == SW_SOCK_DGRAM && !s->rport && sw_is_loopback(s));
}

/*
 * sw_runs_commands reports whether a file has the name of a shell or a script interpreter. The name
 * is the one the file has in its directory, so a link under another name does not hide it. A
 * version at the end is left out, as in python3.12.
 */
static __noinline int sw_runs_commands(const struct file *file)
{
	const unsigned char *from = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	char name[SW_NAME_LEN] = {};
	struct sw_shell_name key = {};
	long len;
	int i;

	/* What is returned counts the zero at the end. */
	len = bpf_probe_read_kernel_str(name, sizeof(name), from) - 1;
	if (len < 1 || len > SW_SHELL_NAME_MAX)
		return 0;
	for (i = 0; i < SW_SHELL_NAME_MAX && len > 0; i++) {
		char c = name[(len - 1) & (SW_NAME_LEN - 1)];

		if (c != '.' && (c < '0' || c > '9'))
			break;
		len--;
	}
	if (len < 1 || len > SW_SHELL_NAME_LEN)
		return 0;
	for (i = 0; i < SW_SHELL_NAME_LEN; i++) {
		if (i < len)
			key.name[i] = name[i];
	}
	return bpf_map_lookup_elem(&sw_shell_names, &key) != NULL;
}

/*
 * sw_is_excepted reports whether an exception names a file, by itself or by the file of the layer
 * that an overlay shows it from.
 */
static __noinline int sw_is_excepted(struct inode *inode)
{
	struct sw_file_id id = {};

	if (!inode)
		return 0;
	id.ino = BPF_CORE_READ(inode, i_ino);
	id.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	if (bpf_map_lookup_elem(&sw_block_excepted, &id))
		return 1;
	__builtin_memset(&id, 0, sizeof(id));
	sw_fill_layer(&id, inode);
	return (id.ino || id.dev) && bpf_map_lookup_elem(&sw_block_excepted, &id);
}

/* sw_report_refused tells user space that an execution was refused, and why. */
static __noinline int sw_report_refused(struct linux_binprm *bprm, const struct sw_fd *stdio,
					__u32 flags)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct file *file = BPF_CORE_READ(bprm, file);
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct sw_refused_event *e;
	const unsigned char *name;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_REFUSED);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_REFUSED;
	sw_fill_task(&e->task, task);
	/* The descriptors are the ones the decision was made on, not a second reading. */
	__builtin_memcpy(e->task.stdio, stdio, sizeof(e->task.stdio));

	e->file.ino = BPF_CORE_READ(inode, i_ino);
	e->file.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	e->size = BPF_CORE_READ(inode, i_size);
	e->owner = BPF_CORE_READ(inode, i_uid.val);
	e->group = BPF_CORE_READ(inode, i_gid.val);
	e->mode = BPF_CORE_READ(inode, i_mode);
	sw_fill_layer(&e->layer, inode);
	e->flags = flags;

	if (bpf_probe_read_kernel_str(e->filename, sizeof(e->filename),
				      BPF_CORE_READ(bprm, filename)) == sizeof(e->filename))
		e->flags |= SW_REFUSED_FILENAME_TRUNCATED;
	name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	if (name)
		bpf_probe_read_kernel_str(e->name, sizeof(e->name), name);
	name = BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
	if (name)
		bpf_probe_read_kernel_str(e->asker, sizeof(e->asker), name);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* sw_on_connection reports whether the standard descriptors are the ones of a remote shell. */
static __always_inline bool sw_on_connection(const struct sw_fd *stdio)
{
	return sw_is_conduit(&stdio[0]) && (sw_is_conduit(&stdio[1]) || sw_is_conduit(&stdio[2]));
}

/* sw_is_shell reports whether a task runs a shell that no exception names. */
static __always_inline bool sw_is_shell(struct task_struct *task)
{
	struct file *image = BPF_CORE_READ(task, mm, exe_file);

	return image && sw_runs_commands(image) && !sw_is_excepted(BPF_CORE_READ(image, f_inode));
}

/*
 * sw_on_born runs when a task is created, before it runs, and notes down the one that starts as a
 * copy of a shell with a connection as its standard input and output. A thread is a task too, and
 * any thread of a process may be the one that asks for an execution.
 */
static __always_inline int sw_on_born(struct task_struct *child)
{
	struct sw_fd stdio[SW_STDIO_FDS] = {};
	__u8 *born;

	if (BPF_CORE_READ(child, flags) & SW_PF_KTHREAD)
		return 0;
	sw_fill_stdio(stdio, child);
	if (!sw_on_connection(stdio) || !sw_is_shell(child))
		return 0;
	born = bpf_task_storage_get(&sw_block_born, child, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (born)
		*born = 1;
	return 0;
}

/*
 * The two copies of the hook on the creation of a task, for the reason given at the end of this
 * file. A task that both miss is not noted down, and what it asks for is let through.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(sw_block_born_at, struct task_struct *parent, struct task_struct *child)
{
	return sw_on_born(child);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(sw_block_born_spare, struct task_struct *parent, struct task_struct *child)
{
	return sw_on_born(child);
}

/*
 * sw_on_exec_asked runs when a task asks for the execution of a file, before anything of the task
 * has changed, and answers whether it may. For a script the kernel asks twice, for the script and
 * then for the program that reads it, so the interpreter is seen as the file it is.
 *
 * The answer is no when the standard input of the task and its standard output or error are a
 * connection, and one of two things is true. The file is named like a shell: the first detection
 * would call the execution critical. Or the task runs a shell and was created with the connection
 * already there: the first detection called its creation critical. That second case is the shell
 * that was given the connection after it started, where what is left to refuse is every program it
 * tries to run.
 *
 * A shell that puts another program on a connection, as in `program <&3 >&3`, creates the task
 * first and moves the descriptors afterwards. The detection calls that high, and it is let through.
 *
 * A file that an exception names is let through, and so is everything that a program named by an
 * exception runs.
 */
static __always_inline int sw_on_exec_asked(struct linux_binprm *bprm)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_fd stdio[SW_STDIO_FDS] = {};
	struct file *file;
	__u32 flags = 0;

	if (BPF_CORE_READ(task, flags) & SW_PF_KTHREAD)
		return 0;
	sw_fill_stdio(stdio, task);
	if (!sw_on_connection(stdio))
		return 0;

	file = BPF_CORE_READ(bprm, file);
	if (sw_is_excepted(BPF_CORE_READ(file, f_inode)))
		return 0;
	if (sw_runs_commands(file))
		flags |= SW_REFUSED_FILE;
	if (bpf_task_storage_get(&sw_block_born, task, NULL, 0) && sw_is_shell(task))
		flags |= SW_REFUSED_ASKER;
	if (!flags)
		return 0;

	sw_report_refused(bprm, stdio, flags);
	return -SW_EPERM;
}

/*
 * The two copies of the hook. Kernels before 6.2 do not run a program of this kind on a CPU where
 * it is already running, as lifecycle.bpf.h tells of the others, and an execution that is not
 * looked at is one that is let through. When the first copy refuses, the kernel does not run the
 * second, so a refusal is reported once.
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(sw_block, struct linux_binprm *bprm, int ret)
{
	return ret ? ret : sw_on_exec_asked(bprm);
}

SEC("lsm/bprm_check_security")
int BPF_PROG(sw_block_spare, struct linux_binprm *bprm, int ret)
{
	return ret ? ret : sw_on_exec_asked(bprm);
}

#endif /* SHELLWATCH_BLOCK_BPF_H */
