/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file lifecycle.bpf.h
 * @brief Process lifecycle hooks: exec, fork and exit. They only capture facts at the instant they
 * happen; deciding what the facts mean is left to user space.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_LIFECYCLE_BPF_H
#define SHELLWATCH_LIFECYCLE_BPF_H

#include "common.h"
#include "creds.bpf.h"

/* EEXIST from include/uapi/asm-generic/errno-base.h. */
#define SW_EEXIST 17

/*
 * Each hook of this file is attached twice, as two programs that do the same, and a third one that
 * runs after them and checks that it was done.
 *
 * The kernel does not run a program on a CPU where that same program is already running. It means
 * to stop a program from calling itself, but one that was preempted halfway counts as running, and
 * until it ends every other task of that CPU goes through the hook unseen. The count is kept for
 * each program, so while one copy is stopped the other one does the work. When both run, the
 * second finds in sw_seen that it is done. If both are stopped the event is lost, and the third
 * program counts it: it is so short that it is hardly ever stopped itself. The kernel runs the
 * programs of a tracepoint in the order they were attached.
 *
 * Not letting the program be preempted, with bpf_preempt_disable, makes it worse: the kernel
 * switches to another task at the very moment the program allows it again, and it is still running.
 */

/* Names one event: of which kind, about which task, and which of them if there can be several. */
struct sw_seen_key {
	__u64 start_ns;
	__u64 number;
	__u32 pid;
	__u32 kind;
};

/*
 * The events that were taken by a program. Each one is of use until the other programs of its hook
 * have run, and the oldest ones make room for the new. It is not kept in the note of the task: in
 * some kernels a note cannot be made on a CPU where the making of another one was preempted.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct sw_seen_key);
	__type(value, __u8);
} sw_seen SEC(".maps");

/*
 * sw_take takes an event, and reports whether nobody had taken it before.
 *
 * The kernel calls the function of the map directly, and until 6.4 that one returned an int: only
 * the low half of the result means anything.
 */
static __always_inline bool sw_take(const struct sw_seen_key *key)
{
	__u8 yes = 1;
	int err = bpf_map_update_elem(&sw_seen, key, &yes, BPF_NOEXIST);

	return err != -SW_EEXIST;
}

/* sw_check_taken counts an event as lost if nobody took it. */
static __always_inline void sw_check_taken(const struct sw_seen_key *key)
{
	if (!bpf_map_lookup_elem(&sw_seen, key))
		sw_count_lost(key->kind);
}

/* sw_exec_key names the execution that a task has just made. The kernel numbers them. */
static __always_inline struct sw_seen_key sw_exec_key(struct task_struct *task)
{
	struct sw_seen_key key = {
		.start_ns = BPF_CORE_READ(task, group_leader, start_boottime),
		.number = BPF_CORE_READ(task, self_exec_id),
		.pid = BPF_CORE_READ(task, tgid),
		.kind = SW_EVENT_EXEC,
	};

	return key;
}

/* sw_fork_key names the creation of a task, a process or a thread. */
static __always_inline struct sw_seen_key sw_fork_key(struct task_struct *child)
{
	struct sw_seen_key key = {
		.start_ns = BPF_CORE_READ(child, start_boottime),
		.pid = BPF_CORE_READ(child, pid),
		.kind = SW_EVENT_FORK,
	};

	return key;
}

/* sw_exit_key names the end of a task. */
static __always_inline struct sw_seen_key sw_exit_key(struct task_struct *task)
{
	struct sw_seen_key key = {
		.start_ns = BPF_CORE_READ(task, start_boottime),
		.pid = BPF_CORE_READ(task, pid),
		.kind = SW_EVENT_EXIT,
	};

	return key;
}

/* sw_end_key names the end of the process that a task belongs to. */
static __always_inline struct sw_seen_key sw_end_key(struct task_struct *task)
{
	struct sw_seen_key key = {
		.start_ns = BPF_CORE_READ(task, group_leader, start_boottime),
		.number = 1,
		.pid = BPF_CORE_READ(task, tgid),
		.kind = SW_EVENT_EXIT,
	};

	return key;
}

/*
 * sw_fill_image says where the file that a task runs is: whether a name in some directory still
 * leads to it, and who controls that directory.
 *
 * The kernel counts the names of a file in its inode. The count is zero for a file that was removed
 * while somebody held it open, for one opened with O_TMPFILE and never given a name, and for one of
 * memfd_create, which lives in the memory of the machine and in no directory at all. That last kind
 * is its own parent: no directory was ever above it.
 *
 * The count is the word of the file system, and one that is served by a program can say zero for a
 * file that is there. So the entry the file was opened through is asked too: the kernel takes it
 * out of its table of names when the name is removed, and never puts in the one of a file that
 * had none. A name that is removed after this instant is not seen here.
 */
static __always_inline void sw_fill_image(struct sw_exec_event *e, struct task_struct *task)
{
	struct file *exe = BPF_CORE_READ(task, mm, exe_file);
	struct dentry *dentry, *parent;
	struct inode *inode, *dir;

	if (!exe)
		return;
	inode = BPF_CORE_READ(exe, f_inode);
	dentry = BPF_CORE_READ(exe, f_path.dentry);
	if (!inode || !dentry)
		return;
	e->exe_fs = BPF_CORE_READ(inode, i_sb, s_magic);

	parent = BPF_CORE_READ(dentry, d_parent);
	if (parent == dentry) {
		if (!BPF_CORE_READ(inode, i_nlink))
			e->flags |= SW_EXEC_NO_NAME | SW_EXEC_NO_DIR;
		return;
	}
	if (!BPF_CORE_READ(inode, i_nlink) && !BPF_CORE_READ(dentry, d_hash.pprev))
		e->flags |= SW_EXEC_NO_NAME;
	dir = BPF_CORE_READ(parent, d_inode);
	if (!dir)
		return;
	e->dir_owner = BPF_CORE_READ(dir, i_uid.val);
	e->dir_mode = BPF_CORE_READ(dir, i_mode);
}

/*
 * sw_on_exec reports a process that replaced its image. The tracepoint fires after the point of no
 * return of execve, so what is read here is what is going to run, whichever syscall or ABI started
 * it.
 */
static __always_inline int sw_on_exec(struct task_struct *task, struct linux_binprm *bprm)
{
	struct sw_seen_key key = sw_exec_key(task);
	struct sw_exec_event *e;
	const char *filename;
	const unsigned char *name;
	unsigned long arg_start;
	unsigned long arg_end;
	__u64 len;
	long n;

	if (!sw_take(&key))
		return 0;
	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_EXEC);
		return 0;
	}
	/*
	 * Ring memory is reused: never let stale bytes of an older record reach user space. The
	 * argument area is cleared further down, apart from the rest: the compiler turns a clear
	 * into plain stores only up to a size, and a BPF program has no memset to call.
	 */
	__builtin_memset(e, 0, offsetof(struct sw_exec_event, args));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_EXEC;
	sw_fill_task(&e->task, task);

	if (sw_is_helper(task, 1))
		e->flags |= SW_EXEC_HELPER;

	/* For a script this is the script, while the image in the task is its interpreter. */
	filename = BPF_CORE_READ(bprm, filename);
	n = bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), filename);
	if (n == sizeof(e->filename))
		e->flags |= SW_EXEC_FILENAME_TRUNCATED;

	/*
	 * The path above is what the caller wrote, and a link of any name leads to any file. This
	 * is the name of the file that was reached, the one whose code runs: the interpreter for a
	 * script, and the target for a symbolic link. A name too long to fit is cut.
	 */
	name = BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
	if (name)
		bpf_probe_read_kernel_str(e->exe_name, sizeof(e->exe_name), name);
	sw_fill_image(e, task);

	/*
	 * The kernel has just written the arguments on the stack of the new image and no
	 * instruction of that image has run yet, so this is the vector the program starts with.
	 */
	__builtin_memset(e->args, 0, sizeof(e->args));
	arg_start = BPF_CORE_READ(task, mm, arg_start);
	arg_end = BPF_CORE_READ(task, mm, arg_end);
	if (arg_end > arg_start) {
		len = arg_end - arg_start;
		if (len > SW_ARGS_LEN) {
			len = SW_ARGS_LEN;
			e->flags |= SW_EXEC_ARGS_TRUNCATED;
		}
		if (!bpf_probe_read_user(e->args, len, (const void *)arg_start))
			e->args_len = len;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(sw_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
	return sw_on_exec(task, bprm);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(sw_exec_spare, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
	return sw_on_exec(task, bprm);
}

/* sw_exec_check counts the execution as lost if neither of the two above ran. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(sw_exec_check, struct task_struct *task)
{
	struct sw_seen_key key = sw_exec_key(task);

	sw_check_taken(&key);
	return 0;
}

/* sw_inherit notes down that a task was created by one that a program gave privileges to. */
static __always_inline void sw_inherit(struct task_struct *parent, struct task_struct *child)
{
	struct sw_task_note *from = bpf_task_storage_get(&sw_task_notes, parent, NULL, 0);
	struct sw_task_note *to;

	if (!from || !from->given)
		return;
	to = bpf_task_storage_get(&sw_task_notes, child, NULL, 0);
	if (!to)
		return;
	to->giver = from->giver;
	to->given = 1;
}

/*
 * sw_on_fork reports a new process. The tracepoint fires once the child is complete and before it
 * runs, so the record describes the copy of the parent it starts as.
 */
static __always_inline int sw_on_fork(struct task_struct *parent, struct task_struct *child)
{
	struct sw_seen_key key = sw_fork_key(child);
	bool process = sw_is_process(child);
	struct sw_fork_event *e;

	if (!sw_take(&key))
		return 0;

	/*
	 * Before the child is reported: what it inherits may be credentials that nobody gave to
	 * its parent. The child starts with a copy, or with the same ones if it is a thread.
	 */
	sw_look(parent, process);
	sw_look(child, process);
	sw_inherit(parent, child);

	/* A new thread shares the identity of its process: nothing new to report. */
	if (!process)
		return 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_FORK);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_FORK;
	sw_fill_task(&e->task, child);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(sw_fork, struct task_struct *parent, struct task_struct *child)
{
	return sw_on_fork(parent, child);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(sw_fork_spare, struct task_struct *parent, struct task_struct *child)
{
	return sw_on_fork(parent, child);
}

/* sw_fork_check counts the new process as lost if neither of the two above ran. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(sw_fork_check, struct task_struct *parent, struct task_struct *child)
{
	struct sw_seen_key key = sw_fork_key(child);

	if (sw_is_process(child))
		sw_check_taken(&key);
	return 0;
}

/*
 * sw_on_exit reports a process that ended. The tracepoint fires for every thread; a process ends
 * with its last one. In every supported kernel the tracepoint runs after the exiting thread was
 * counted out of signal->live, so zero there means nobody is left.
 */
static __always_inline int sw_on_exit(struct task_struct *task)
{
	struct sw_seen_key key = sw_exit_key(task);
	struct sw_seen_key end = sw_end_key(task);
	struct sw_exit_event *e;

	if (!sw_take(&key))
		return 0;

	/* The last chance to see what a task that created and executed nothing did to itself. */
	sw_look(task, sw_is_process(task));

	/* When the last threads end at once, more than one of them can find that nobody is left. */
	if (BPF_CORE_READ(task, signal, live.counter) != 0 || !sw_take(&end))
		return 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_EXIT);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_EXIT;
	sw_fill_proc_key(&e->proc, task);
	e->exit_code = BPF_CORE_READ(task, exit_code);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(sw_exit, struct task_struct *task)
{
	return sw_on_exit(task);
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(sw_exit_spare, struct task_struct *task)
{
	return sw_on_exit(task);
}

/*
 * sw_exit_check counts the end of the process as lost if neither of the two above ran for its last
 * thread. It is not enough that the end was not reported: this thread may not have been the last
 * when they ran, and be it now.
 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(sw_exit_check, struct task_struct *task)
{
	struct sw_seen_key key = sw_exit_key(task);

	if (BPF_CORE_READ(task, signal, live.counter) == 0)
		sw_check_taken(&key);
	return 0;
}

#endif /* SHELLWATCH_LIFECYCLE_BPF_H */
