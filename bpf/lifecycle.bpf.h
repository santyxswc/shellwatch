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

/*
 * sw_exec reports a process that replaced its image. The tracepoint fires after the point of no
 * return of execve, so what is read here is what is going to run, whichever syscall or ABI started
 * it.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(sw_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
	struct sw_exec_event *e;
	const char *filename;
	const unsigned char *name;
	unsigned long arg_start;
	unsigned long arg_end;
	__u64 len;
	long n;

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

/*
 * sw_fork reports a new process. The tracepoint fires once the child is complete and before it
 * runs, so the record describes the copy of the parent it starts as.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(sw_fork, struct task_struct *parent, struct task_struct *child)
{
	struct sw_fork_event *e;
	bool process = sw_is_process(child);

	/*
	 * Before the child is reported: what it inherits may be credentials that nobody gave to
	 * its parent. The child starts with a copy, or with the same ones if it is a thread.
	 */
	sw_look(parent, process);
	sw_look(child, process);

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

/*
 * sw_exit reports a process that ended. The tracepoint fires for every thread; a process ends with
 * its last one. In every supported kernel the tracepoint runs after the exiting thread was counted
 * out of signal->live, so zero there means nobody is left.
 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(sw_exit, struct task_struct *task)
{
	struct sw_exit_event *e;

	/* The last chance to see what a task that created and executed nothing did to itself. */
	sw_look(task, sw_is_process(task));

	if (BPF_CORE_READ(task, signal, live.counter) != 0)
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

#endif /* SHELLWATCH_LIFECYCLE_BPF_H */
