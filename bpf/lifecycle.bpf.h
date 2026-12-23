/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file lifecycle.bpf.h
 * @brief Process lifecycle hooks. They only capture facts at the instant they happen; deciding what
 * the facts mean is left to user space.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_LIFECYCLE_BPF_H
#define SHELLWATCH_LIFECYCLE_BPF_H

#include "common.h"

/*
 * sw_exec reports a process that replaced its image. The tracepoint fires after the point of no
 * return of execve, so what is read here is what is going to run, whichever syscall or ABI started
 * it.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(sw_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
	struct sw_exec_event *e;
	struct task_struct *parent;
	const struct cred *cred;
	const char *filename;
	long n;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_EXEC);
		return 0;
	}
	/* Ring memory is reused: never let stale bytes of an older record reach user space. */
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_EXEC;

	sw_fill_proc_key(&e->proc, task);
	parent = BPF_CORE_READ(task, real_parent);
	sw_fill_proc_key(&e->parent, parent);

	cred = BPF_CORE_READ(task, real_cred);
	e->uid = BPF_CORE_READ(cred, uid.val);
	e->euid = BPF_CORE_READ(cred, euid.val);

	BPF_CORE_READ_STR_INTO(&e->comm, task, comm);

	filename = BPF_CORE_READ(bprm, filename);
	n = bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), filename);
	if (n == sizeof(e->filename))
		e->flags |= SW_EXEC_FILENAME_TRUNCATED;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

#endif /* SHELLWATCH_LIFECYCLE_BPF_H */
