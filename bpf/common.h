/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file common.h
 * @brief Maps and helpers shared by every kernel program: the event ring, the per-kind loss
 * counters and the readers of process identity and process facts.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_COMMON_H
#define SHELLWATCH_COMMON_H

#include "kernel.h"

#include "events.h"

/* PF_KTHREAD from linux/sched.h. Macros are not part of BTF, so it is repeated here. */
#define SW_PF_KTHREAD 0x00200000

/*
 * Ring shared by all CPUs. Unlike a perf buffer it keeps one global order of records, which the
 * user-space correlation relies on. User space may resize it before loading.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} sw_events SEC(".maps");

/* Records dropped because the ring was full, by kind. A sensor has to know when it is blind. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SW_EVENT_KIND_MAX);
	__type(key, __u32);
	__type(value, __u64);
} sw_lost SEC(".maps");

/* sw_count_lost notes one dropped record of the given kind. */
static __always_inline void sw_count_lost(__u32 kind)
{
	__u64 *n = bpf_map_lookup_elem(&sw_lost, &kind);

	if (n)
		(*n)++;
}

/* sw_fill_proc_key writes the identity of the process task belongs to. */
static __always_inline void sw_fill_proc_key(struct sw_proc_key *key, struct task_struct *task)
{
	key->start_ns = BPF_CORE_READ(task, group_leader, start_boottime);
	key->pid = BPF_CORE_READ(task, tgid);
	key->_pad = 0;
}

/*
 * sw_fill_task writes what is reported about the process task belongs to. The caller must have
 * zeroed t.
 *
 * Every field is read with a probe read instead of a direct dereference. Direct access is faster,
 * but what the verifier allows for pointers reached through RCU changed between kernel versions;
 * this form is accepted unchanged from 5.15 on.
 */
static __always_inline void sw_fill_task(struct sw_task *t, struct task_struct *task)
{
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);
	const struct cred *cred = BPF_CORE_READ(task, real_cred);
	struct inode *exe = BPF_CORE_READ(task, mm, exe_file, f_inode);

	sw_fill_proc_key(&t->proc, task);
	sw_fill_proc_key(&t->parent, parent);

	/* A kernel thread has no address space, hence no image. */
	if (exe) {
		t->exe.ino = BPF_CORE_READ(exe, i_ino);
		t->exe.dev = BPF_CORE_READ(exe, i_sb, s_dev);
	}

	t->cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
	t->uid = BPF_CORE_READ(cred, uid.val);
	t->euid = BPF_CORE_READ(cred, euid.val);
	t->mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
	t->pid_ns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);

	if (BPF_CORE_READ(task, flags) & SW_PF_KTHREAD)
		t->flags |= SW_TASK_KTHREAD;

	BPF_CORE_READ_STR_INTO(&t->comm, task, comm);
}

/* sw_is_process reports whether task is the leader of its thread group, that is, a process. */
static __always_inline bool sw_is_process(struct task_struct *task)
{
	return BPF_CORE_READ(task, pid) == BPF_CORE_READ(task, tgid);
}

#endif /* SHELLWATCH_COMMON_H */
