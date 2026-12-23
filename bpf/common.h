/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file common.h
 * @brief Maps and helpers shared by every kernel program: the event ring, the per-kind loss
 * counters and the process identity reader.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_COMMON_H
#define SHELLWATCH_COMMON_H

#include "kernel.h"

#include "events.h"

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

#endif /* SHELLWATCH_COMMON_H */
