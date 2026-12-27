/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file snapshot.bpf.h
 * @brief Task iterator that describes the processes that were already running when the sensor
 * starts. Without it everything older than the sensor would be invisible, a shell opened before it
 * included.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_SNAPSHOT_BPF_H
#define SHELLWATCH_SNAPSHOT_BPF_H

#include "accounts.bpf.h"
#include "common.h"

/*
 * Where a record is put together: it does not fit on the stack next to what the functions called
 * need. The iterator is read once and by one reader, and it stays on its CPU while it runs.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sw_snapshot_record);
} sw_snapshot_scratch SEC(".maps");

/*
 * sw_snapshot is called once per task when user space reads the iterator. It writes one record per
 * live process, with the same facts and the same reader as the lifecycle hooks, so a process looks
 * the same whether it was seen being born or found already running.
 */
SEC("iter/task")
int sw_snapshot(struct bpf_iter__task *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct sw_snapshot_record *rec;
	__u32 zero = 0;

	/* The iterator calls once more with no task when it is done. */
	if (!task)
		return 0;
	/* The first process of the machine says where its directories start. */
	sw_note_root(task);
	/* Every thread has credentials of its own. */
	sw_meet(task);
	if (!sw_is_process(task))
		return 0;
	/*
	 * A process whose last thread is gone or going is not running. If it ends after the hooks
	 * were attached, its exit is reported through the ring anyway.
	 */
	if (BPF_CORE_READ(task, signal, live.counter) == 0)
		return 0;

	rec = bpf_map_lookup_elem(&sw_snapshot_scratch, &zero);
	if (!rec)
		return 0;
	__builtin_memset(rec, 0, sizeof(*rec));
	rec->ts_ns = bpf_ktime_get_boot_ns();
	sw_fill_task(&rec->task, task);

	bpf_seq_write(seq, rec, sizeof(*rec));
	return 0;
}

#endif /* SHELLWATCH_SNAPSHOT_BPF_H */
