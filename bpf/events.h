/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file events.h
 * @brief Wire format of the records the kernel programs push to user space. bpf2go turns these
 * structs into Go types, so this header is the single source of truth for both sides of the ring
 * buffer.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_EVENTS_H
#define SHELLWATCH_EVENTS_H

#include "kernel.h"

#define SW_COMM_LEN 16
#define SW_PATH_LEN 256

/* Kinds of record. The value doubles as the index into the sw_lost counters. */
enum sw_event_kind {
	SW_EVENT_NONE = 0,
	SW_EVENT_EXEC = 1,
	SW_EVENT_KIND_MAX,
};

/* Bits of sw_exec_event.flags. */
#define SW_EXEC_FILENAME_TRUNCATED (1U << 0)

/*
 * Identity of a process. The kernel reuses pids, so a pid alone cannot key anything that outlives
 * the process; the pair (pid, start time) can.
 */
struct sw_proc_key {
	__u64 start_ns; /* CLOCK_BOOTTIME at which the thread group leader started */
	__u32 pid;	/* thread group id in the initial pid namespace */
	__u32 _pad;
};

/* Common prefix of every record. */
struct sw_event_hdr {
	__u64 ts_ns; /* CLOCK_BOOTTIME when the hook ran */
	__u32 kind;  /* enum sw_event_kind */
	__u32 _pad;
};

/* A process replaced its image. Sent after the point of no return of execve. */
struct sw_exec_event {
	struct sw_event_hdr hdr;
	struct sw_proc_key proc;
	struct sw_proc_key parent;
	__u32 uid;  /* real uid in the initial user namespace */
	__u32 euid; /* effective uid in the initial user namespace */
	__u32 flags;
	__u32 _pad;
	char comm[SW_COMM_LEN];
	char filename[SW_PATH_LEN]; /* path as given to execve, NUL terminated */
};

#endif /* SHELLWATCH_EVENTS_H */
