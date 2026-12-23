/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file events.h
 * @brief Wire format of the records the kernel programs hand to user space. bpf2go turns these
 * structs into Go types, so this header is the single source of truth for both sides.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_EVENTS_H
#define SHELLWATCH_EVENTS_H

#include "kernel.h"

#define SW_COMM_LEN	   16
#define SW_PATH_LEN	   256
#define SW_ARGS_LEN	   512
#define SW_CGROUP_PATH_LEN 256

/* Kinds of record in the ring. The value doubles as the index into the sw_lost counters. */
enum sw_event_kind {
	SW_EVENT_NONE = 0,
	SW_EVENT_EXEC = 1,
	SW_EVENT_FORK = 2,
	SW_EVENT_EXIT = 3,
	SW_EVENT_CGROUP_MKDIR = 4,
	SW_EVENT_CGROUP_RMDIR = 5,
	SW_EVENT_KIND_MAX,
};

/* Bits of sw_task.flags. */
#define SW_TASK_KTHREAD (1U << 0)

/* Bits of sw_exec_event.flags. */
#define SW_EXEC_FILENAME_TRUNCATED (1U << 0)
#define SW_EXEC_ARGS_TRUNCATED	   (1U << 1)

/* Bits of sw_cgroup_event.flags. */
#define SW_CGROUP_PATH_TRUNCATED (1U << 0)

/*
 * Identity of a process. The kernel reuses pids, so a pid alone cannot key anything that outlives
 * the process; the pair (pid, start time) can.
 */
struct sw_proc_key {
	__u64 start_ns; /* CLOCK_BOOTTIME at which the thread group leader started */
	__u32 pid;	/* thread group id in the initial pid namespace */
	__u32 _pad;
};

/* Identity of a file. A path can be redirected with a link or a mount; this cannot. */
struct sw_file_id {
	__u64 ino;
	__u32 dev; /* device of the filesystem, in the kernel's encoding: major << 20 | minor */
	__u32 _pad;
};

/* What is read from a task every time a process is reported. */
struct sw_task {
	struct sw_proc_key proc;
	struct sw_proc_key parent;
	struct sw_file_id exe; /* the image the process runs; zero for a kernel thread */
	__u64 cgroup_id;       /* its control group in the unified hierarchy */
	__u32 uid;	       /* real uid in the initial user namespace */
	__u32 euid;	       /* effective uid in the initial user namespace */
	__u32 mnt_ns;	       /* inode number of its mount namespace */
	__u32 pid_ns;	       /* inode number of the pid namespace of its children */
	__u32 flags;
	__u32 _pad;
	char comm[SW_COMM_LEN];
};

/* Common prefix of every record in the ring. */
struct sw_event_hdr {
	__u64 ts_ns; /* CLOCK_BOOTTIME when the hook ran */
	__u32 kind;  /* enum sw_event_kind */
	__u32 _pad;
};

/* A process replaced its image. Sent after the point of no return of execve. */
struct sw_exec_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
	__u32 exe_owner; /* uid that owns the file in task.exe */
	__u32 exe_mode;	 /* its mode bits, set-user-ID and set-group-ID included */
	__u32 flags;
	__u32 args_len;		    /* bytes of args that are in use */
	char filename[SW_PATH_LEN]; /* path as given to execve, NUL terminated */
	char args[SW_ARGS_LEN];	    /* the argument vector, each argument NUL terminated */
};

/* A new process, as it was when the kernel finished creating it. Threads are not reported. */
struct sw_fork_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
};

/* The last thread of a process ended. */
struct sw_exit_event {
	struct sw_event_hdr hdr;
	struct sw_proc_key proc;
	__u32 exit_code; /* wait status: exit status in bits 8 to 15, signal in the low 7 bits */
	__u32 _pad;
};

/* A control group of the unified hierarchy was created or removed. */
struct sw_cgroup_event {
	struct sw_event_hdr hdr;
	__u64 id;
	__u32 flags;
	__u32 _pad;
	char path[SW_CGROUP_PATH_LEN]; /* from the root of the hierarchy; empty when removed */
};

/*
 * A process that was already running, written by the task iterator when the sensor starts. It
 * travels through the iterator's own file, not through the ring.
 */
struct sw_snapshot_record {
	__u64 ts_ns; /* CLOCK_BOOTTIME when the task was visited */
	struct sw_task task;
};

#endif /* SHELLWATCH_EVENTS_H */
