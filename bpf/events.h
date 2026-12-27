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
#define SW_NAME_LEN	   64
#define SW_ARGS_LEN	   512
#define SW_CGROUP_PATH_LEN 256
#define SW_STDIO_FDS	   3
#define SW_ADDR_LEN	   16

/* Kinds of record in the ring. The value doubles as the index into the sw_lost counters. */
enum sw_event_kind {
	SW_EVENT_NONE = 0,
	SW_EVENT_EXEC = 1,
	SW_EVENT_FORK = 2,
	SW_EVENT_EXIT = 3,
	SW_EVENT_CGROUP_MKDIR = 4,
	SW_EVENT_CGROUP_RMDIR = 5,
	SW_EVENT_CREDS = 6,
	SW_EVENT_CODE = 7,
	SW_EVENT_REFUSED = 8,
	SW_EVENT_MODULE = 9,
	SW_EVENT_BPF = 10,
	SW_EVENT_ACCOUNT = 11,
	SW_EVENT_KIND_MAX,
};

/* Bits of sw_task.flags. */
#define SW_TASK_KTHREAD (1U << 0)

/* Bits of sw_exec_event.flags. */
#define SW_EXEC_FILENAME_TRUNCATED (1U << 0)
#define SW_EXEC_ARGS_TRUNCATED	   (1U << 1)
#define SW_EXEC_HELPER		   (1U << 2) /* the kernel runs it by itself */
#define SW_EXEC_NO_NAME		   (1U << 3) /* the file of the image has no name in any directory */
#define SW_EXEC_NO_DIR		   (1U << 4) /* and it never was in one, as a file of memfd_create */

/* Bits of sw_cgroup_event.flags. */
#define SW_CGROUP_PATH_TRUNCATED (1U << 0)

/* Bits of sw_cred.flags. */
#define SW_CRED_MAPS_ROOT (1U << 0) /* the root of the machine has an id in the namespace */

/* Bits of sw_creds_event.flags. */
#define SW_CREDS_IN_EXECVE	 (1U << 0) /* they are the ones an execution prepared */
#define SW_CREDS_PROGRAM_UNKNOWN (1U << 1) /* of a program that could not be noted down */
#define SW_CREDS_FOUND		 (1U << 2) /* found changed, not installed */
#define SW_CREDS_IN_PLACE	 (1U << 3) /* and in the same object as before */

/* Bits of sw_code_event.flags. */
#define SW_CODE_IN_EXECVE (1U << 0) /* mapped by the kernel, for the program being executed */
#define SW_CODE_EXECUTED  (1U << 1) /* not mapped yet: the task asks for its execution */
#define SW_CODE_HELPER	  (1U << 2) /* the kernel runs it by itself: there is no giver */

/* Bits of sw_refused_event.flags. */
#define SW_REFUSED_FILE		      (1U << 0) /* the file is named like a shell */
#define SW_REFUSED_ASKER	      (1U << 1) /* the program that asked for it is */
#define SW_REFUSED_FILENAME_TRUNCATED (1U << 2)

/* Bits of sw_module_event.flags. */
#define SW_MODULE_FROM_FILE (1U << 0) /* the kernel read it from a file, for finit_module */
#define SW_MODULE_FROM_MEMORY                                                                      \
	(1U << 1) /* the process handed it over from its memory: init_module */
#define SW_MODULE_NO_NAME     (1U << 2) /* the file has no name in any directory */
#define SW_MODULE_NO_DIR      (1U << 3) /* and it never was in one, as a file of memfd_create */
#define SW_MODULE_KEPT	      (1U << 4) /* the file is under modules/<release of this kernel> */
#define SW_MODULE_SIG_CHECKED (1U << 5) /* this kernel was built to check signatures of modules */
#define SW_MODULE_SIGNED      (1U << 6) /* and it found a valid one on this module */

/* Which of the directories that are watched a name is in: sw_account_event.dir. */
#define SW_ACCOUNT_DIR_ETC     1 /* /etc of the machine */
#define SW_ACCOUNT_DIR_SUDOERS 2 /* /etc/sudoers.d of the machine */

/* How a file of those directories was changed: sw_account_event.how. */
#define SW_ACCOUNT_OPENED     1 /* opened to be written: told as it is opened */
#define SW_ACCOUNT_WRITTEN    2 /* opened to be read and written, and then written or mapped */
#define SW_ACCOUNT_CUT	      3 /* cut to a length by its path, with truncate */
#define SW_ACCOUNT_RENAMED    4 /* another file was given its name */
#define SW_ACCOUNT_LINKED     5 /* a file that exists was given this name too */
#define SW_ACCOUNT_SYMLINKED  6 /* a symbolic link was made with this name */
#define SW_ACCOUNT_LINKED_OUT 7 /* the file was given another name, outside these directories */

/* Bits of sw_account_event.flags. */
#define SW_ACCOUNT_CREATED	   (1U << 0) /* the open made the file */
#define SW_ACCOUNT_WRITE_ONLY	   (1U << 1) /* it was opened only to be written */
#define SW_ACCOUNT_OTHER_HERE	   (1U << 2) /* the other name is in the same directory */
#define SW_ACCOUNT_NAME_TRUNCATED  (1U << 3)
#define SW_ACCOUNT_OTHER_TRUNCATED (1U << 4)
#define SW_ACCOUNT_MAPPED	   (1U << 5) /* it was mapped to be written through memory */

/* The names of a path that are kept, and the length of each. */
#define SW_PATH_NAMES	 8
#define SW_PATH_NAME_LEN 64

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

/* The socket behind a descriptor. All zero when the descriptor is not a socket. */
struct sw_sock {
	__u16 family;	/* AF_* */
	__u16 type;	/* SOCK_* */
	__u16 protocol; /* IPPROTO_*, for the internet families */
	__u16 lport;	/* local port, in host byte order */
	__u16 rport;	/* remote port, in host byte order; zero when not connected */
	__u8 state;	/* state of the connection, as the kernel numbers the TCP states */
	__u8 _pad[5];
	__u8 laddr[SW_ADDR_LEN]; /* local address; an IPv4 address fills the first four bytes */
	__u8 raddr[SW_ADDR_LEN]; /* remote address */
};

/*
 * What a file descriptor refers to at the instant of the event. All zero when it is closed. The
 * facts are the kernel's own; what they mean (a terminal, a pipe, a connection to somewhere) is
 * decided in user space.
 */
struct sw_fd {
	struct sw_file_id file; /* the inode behind the descriptor */
	__u32 mode;	/* its type and permission bits; never zero for an open descriptor */
	__u32 rdev;	/* for a device, which one, in the kernel's encoding */
	__u32 fs_magic; /* magic number of the filesystem the inode lives in */
	__u32 flags;	/* flags of the open file: access mode, O_NONBLOCK and the rest */
	struct sw_sock sock;
};

/* What is read from a task every time a process is reported. */
struct sw_task {
	struct sw_proc_key proc;
	struct sw_proc_key parent;
	struct sw_file_id exe; /* the image the process runs; zero for a kernel thread */
	/* When the image is on an overlay, the file of the layer it comes from; zero otherwise. */
	struct sw_file_id layer;
	__u64 exe_size;	 /* bytes in that file, which a copy under another name has too */
	__u32 exe_owner; /* uid that owns that file */
	__u32 exe_mode;	 /* its mode bits, set-user-ID and set-group-ID included */
	__u64 cgroup_id; /* its control group in the unified hierarchy */
	__u32 uid;	 /* real uid in the initial user namespace */
	__u32 euid;	 /* effective uid in the initial user namespace */
	__u32 mnt_ns;	 /* inode number of its mount namespace */
	__u32 pid_ns;	 /* inode number of the pid namespace of its children */
	__u32 flags;
	__u32 _pad;
	char comm[SW_COMM_LEN];
	struct sw_fd stdio[SW_STDIO_FDS]; /* descriptors 0, 1 and 2 */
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
	__u32 flags;
	__u32 args_len; /* bytes of args that are in use */
	/* The file system of the file that is the image, and who controls the directory it is in.
	 */
	__u32 exe_fs;	 /* magic number of that file system */
	__u32 dir_owner; /* uid that owns the directory; unknown when dir_mode is zero */
	__u32 dir_mode;	 /* its type and permission bits; zero for a file that is in none */
	__u32 _pad;
	char filename[SW_PATH_LEN]; /* path as given to execve, NUL terminated */
	char exe_name[SW_NAME_LEN]; /* name of the file that is the image, in its directory */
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
 * The credentials of a task: who it is and what it may do. The ids are those of the initial user
 * namespace, where 0 is the root of the machine. The capabilities are of the user namespace the
 * credentials belong to.
 */
struct sw_cred {
	__u32 uid; /* real, effective, saved and filesystem user ids */
	__u32 euid;
	__u32 suid;
	__u32 fsuid;
	__u32 gid; /* and the same four for the group */
	__u32 egid;
	__u32 sgid;
	__u32 fsgid;
	__u64 cap_effective; /* the sets of capabilities, one bit each */
	__u64 cap_permitted;
	__u64 cap_inheritable;
	__u64 cap_bounding;
	__u64 cap_ambient;
	__u32 userns;	    /* inode number of the user namespace */
	__u32 userns_level; /* how deep that namespace is; zero for the initial one */
	__u32 flags;
	__u32 _pad;
};

/*
 * The program an execution takes privileges from. It is not always the image: for a format
 * registered with binfmt_misc the image is an interpreter, and the privileges can be those of the
 * file it was given.
 */
struct sw_program {
	struct sw_file_id file;
	__u32 owner;   /* uid that owns it, as the file system has it */
	__u32 group;   /* and gid */
	__u32 mode;    /* its mode bits */
	__u32 runs_as; /* effective uid the kernel gave the execution on account of this file */
	/* The same three of the directory it is in. */
	__u32 dir_owner;
	__u32 dir_group;
	__u32 dir_mode;
	__u32 _pad;
};

/* The names that lead to a file, its own first. The ones that are not used are empty. */
struct sw_path {
	__u32 names;	 /* how many are used */
	__u32 truncated; /* there were more names, or longer ones */
	char name[SW_PATH_NAMES][SW_PATH_NAME_LEN];
};

/*
 * A task was given credentials that hold more than the ones it had. Sent from the one function
 * the kernel changes credentials through, before the change, with both sets.
 *
 * With SW_CREDS_FOUND, nobody installed them: they are other than the last ones that were, and that
 * was noticed later. before is what was installed and after what is there now.
 */
struct sw_creds_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
	struct sw_cred before;
	struct sw_cred after;
	struct sw_program program; /* all zero outside an execution */
	__u32 flags;
	__u32 _pad;
	struct sw_path path; /* that of the program */
};

/*
 * A process that has privileges because the execution of a program gave them to it maps code of a
 * file that somebody other than root can write.
 */
struct sw_code_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
	struct sw_file_id file;
	__u32 owner;
	__u32 group;
	__u32 mode;
	__u32 flags;
	struct sw_program giver; /* the program that gave the privileges */
	struct sw_path path;
};

/*
 * A task asked for the execution of a file and was told no. Sent from the hook that refuses, so the
 * task is still what it was: it runs the program that asked, and the file never becomes its image.
 */
struct sw_refused_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
	struct sw_file_id file;	 /* the file that was not run */
	struct sw_file_id layer; /* when it is on an overlay, the file of its layer */
	__u64 size;		 /* bytes in that file */
	__u32 owner;		 /* uid that owns it */
	__u32 group;		 /* and gid */
	__u32 mode;		 /* its mode bits */
	__u32 flags;
	char filename[SW_PATH_LEN]; /* path as given to execve, NUL terminated */
	char name[SW_NAME_LEN];	    /* name of the file in its directory */
	char asker[SW_NAME_LEN];    /* name of the file that the task runs */
};

/*
 * The kernel took a module from a task. Sent when the module is complete and before any of its code
 * runs, from the task that asked for the load.
 */
struct sw_module_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
	__u64 taints; /* what the kernel holds against the module, in its own bits */
	__u32 flags;
	/* The file it was read from. All zero unless SW_MODULE_FROM_FILE is set. */
	__u32 owner; /* uid that owns it */
	__u32 group; /* and gid */
	__u32 mode;  /* its mode bits */
	/*
	 * The first directory above the file, up to the one of the modules of this kernel or else
	 * to the root, that somebody other than root can write to. When there is none, the
	 * directory the file is in.
	 */
	__u32 dir_owner;
	__u32 dir_group;
	__u32 dir_mode;
	__u32 _pad;
	struct sw_file_id file;
	char name[SW_NAME_LEN];	   /* the name of the module */
	char release[SW_NAME_LEN]; /* the release of the running kernel, as uname gives it */
	struct sw_path path;	   /* that of the file */
};

/*
 * The kernel took a BPF program from a task. Sent once the verifier has accepted the program and it
 * has a number, from the task that asked for the load.
 */
struct sw_bpf_event {
	struct sw_event_hdr hdr;
	struct sw_task task;
	__u32 id;	   /* the number the kernel gave the program */
	__u32 type;	   /* enum bpf_prog_type: what the program can be attached to */
	__u32 attach_type; /* enum bpf_attach_type, for the types that say it when they are loaded
			    */
	__u32 insns;	   /* how many instructions it has */
	char name[SW_COMM_LEN];	     /* the name its loader gave it */
	char attach_to[SW_NAME_LEN]; /* the function of the kernel it is for, when it says one */
};

/*
 * A file of /etc or of /etc/sudoers.d of the machine was changed, or made, or given a name. Which
 * of those files say who may log in and who may become root is decided in user space, and so is
 * what a change means. An open that is only to read is not reported.
 */
struct sw_account_event {
	struct sw_event_hdr hdr;
	/* The process that did it. For SW_ACCOUNT_WRITTEN, as it was when it opened the file. */
	struct sw_task task;
	__u32 how;
	__u32 flags;
	__u32 dir;
	__u32 nlink; /* how many names the file has */
	/* The file that has the name now, or is about to. All zero for a symbolic link. */
	struct sw_file_id file;
	__u32 owner; /* uid that owns it */
	__u32 group; /* and gid */
	__u32 mode;  /* its mode bits */
	__u32 _pad;
	__u64 size;		 /* its length in bytes */
	char name[SW_NAME_LEN];	 /* the name in the directory that is watched */
	char other[SW_NAME_LEN]; /* the name it had, the one it was given, or where a link leads */
};

/*
 * A process that was already running, written by the task iterator when the sensor starts. It
 * travels through the iterator's own file, not through the ring.
 */
struct sw_snapshot_record {
	__u64 ts_ns; /* CLOCK_BOOTTIME when the task was visited */
	struct sw_task task;
};

/*
 * An open file of a process, written by the file iterator when user space asks who holds what. It
 * travels through the iterator's own file, not through the ring.
 */
struct sw_holding {
	struct sw_proc_key proc;
	__u32 fd; /* the number the process knows the file by */
	__u32 _pad;
	struct sw_fd file;
	/*
	 * The file at the other end, when the kernel ties two files together: the socket a UNIX
	 * socket is connected to, and the terminal side of the master of a pseudo-terminal. Zero
	 * otherwise. The two ends of a pipe are the same file and need none.
	 */
	struct sw_file_id peer;
};

#endif /* SHELLWATCH_EVENTS_H */
