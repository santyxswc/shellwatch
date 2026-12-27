/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file kernelcode.bpf.h
 * @brief Reports the code that is put into the running kernel: a module that the kernel has taken,
 * with where it came from, and a BPF program that it has verified. What that means is decided in
 * user space.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_KERNELCODE_BPF_H
#define SHELLWATCH_KERNELCODE_BPF_H

#include "common.h"
#include "lifecycle.bpf.h"
#include "path.bpf.h"

/* How many names and mounts are followed at most from the file of a module to the root. */
#define SW_MODULE_STEPS 24

/* The name of the directory that holds one directory of modules for each kernel, as one word. */
#define SW_MODULES_WORD 0x0073656c75646f6dULL /* "modules" and its terminator */

/*
 * The sensor itself: its process id in its own pid namespace, and that namespace. User space sets
 * them before loading. A program that the sensor loads is not reported: it loads its own before it
 * watches, and the library it uses tries small programs to learn what the kernel can do.
 */
volatile const __u32 sw_self_pid = 0;
volatile const __u64 sw_self_ns_dev = 0;
volatile const __u64 sw_self_ns_ino = 0;

/* sw_is_self reports whether the current task belongs to the process of the sensor. */
static __always_inline bool sw_is_self(void)
{
	struct bpf_pidns_info ns = {};

	if (!sw_self_pid)
		return false;
	if (bpf_get_ns_current_pid_tgid(sw_self_ns_dev, sw_self_ns_ino, &ns, sizeof(ns)))
		return false;
	return ns.tgid == sw_self_pid;
}

/*
 * A kernel that checks the signatures of modules keeps the result in the module. The field is there
 * only when the kernel was built to check them, so it is asked for by name when the object is
 * loaded.
 */
struct module___signed {
	bool sig_ok;
} __attribute__((preserve_access_index));

/*
 * What is noted down about the module that a task is loading, between the moment the kernel reads
 * it and the moment it takes it.
 *
 * The two names and the three numbers after the directory are scratch space for the walk up the
 * directories. A BPF program has too little stack for the names. The numbers are here and not in
 * variables because the verifier follows the value of a variable, and would take each one for
 * another way through the loop.
 */
struct sw_module_note {
	__u32 flags; /* bits of sw_module_event.flags; zero when nothing is noted */
	__u32 owner;
	__u32 group;
	__u32 mode;
	__u32 dir_owner;
	__u32 dir_group;
	__u32 dir_mode;
	__u32 level;	   /* how many names have been walked */
	__u32 was_release; /* the name before this one is the release of the kernel */
	__u32 loose;	   /* a directory that others can write to has been noted */
	struct sw_file_id file;
	char release[SW_NAME_LEN];
	char name[SW_NAME_LEN];
	struct sw_path path;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sw_module_note);
} sw_module_notes SEC(".maps");

/* sw_loose reports whether somebody other than root can write to a file or a directory. */
static __always_inline bool sw_loose(__u32 owner, __u32 group, __u32 mode)
{
	return owner || (mode & SW_S_IWOTH) || (group && (mode & SW_S_IWGRP));
}

/* sw_same_name reports whether the two names of a note are the same. Both end in zeros. */
static __always_inline bool sw_same_name(const struct sw_module_note *note)
{
	const __u64 *a = (const __u64 *)note->release;
	const __u64 *b = (const __u64 *)note->name;
	int i;

	for (i = 0; i < SW_NAME_LEN / 8; i++) {
		if (a[i] != b[i])
			return false;
	}
	return true;
}

/*
 * sw_note_dirs walks from the file of a module up to the root, and notes down two things.
 *
 * Whether the file is kept the way the modules of the running kernel are: under a directory with
 * the name of the release of that kernel, inside one called modules. That is how every system
 * keeps them, and where the tools that load them look.
 *
 * And who controls the directories above it, all the way up: the first one that somebody other
 * than root can write to is noted, or else the one the file is in. Whoever can write to a
 * directory replaces what is in it, so a tree of that shape under a directory of somebody else
 * is told apart by this.
 *
 * A mount is crossed as sw_fill_path does. The directory of modules is a mount of its own on some
 * systems, and then its name is that of the directory it is mounted on.
 */
static __noinline int sw_note_dirs(struct sw_module_note *note, const struct file *file)
{
	const void *vfs = BPF_CORE_READ(file, f_path.mnt);
	const struct mount *mnt = vfs - bpf_core_field_offset(struct mount, mnt);
	const struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	const struct dentry *parent;
	const struct mount *up;
	const struct inode *dir;
	__u32 owner, group, mode, len;
	__u64 word;
	int i;

	for (i = 0; i < SW_MODULE_STEPS; i++) {
		parent = BPF_CORE_READ(dentry, d_parent);
		if (dentry == parent || dentry == BPF_CORE_READ(mnt, mnt.mnt_root)) {
			up = BPF_CORE_READ(mnt, mnt_parent);
			if (up == mnt)
				return 0;
			dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = up;
			continue;
		}

		/* dentry has a name now. From the second on it is a directory above the file. */
		len = BPF_CORE_READ(dentry, d_name.len);
		word = 0;
		__builtin_memset(note->name, 0, sizeof(note->name));
		if (note->level && len < SW_NAME_LEN) {
			bpf_probe_read_kernel_str(note->name, sizeof(note->name),
						  BPF_CORE_READ(dentry, d_name.name));
			word = *(const __u64 *)note->name;
		}
		if (note->was_release && word == SW_MODULES_WORD)
			note->flags |= SW_MODULE_KEPT;
		note->was_release = word && sw_same_name(note);

		/* The directory that dentry is in, as its own file system has it. */
		dir = BPF_CORE_READ(parent, d_inode);
		owner = BPF_CORE_READ(dir, i_uid.val);
		group = BPF_CORE_READ(dir, i_gid.val);
		mode = BPF_CORE_READ(dir, i_mode);
		if (!note->loose && (!note->level || sw_loose(owner, group, mode))) {
			note->dir_owner = owner;
			note->dir_group = group;
			note->dir_mode = mode;
			note->loose = sw_loose(owner, group, mode);
		}
		note->level++;
		dentry = parent;
	}
	/* Too deep to say who controls what is above: it is not taken as kept. */
	note->flags &= ~SW_MODULE_KEPT;
	return 0;
}

/*
 * sw_note_file notes down the file that the kernel reads a module from, for the task that asked.
 * It is the file behind the descriptor that finit_module was given, whatever path it was opened
 * by.
 *
 * The count of names and the table of names are read as for a program that is executed: see
 * sw_fill_image in lifecycle.bpf.h.
 */
static __noinline int sw_note_file(struct file *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_module_note *note;
	struct dentry *dentry;
	struct inode *inode;

	note = bpf_task_storage_get(&sw_module_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!note)
		return 0;
	__builtin_memset(note, 0, offsetof(struct sw_module_note, path));
	barrier();
	__builtin_memset(&note->path, 0, sizeof(note->path));

	inode = BPF_CORE_READ(file, f_inode);
	dentry = BPF_CORE_READ(file, f_path.dentry);
	if (!inode || !dentry)
		return 0;
	note->file.ino = BPF_CORE_READ(inode, i_ino);
	note->file.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	note->owner = BPF_CORE_READ(inode, i_uid.val);
	note->group = BPF_CORE_READ(inode, i_gid.val);
	note->mode = BPF_CORE_READ(inode, i_mode);
	note->flags = SW_MODULE_FROM_FILE;

	if (BPF_CORE_READ(dentry, d_parent) == dentry) {
		if (!BPF_CORE_READ(inode, i_nlink))
			note->flags |= SW_MODULE_NO_NAME | SW_MODULE_NO_DIR;
	} else if (!BPF_CORE_READ(inode, i_nlink) && !BPF_CORE_READ(dentry, d_hash.pprev)) {
		note->flags |= SW_MODULE_NO_NAME;
	}

	BPF_CORE_READ_STR_INTO(&note->release, task, nsproxy, uts_ns, name.release);
	sw_fill_path(&note->path, file);
	sw_note_dirs(note, file);
	return 0;
}

/*
 * sw_note_memory notes down that the module a task is loading comes from its own memory, as
 * init_module takes it: there is no file. Whatever an earlier attempt of the task left is
 * forgotten.
 */
static __always_inline int sw_note_memory(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_module_note *note;

	note = bpf_task_storage_get(&sw_module_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (note)
		note->flags = SW_MODULE_FROM_MEMORY;
	return 0;
}

/*
 * The kernel reads a file by itself: a module, but also firmware and other things. Only the first
 * is looked at. The two copies write the same note, and why there are two is said in
 * lifecycle.bpf.h.
 */
SEC("fentry/security_kernel_read_file")
int BPF_PROG(sw_module_file, struct file *file, enum kernel_read_file_id id)
{
	if (id != bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE))
		return 0;
	return sw_note_file(file);
}

SEC("fentry/security_kernel_read_file")
int BPF_PROG(sw_module_file_spare, struct file *file, enum kernel_read_file_id id)
{
	if (id != bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE))
		return 0;
	return sw_note_file(file);
}

/* The kernel is handed something from the memory of a process: a module, among other things. */
SEC("fentry/security_kernel_load_data")
int BPF_PROG(sw_module_memory, enum kernel_load_data_id id)
{
	if (id != bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		return 0;
	return sw_note_memory();
}

SEC("fentry/security_kernel_load_data")
int BPF_PROG(sw_module_memory_spare, enum kernel_load_data_id id)
{
	if (id != bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		return 0;
	return sw_note_memory();
}

/* sw_module_key names the load of a module by a task. */
static __always_inline struct sw_seen_key sw_module_key(struct task_struct *task,
							const struct module *mod)
{
	struct sw_seen_key key = {
		.start_ns = BPF_CORE_READ(task, group_leader, start_boottime),
		.number = (__u64)mod,
		.pid = BPF_CORE_READ(task, tgid),
		.kind = SW_EVENT_MODULE,
	};

	return key;
}

/*
 * sw_on_module reports a module that the kernel has taken. The tracepoint fires when the module is
 * complete and before its first function runs: the kernel has checked it, laid it out and noted
 * what it holds against it. A load that the kernel refused never gets here.
 *
 * It runs in the task that asked for the load, so what was noted down about the file is that of
 * this module, unless the kernel skipped the hook that notes it. Then the record says neither file
 * nor memory.
 */
static __always_inline int sw_on_module(struct module *mod)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_seen_key key = sw_module_key(task, mod);
	const struct module___signed *signed_mod = (const void *)mod;
	struct sw_module_note *note;
	struct sw_module_event *e;

	if (!sw_take(&key))
		return 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_MODULE);
		return 0;
	}
	__builtin_memset(e, 0, offsetof(struct sw_module_event, path));
	barrier();
	__builtin_memset(&e->path, 0, sizeof(e->path));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_MODULE;
	sw_fill_task(&e->task, task);
	e->taints = BPF_CORE_READ(mod, taints);
	BPF_CORE_READ_STR_INTO(&e->name, mod, name);
	BPF_CORE_READ_STR_INTO(&e->release, task, nsproxy, uts_ns, name.release);

	note = bpf_task_storage_get(&sw_module_notes, task, NULL, 0);
	if (note && note->flags) {
		e->flags = note->flags;
		if (note->flags & SW_MODULE_FROM_FILE) {
			e->file = note->file;
			e->owner = note->owner;
			e->group = note->group;
			e->mode = note->mode;
			e->dir_owner = note->dir_owner;
			e->dir_group = note->dir_group;
			e->dir_mode = note->dir_mode;
			e->path = note->path;
		}
		/* It is of this load, and of no other one that the task may try later. */
		note->flags = 0;
	}
	if (bpf_core_field_exists(signed_mod->sig_ok)) {
		e->flags |= SW_MODULE_SIG_CHECKED;
		if (BPF_CORE_READ(signed_mod, sig_ok))
			e->flags |= SW_MODULE_SIGNED;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/module_load")
int BPF_PROG(sw_module, struct module *mod)
{
	return sw_on_module(mod);
}

SEC("tp_btf/module_load")
int BPF_PROG(sw_module_spare, struct module *mod)
{
	return sw_on_module(mod);
}

/*
 * sw_module_check counts the module as lost if neither of the two above ran. It then forgets the
 * name of the event: the kernel may put another module where this one was, and the same process
 * may be the one that loads it.
 */
SEC("tp_btf/module_load")
int BPF_PROG(sw_module_check, struct module *mod)
{
	struct sw_seen_key key = sw_module_key(bpf_get_current_task_btf(), mod);

	sw_check_taken(&key);
	bpf_map_delete_elem(&sw_seen, &key);
	return 0;
}

/*
 * The program that a task is loading, between the moment the kernel has accepted it and the moment
 * it hands it over. Zero when there is none.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} sw_bpf_notes SEC(".maps");

/*
 * sw_note_bpf notes down the program that a task is loading. The function is the one that gives a
 * program its place among the symbols of the kernel, and bpf(BPF_PROG_LOAD) calls it once the
 * verifier has accepted the program: a load that was refused never gets here. The classic filters
 * that a socket is given with setsockopt do not either.
 *
 * The same function is called for each function inside a program, which the kernel compiles apart,
 * and always before it is called for the program itself. The last one noted is the program.
 */
static __always_inline int sw_note_bpf(struct bpf_prog *prog)
{
	__u64 *note;

	if (sw_is_self())
		return 0;
	note = bpf_task_storage_get(&sw_bpf_notes, bpf_get_current_task_btf(), 0,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (note)
		*note = (__u64)prog;
	return 0;
}

SEC("fentry/bpf_prog_kallsyms_add")
int BPF_PROG(sw_bpf_taken, struct bpf_prog *prog)
{
	return sw_note_bpf(prog);
}

SEC("fentry/bpf_prog_kallsyms_add")
int BPF_PROG(sw_bpf_taken_spare, struct bpf_prog *prog)
{
	return sw_note_bpf(prog);
}

/*
 * sw_on_bpf reports a BPF program that the kernel is handing over to the task that loaded it. The
 * function is the one that asks the security modules whether the task may have a descriptor for
 * the program, and it is the last thing a load does before it makes one. By then the program has
 * its number, which not every kernel has given it when it notes the symbols down.
 *
 * The function that makes the descriptor is not hooked itself: it is in the same file as the load,
 * and on four of the six kernels of the tests a hook on it did not run for a load.
 *
 * A task also gets here when it asks for a program that somebody else loaded. That one is not the
 * program it has noted, and is not reported.
 *
 * The first of the two copies to run takes the note away, so the second reports nothing.
 */
static __always_inline int sw_on_bpf(struct bpf_prog *prog)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_bpf_event *e;
	const char *target;
	__u64 *note;

	note = bpf_task_storage_get(&sw_bpf_notes, task, 0, 0);
	if (!note || *note != (__u64)prog)
		return 0;
	*note = 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_BPF);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_BPF;
	sw_fill_task(&e->task, task);
	e->id = BPF_CORE_READ(prog, aux, id);
	e->type = BPF_CORE_READ(prog, type);
	e->attach_type = BPF_CORE_READ(prog, expected_attach_type);
	e->insns = BPF_CORE_READ(prog, len);
	BPF_CORE_READ_STR_INTO(&e->name, prog, aux, name);
	/* A program that is tied to one function of the kernel says which when it is loaded. */
	target = BPF_CORE_READ(prog, aux, attach_func_name);
	if (target)
		bpf_probe_read_kernel_str(e->attach_to, sizeof(e->attach_to), target);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * The two copies of the hook. There is no third one that checks: the kernel does not promise the
 * order of the programs of a function, as it does for those of a tracepoint.
 */
SEC("fentry/security_bpf_prog")
int BPF_PROG(sw_bpf, struct bpf_prog *prog)
{
	return sw_on_bpf(prog);
}

SEC("fentry/security_bpf_prog")
int BPF_PROG(sw_bpf_spare, struct bpf_prog *prog)
{
	return sw_on_bpf(prog);
}

#endif /* SHELLWATCH_KERNELCODE_BPF_H */
