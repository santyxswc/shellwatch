/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file code.bpf.h
 * @brief Reports the code that a process runs with privileges it was given by the execution of a
 * program, when somebody other than root can write it.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_CODE_BPF_H
#define SHELLWATCH_CODE_BPF_H

#include "common.h"
#include "creds.bpf.h"
#include "lifecycle.bpf.h"
#include "path.bpf.h"

/* PROT_EXEC from include/uapi/asm-generic/mman-common.h. */
#define SW_PROT_EXEC 0x4

/* The type of a regular file, from include/uapi/linux/stat.h. */
#define SW_S_IFREG 0100000

/* The rights of the group of a file and of everybody to write to it, from the same header. */
#define SW_S_IWGRP 0020
#define SW_S_IWOTH 0002

/*
 * sw_on_code runs when a task is about to run what is in a file. executed is set when it asks for
 * the execution of the file, and not when the file is mapped.
 *
 * Whoever runs a set-user-ID program decides nothing about its code: that is what makes it safe to
 * let anybody run it. If code comes from a file that is not of root, somebody else decided it. The
 * file of the program that gave the privileges is left out: root gave them to that very file.
 *
 * What the kernel starts by itself is in the same case: nobody but root decides which program it
 * is.
 */
static __noinline int sw_on_code(const struct file *file, bool executed)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_seen_key key = {};
	struct sw_task_note *note;
	struct sw_code_event *e;
	struct inode *inode;
	__u32 owner, group, mode, dev;
	__u64 ino;
	bool helper;

	/* No note, no privileges given. But what the kernel starts is looked at all the same. */
	note = bpf_task_storage_get(&sw_task_notes, task, NULL,
				    executed ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
	if (!note)
		return 0;
	helper = executed && sw_is_helper(task, 0);
	if (!helper) {
		/* The installation of what the execution prepared was missed: see to it now. */
		if (note->exec_cred == (__u64)BPF_CORE_READ(task, real_cred))
			sw_look(task, false);
		if (!note->given || !sw_privileged(&note->known))
			return 0;
		if (executed && !sw_hands_on(&note->known))
			return 0;
	}

	inode = BPF_CORE_READ(file, f_inode);
	owner = BPF_CORE_READ(inode, i_uid.val);
	group = BPF_CORE_READ(inode, i_gid.val);
	mode = BPF_CORE_READ(inode, i_mode);
	if ((mode & SW_S_IFMT) != SW_S_IFREG)
		return 0;
	/*
	 * A program that writes code while it runs puts it in a file with no name, and that file
	 * has the owner of any other that the program creates.
	 */
	if (!helper && owner == note->known.fsuid && !BPF_CORE_READ(inode, i_nlink))
		return 0;
	if (!owner && !(mode & SW_S_IWOTH) && !(group && mode & SW_S_IWGRP))
		return 0;
	ino = BPF_CORE_READ(inode, i_ino);
	dev = BPF_CORE_READ(inode, i_sb, s_dev);
	if (!helper && ino == note->giver.file.ino && dev == note->giver.file.dev)
		return 0;

	/* Once for each process and file, whichever of the programs below comes first. */
	key.start_ns = BPF_CORE_READ(task, group_leader, start_boottime);
	key.number = ino ^ (__u64)dev << 32;
	key.pid = BPF_CORE_READ(task, tgid);
	key.kind = SW_EVENT_CODE;
	if (!sw_take(&key))
		return 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_CODE);
		return 0;
	}
	__builtin_memset(e, 0, offsetof(struct sw_code_event, path));
	__builtin_memset(&e->path, 0, sizeof(e->path));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_CODE;
	sw_fill_task(&e->task, task);
	e->file.ino = ino;
	e->file.dev = dev;
	e->owner = owner;
	e->group = group;
	e->mode = mode;
	if (helper)
		e->flags |= SW_CODE_HELPER;
	else
		e->giver = note->giver;
	if (executed)
		e->flags |= SW_CODE_EXECUTED;
	else if (BPF_CORE_READ_BITFIELD_PROBED(task, in_execve))
		e->flags |= SW_CODE_IN_EXECVE;
	sw_fill_path(&e->path, file);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * The execution of a program: the file that was asked for. If it is a script the kernel never maps
 * it, only the program that reads it, so nothing below would see it.
 */
SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(sw_code_exec, struct linux_binprm *bprm)
{
	return sw_on_code(BPF_CORE_READ(bprm, file), true);
}

/*
 * A file that is mapped to be run. Every piece of code that a process runs from a file goes through
 * here: its program, the dynamic loader and each library. The two copies of the hook are the same,
 * and why there are two is said in lifecycle.bpf.h.
 */
SEC("fentry/security_mmap_file")
int BPF_PROG(sw_code, struct file *file, unsigned long prot)
{
	return file && (prot & SW_PROT_EXEC) ? sw_on_code(file, false) : 0;
}

SEC("fentry/security_mmap_file")
int BPF_PROG(sw_code_spare, struct file *file, unsigned long prot)
{
	return file && (prot & SW_PROT_EXEC) ? sw_on_code(file, false) : 0;
}

#endif /* SHELLWATCH_CODE_BPF_H */
