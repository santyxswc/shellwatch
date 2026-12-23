/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file creds.bpf.h
 * @brief Reports the changes of credentials that give a task more than it had: a user id that
 * becomes root, and capabilities that it was not permitted. Whether the old credentials allowed
 * the change is decided in user space.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_CREDS_BPF_H
#define SHELLWATCH_CREDS_BPF_H

#include "common.h"

/*
 * sw_read_cap reads one set of capabilities. The kernel kept a set as two 32-bit words until 6.3
 * and as one 64-bit word since. On a little-endian machine the bytes are the same, so the set is
 * read as eight bytes from where the field is, whatever its type.
 */
#define sw_read_cap(cred, field)                                                                   \
	({                                                                                         \
		__u64 __set = 0;                                                                   \
		bpf_probe_read_kernel(&__set, sizeof(__set), &(cred)->field);                      \
		__set;                                                                             \
	})

/*
 * sw_maps_root reports whether user 0 of the initial user namespace has an id in ns. A process
 * with every capability of ns can only take ids that ns maps, so without this one it has no way
 * to become the root of the machine.
 *
 * Up to five ranges are kept in the map itself, in the order they were written. A longer map is
 * kept apart, once more sorted by the id outside, so there the lowest one is the first.
 */
static __always_inline bool sw_maps_root(const struct user_namespace *ns)
{
	struct uid_gid_extent extents[5] = {};
	struct uid_gid_extent *reverse;
	__u32 n = BPF_CORE_READ(ns, uid_map.nr_extents);
	int i;

	if (n > 5) {
		reverse = BPF_CORE_READ(ns, uid_map.reverse);
		return BPF_CORE_READ(reverse, count) && !BPF_CORE_READ(reverse, lower_first);
	}
	if (BPF_CORE_READ_INTO(&extents, ns, uid_map.extent))
		return false;
	for (i = 0; i < 5; i++) {
		if (i < n && extents[i].count && !extents[i].lower_first)
			return true;
	}
	return false;
}

/* sw_fill_cred writes the ids and the capabilities of a set of credentials. */
static __always_inline void sw_fill_cred(struct sw_cred *c, const struct cred *cred)
{
	c->uid = BPF_CORE_READ(cred, uid.val);
	c->euid = BPF_CORE_READ(cred, euid.val);
	c->suid = BPF_CORE_READ(cred, suid.val);
	c->fsuid = BPF_CORE_READ(cred, fsuid.val);
	c->gid = BPF_CORE_READ(cred, gid.val);
	c->egid = BPF_CORE_READ(cred, egid.val);
	c->sgid = BPF_CORE_READ(cred, sgid.val);
	c->fsgid = BPF_CORE_READ(cred, fsgid.val);
	c->cap_effective = sw_read_cap(cred, cap_effective);
	c->cap_permitted = sw_read_cap(cred, cap_permitted);
	c->cap_inheritable = sw_read_cap(cred, cap_inheritable);
	c->cap_bounding = sw_read_cap(cred, cap_bset);
	c->cap_ambient = sw_read_cap(cred, cap_ambient);
	c->userns = BPF_CORE_READ(cred, user_ns, ns.inum);
	c->userns_level = BPF_CORE_READ(cred, user_ns, level);
	if (sw_maps_root(BPF_CORE_READ(cred, user_ns)))
		c->flags |= SW_CRED_MAPS_ROOT;
}

/*
 * sw_gains reports whether new gives more than old had: one of the user ids becomes root, a
 * capability is held that old was not permitted, or the credentials belong to a user namespace
 * that is less deep.
 *
 * The ids are those of the initial user namespace, where root is the root of the machine. The
 * capabilities are of the namespace of the credentials: a task has every one of them in a user
 * namespace it creates, for the asking, and they are worth nothing outside it. Only those of the
 * initial namespace are compared.
 */
static __always_inline bool sw_gains(const struct sw_cred *old, const struct sw_cred *new)
{
	if ((!new->uid && old->uid) || (!new->euid && old->euid) || (!new->suid && old->suid) ||
	    (!new->fsuid && old->fsuid))
		return true;
	if (new->userns_level < old->userns_level)
		return true;
	if (new->userns_level)
		return false;
	return ((new->cap_effective | new->cap_permitted) & ~old->cap_permitted) != 0;
}

/* What an execution prepared, noted down until it installs its credentials. */
struct sw_exec_note {
	__u64 cred; /* address of the credentials it is going to install */
	struct sw_program program;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sw_exec_note);
} sw_exec_notes SEC(".maps");

/*
 * sw_exec_creds runs when an execution has settled which file its privileges come from, and has
 * applied the set-user-ID bit of that file to the credentials it prepares. Which file that is, and
 * which user it runs as on the mount it was reached through, is the kernel's own answer.
 */
SEC("fentry/security_bprm_creds_from_file")
int BPF_PROG(sw_exec_creds, struct linux_binprm *bprm, const struct file *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	const struct cred *cred = BPF_CORE_READ(bprm, cred);
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct sw_exec_note *note;

	note = bpf_task_storage_get(&sw_exec_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!note)
		return 0;
	note->cred = (__u64)cred;
	note->program.file.ino = BPF_CORE_READ(inode, i_ino);
	note->program.file.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	note->program.owner = BPF_CORE_READ(inode, i_uid.val);
	note->program.mode = BPF_CORE_READ(inode, i_mode);
	note->program.runs_as = BPF_CORE_READ(cred, euid.val);
	return 0;
}

/*
 * sw_fill_program says whether new is what an execution prepared, and by which program. Being
 * inside execve is not enough: the code of an exploit can run there too, and what it installs are
 * other credentials than the ones the execution prepared.
 */
static __always_inline void sw_fill_program(struct sw_creds_event *e, struct task_struct *task,
					    const struct cred *new)
{
	struct sw_exec_note *note;

	if (!BPF_CORE_READ_BITFIELD_PROBED(task, in_execve))
		return;
	note = bpf_task_storage_get(&sw_exec_notes, task, NULL, 0);
	if (!note) {
		/* There was no memory for the note. Say so, and let user space decide. */
		e->flags |= SW_CREDS_IN_EXECVE | SW_CREDS_PROGRAM_UNKNOWN;
		return;
	}
	if (note->cred != (__u64) new)
		return;
	e->flags |= SW_CREDS_IN_EXECVE;
	e->program = note->program;
}

/*
 * sw_creds runs when the kernel is about to install new credentials on the current task, which
 * is the one path the kernel itself takes to change them: the set*id calls, capset, the execution
 * of a set-user-ID program. The old ones are still in place, so both are read here, at the same
 * instant.
 *
 * Most changes give something up, or change nothing that matters here, and are not sent.
 */
SEC("fentry/commit_creds")
int BPF_PROG(sw_creds, struct cred *new)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_cred before = {};
	struct sw_cred after = {};
	struct sw_creds_event *e;

	sw_fill_cred(&before, BPF_CORE_READ(task, real_cred));
	sw_fill_cred(&after, new);
	if (!sw_gains(&before, &after))
		return 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_CREDS);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_CREDS;
	sw_fill_task(&e->task, task);
	e->before = before;
	e->after = after;
	sw_fill_program(e, task, new);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

#endif /* SHELLWATCH_CREDS_BPF_H */
