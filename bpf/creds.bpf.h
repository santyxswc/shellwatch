/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file creds.bpf.h
 * @brief Reports the changes of credentials that give a task more than it had: a user id that
 * becomes root, and capabilities that it was not permitted. Whether the old credentials allowed
 * the change is decided in user space. Reports as well the credentials that nobody installed: the
 * last ones that were are remembered for each task and compared.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_CREDS_BPF_H
#define SHELLWATCH_CREDS_BPF_H

#include "common.h"
#include "path.bpf.h"

/* The set-user-ID bit of a file, from include/uapi/linux/stat.h. */
#define SW_S_ISUID 0004000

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

/*
 * sw_fill_cred writes the ids and the capabilities of a set of credentials. It is a function of
 * its own, as the others here that are not inlined: a BPF program has 512 bytes of stack, and what
 * a function uses is given back when it returns.
 */
static __noinline int sw_fill_cred(struct sw_cred *c, const struct cred *cred)
{
	__builtin_memset(c, 0, sizeof(*c));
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
	return 0;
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

/*
 * sw_privileged reports whether credentials can do on the machine what an ordinary user cannot: the
 * effective or the saved user id is root, or there is a capability that can be used.
 */
static __always_inline bool sw_privileged(const struct sw_cred *c)
{
	return !c->userns_level && (!c->euid || !c->suid || c->cap_permitted);
}

/*
 * sw_hands_on reports whether a program that is executed with these credentials gets privileges
 * from them, and not from its own file. The effective user id goes on, and so do the ambient
 * capabilities. The saved user id and the rest of the capabilities do not. When the real user is
 * root it is root who runs a program.
 */
static __always_inline bool sw_hands_on(const struct sw_cred *c)
{
	return !c->userns_level && c->uid && (!c->euid || c->cap_ambient);
}

/* What is remembered about a task for as long as it lives. */
struct sw_task_note {
	/* The credentials it is known to have, the address of the object they are in, and that of
	 * the ones they took the place of, if they were seen to. */
	__u64 cred;
	__u64 replaced;
	struct sw_cred known;
	/* What the last execution prepared: the address of the credentials, until they are seen
	 * to be installed, and the program they are for, once that is settled. */
	__u64 exec_cred;
	struct sw_program program;
	/* The program whose execution gave the task the privileges it has, if one did. */
	struct sw_program giver;
	__u8 program_known;
	__u8 given;
	__u8 _pad[6];
};

/*
 * SW_EXEC_INSTALLED takes the place of the address of the credentials that an execution prepared
 * once they are installed. No object has it. The memory of that one may be given later to other
 * credentials, which would then pass for the ones of the execution.
 */
#define SW_EXEC_INSTALLED 1

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sw_task_note);
} sw_task_notes SEC(".maps");

/*
 * sw_differ reports whether two sets of credentials say something else. The last word is left out:
 * whether root has an id in the user namespace changes when the map of the namespace is written,
 * which happens after the namespace is made.
 */
static __always_inline bool sw_differ(const struct sw_cred *a, const struct sw_cred *b)
{
	const __u64 *x = (const __u64 *)a;
	const __u64 *y = (const __u64 *)b;
	int i;

	for (i = 0; i < offsetof(struct sw_cred, flags) / sizeof(__u64); i++) {
		if (x[i] != y[i])
			return true;
	}
	return false;
}

/* sw_remember notes down the credentials a task has, or is about to have. */
static __always_inline void sw_remember(struct sw_task_note *note, const struct cred *cred,
					const struct sw_cred *value)
{
	note->cred = (__u64)cred;
	note->replaced = 0;
	note->known = *value;
}

/*
 * sw_clear_creds_event fills a record with zeros. The compiler can write that out only up to 1 KiB,
 * and makes one step of the two if nothing stands between them.
 */
static __always_inline void sw_clear_creds_event(struct sw_creds_event *e)
{
	__builtin_memset(e, 0, offsetof(struct sw_creds_event, path));
	barrier();
	__builtin_memset(&e->path, 0, sizeof(e->path));
}

/*
 * sw_fill_program says that the credentials of a record are the ones an execution prepared, and for
 * which program. note is null when there was no memory for it. Then, or when the kernel skipped
 * the hook that settles the program, the record says that it is not known, and user space decides.
 */
static __always_inline void sw_fill_program(struct sw_creds_event *e, struct sw_task_note *note,
					    struct task_struct *task)
{
	struct file *image = BPF_CORE_READ(task, mm, exe_file);

	e->flags |= SW_CREDS_IN_EXECVE;
	if (!note || !note->program_known) {
		e->flags |= SW_CREDS_PROGRAM_UNKNOWN;
		return;
	}
	e->program = note->program;
	/* The note has no room for the path. It is that of the image, if that is the same file. */
	if (e->task.exe.ino == e->program.file.ino && e->task.exe.dev == e->program.file.dev)
		sw_fill_path(&e->path, image);
}

/*
 * sw_settle_exec notes down whether the credentials that an execution installed give privileges to
 * somebody who did not have them. old is what the task had before.
 *
 * A program that such a process executes in turn is in the same case, as long as the real user is
 * still an ordinary one. sudo and su make root the real user first: from then on it is root who
 * runs programs, and root may run anything.
 */
static __always_inline void sw_settle_exec(struct sw_task_note *note, const struct sw_cred *old,
					   const struct sw_cred *new)
{
	if (!new->uid || !sw_privileged(new)) {
		note->given = 0;
	} else if (sw_gains(old, new)) {
		note->given = 1;
		note->giver = note->program;
	}
	note->exec_cred = SW_EXEC_INSTALLED;
}

/*
 * sw_check compares the credentials a task has with the ones it is known to have, and sends a
 * record when nobody installed the difference.
 *
 * Once installed, credentials are never changed by the kernel: a change is a new object. So other
 * contents in the same object are a write to kernel memory, whatever they say. Another object is
 * reported only if it gives something, because this program can miss an installation: the kernel
 * skips a tracing program that is already running on the same CPU. If what was missed is the
 * installation of what an execution prepared, the object is that one, and the record says so.
 */
static __always_inline void sw_check(struct sw_task_note *note, struct task_struct *task,
				     const struct cred *cred, const struct sw_cred *now)
{
	struct sw_creds_event *e;
	bool in_place = note->cred == (__u64)cred;

	if (!note->cred || !sw_differ(&note->known, now))
		return;
	if (!in_place && !sw_gains(&note->known, now))
		return;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_CREDS);
		return;
	}
	sw_clear_creds_event(e);
	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_CREDS;
	sw_fill_task(&e->task, task);
	e->before = note->known;
	e->after = *now;
	e->flags = SW_CREDS_FOUND;
	if (in_place) {
		e->flags |= SW_CREDS_IN_PLACE;
	} else if (note->exec_cred == (__u64)cred) {
		sw_fill_program(e, note, task);
	}
	bpf_ringbuf_submit(e, 0);
}

/*
 * sw_look checks the credentials of a task that is not changing them, and remembers what it has
 * from now on. A task that was never seen before is taken as it is.
 *
 * A task has two pointers to its credentials: what others may do to it, and what it may do. They
 * are the same but while the kernel acts for it with those of somebody else, and it creates
 * threads in that state, never a process. So for a process the ones it acts with are looked at.
 */
static __noinline int sw_look(struct task_struct *task, bool whole_process)
{
	struct sw_task_note *note;
	const struct cred *cred;
	struct sw_cred now;

	note = bpf_task_storage_get(&sw_task_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!note)
		return 0;
	cred = whole_process ? BPF_CORE_READ(task, cred) : BPF_CORE_READ(task, real_cred);
	sw_fill_cred(&now, cred);
	sw_check(note, task, cred, &now);
	if (note->exec_cred == (__u64)cred)
		sw_settle_exec(note, &note->known, &now);
	sw_remember(note, cred, &now);
	return 0;
}

/*
 * sw_meet notes down the credentials of a task that was running before the hooks were attached,
 * and trusts them. One that a hook has seen already is left alone: it is running, and what is
 * read here may be older than what the hook wrote.
 */
static __always_inline void sw_meet(struct task_struct *task)
{
	struct sw_task_note *note;
	const struct cred *cred;
	struct inode *inode;
	struct sw_cred now;
	__u32 mode;

	note = bpf_task_storage_get(&sw_task_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!note || note->cred)
		return;
	cred = BPF_CORE_READ(task, real_cred);
	sw_fill_cred(&now, cred);
	if (note->cred)
		return;
	sw_remember(note, cred, &now);

	/* Who gave it its privileges is not known, but a set-user-ID program of root says it. */
	inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
	mode = BPF_CORE_READ(inode, i_mode);
	if (!now.uid || !sw_privileged(&now) || !(mode & SW_S_ISUID) ||
	    BPF_CORE_READ(inode, i_uid.val))
		return;
	note->giver.file.ino = BPF_CORE_READ(inode, i_ino);
	note->giver.file.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	note->giver.mode = mode;
	note->given = 1;
}

/* sw_note_program notes down which file an execution is for, and who it is going to run as. */
static __always_inline void sw_note_program(struct sw_task_note *note, const struct cred *cred,
					    const struct file *file)
{
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct inode *dir = BPF_CORE_READ(file, f_path.dentry, d_parent, d_inode);

	note->exec_cred = (__u64)cred;
	note->program.file.ino = BPF_CORE_READ(inode, i_ino);
	note->program.file.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	note->program.owner = BPF_CORE_READ(inode, i_uid.val);
	note->program.group = BPF_CORE_READ(inode, i_gid.val);
	note->program.mode = BPF_CORE_READ(inode, i_mode);
	note->program.runs_as = BPF_CORE_READ(cred, euid.val);
	note->program.dir_owner = BPF_CORE_READ(dir, i_uid.val);
	note->program.dir_group = BPF_CORE_READ(dir, i_gid.val);
	note->program.dir_mode = BPF_CORE_READ(dir, i_mode);
}

/*
 * sw_exec_prepares runs when an execution begins, as soon as it has an object for the credentials
 * it is going to install. It is the same one until then. Which program they are for is settled
 * later, and noted down by the next hook: until then it is a guess, right for all but scripts. This
 * one is here so that both have to be skipped for an execution to go unnoticed.
 */
SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(sw_exec_prepares, struct linux_binprm *bprm)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_task_note *note;

	/* Before what the previous execution prepared is forgotten. */
	sw_look(task, false);

	note = bpf_task_storage_get(&sw_task_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!note)
		return 0;
	sw_note_program(note, BPF_CORE_READ(bprm, cred), BPF_CORE_READ(bprm, file));
	note->program_known = 0;
	return 0;
}

/*
 * sw_exec_creds runs when an execution has settled which file its privileges come from, and has
 * applied the set-user-ID bit of that file to the credentials it prepares. Which file that is, and
 * which user it runs as on the mount it was reached through, is the kernel's own answer.
 */
SEC("fentry/security_bprm_creds_from_file")
int BPF_PROG(sw_exec_creds, struct linux_binprm *bprm, const struct file *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_task_note *note;

	note = bpf_task_storage_get(&sw_task_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!note)
		return 0;
	sw_note_program(note, BPF_CORE_READ(bprm, cred), file);
	note->program_known = 1;
	return 0;
}

/*
 * sw_on_creds runs when the kernel is about to install new credentials on the current task, which
 * is the one path the kernel itself takes to change them: the set*id calls, capset, the execution
 * of any program. The old ones are still in place, so both are read here, at the same instant.
 *
 * Most changes give something up, or change nothing that matters here, and are not sent.
 */
static __always_inline int sw_on_creds(struct cred *new)
{
	struct task_struct *task = bpf_get_current_task_btf();
	const struct cred *old = BPF_CORE_READ(task, real_cred);
	struct sw_cred before;
	struct sw_cred after;
	struct sw_task_note *note;
	struct sw_creds_event *e;

	sw_fill_cred(&before, old);
	sw_fill_cred(&after, new);

	note = bpf_task_storage_get(&sw_task_notes, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (note) {
		/*
		 * The other copy of this hook was here first. Both addresses are compared: that of
		 * the new object alone may be the one of an older one, long gone.
		 */
		if (note->cred == (__u64) new && note->replaced == (__u64)old)
			return 0;
		/* What it had must be what it was given. */
		sw_check(note, task, old, &before);
		sw_remember(note, new, &after);
		note->replaced = (__u64)old;
	}
	if (!sw_gains(&before, &after))
		goto out;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_CREDS);
		goto out;
	}
	sw_clear_creds_event(e);

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_CREDS;
	sw_fill_task(&e->task, task);
	e->before = before;
	e->after = after;
	/*
	 * Being inside execve is not enough: the code of an exploit can run there too, and what it
	 * installs are other credentials than the ones the execution prepared.
	 */
	if (note ? note->exec_cred == (__u64) new : BPF_CORE_READ_BITFIELD_PROBED(task, in_execve))
		sw_fill_program(e, note, task);

	bpf_ringbuf_submit(e, 0);
out:
	if (note && note->exec_cred == (__u64) new)
		sw_settle_exec(note, &before, &after);
	return 0;
}

/* The two copies of the hook. Why there are two is said at sw_fork, in lifecycle.bpf.h. */
SEC("fentry/commit_creds")
int BPF_PROG(sw_creds, struct cred *new)
{
	return sw_on_creds(new);
}

SEC("fentry/commit_creds")
int BPF_PROG(sw_creds_spare, struct cred *new)
{
	return sw_on_creds(new);
}

#endif /* SHELLWATCH_CREDS_BPF_H */
