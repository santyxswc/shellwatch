/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file accounts.bpf.h
 * @brief Reports a change to a file of /etc or of /etc/sudoers.d of the machine: a write, a cut, a
 * file that is given the name, a link. Those two directories hold the files that say who may log
 * in and who may become root. Which files those are, and what a change means, is decided in user
 * space.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_ACCOUNTS_BPF_H
#define SHELLWATCH_ACCOUNTS_BPF_H

#include "code.bpf.h"
#include "common.h"
#include "lifecycle.bpf.h"

/* Bits of the mode of an open file, from include/linux/fs.h. */
#define SW_FMODE_WRITE	 0x2
#define SW_FMODE_CREATED 0x100000

/* How a file was opened, from include/uapi/asm-generic/fcntl.h. */
#define SW_O_ACCMODE 00000003
#define SW_O_WRONLY  00000001

/* MAP_SHARED from include/uapi/linux/mman.h: what is written to the memory goes to the file. */
#define SW_MAP_SHARED 0x01

/* RENAME_EXCHANGE from include/uapi/linux/fs.h: the two names swap their files. */
#define SW_RENAME_EXCHANGE (1 << 1)

/* The names of the two directories, as the words that their first bytes make. */
#define SW_NAME_ETC	   0x0000000000637465ULL /* "etc" and its terminator */
#define SW_NAME_SUDOERS_LO 0x2e7372656f647573ULL /* "sudoers." */
#define SW_NAME_SUDOERS_HI 0x0000000000000064ULL /* "d" and its terminator */

/* How many files of the two directories can be open for writing at once and be followed. */
#define SW_ACCOUNT_OPENS 1024

/*
 * The process whose root directory is that of the machine: the first one. User space may set
 * another before loading, and the tests do, to watch a tree of their own and leave /etc alone.
 */
volatile const __u32 sw_root_pid = 1;

/*
 * The directory that is the root of that process, as the address of its entry in the kernel. The
 * task iterator sets it when the sensor starts. Zero until then, and nothing is reported.
 *
 * A file is told by where it is and not by its number. The tools that change these files write a
 * new file and give it the name, so the number is another one after every change. A path is not
 * built either: the entry of a file leads to that of its directory, and the same entries are
 * reached through any mount of the file system, through /proc/PID/root and from a container that
 * has the directory mounted. A container has an /etc of its own, on a file system of its own, and
 * its entries are others.
 */
volatile __u64 sw_root_dir = 0;

/* How many entries sw_account_opens holds. The hook of every close leaves at once while zero. */
volatile __s64 sw_account_tracked = 0;

/* sw_note_root notes the root directory of the machine, when task is the process that has it. */
static __always_inline void sw_note_root(struct task_struct *task)
{
	if (BPF_CORE_READ(task, tgid) != sw_root_pid || !sw_is_process(task))
		return;
	sw_root_dir = (__u64)BPF_CORE_READ(task, fs, root.dentry);
}

/* sw_named reports whether the name of an entry is the one that the two words spell. */
static __always_inline bool sw_named(const struct dentry *dentry, __u64 lo, __u64 hi)
{
	__u64 word[2] = {};

	bpf_probe_read_kernel_str(word, sizeof(word), BPF_CORE_READ(dentry, d_name.name));
	return word[0] == lo && word[1] == hi;
}

/*
 * sw_account_dir says which of the watched directories an entry is: /etc of the machine,
 * /etc/sudoers.d, or neither. The addresses are compared first, and a name is read only for a
 * directory that is one or two steps below the root.
 */
static __always_inline __u32 sw_account_dir(const struct dentry *dir)
{
	const struct dentry *up, *top;
	__u64 root = sw_root_dir;

	if (!root || (__u64)dir == root)
		return 0;
	up = BPF_CORE_READ(dir, d_parent);
	if ((__u64)up == root)
		return sw_named(dir, SW_NAME_ETC, 0) ? SW_ACCOUNT_DIR_ETC : 0;
	top = BPF_CORE_READ(up, d_parent);
	if ((__u64)top != root)
		return 0;
	if (!sw_named(dir, SW_NAME_SUDOERS_LO, SW_NAME_SUDOERS_HI) || !sw_named(up, SW_NAME_ETC, 0))
		return 0;
	return SW_ACCOUNT_DIR_SUDOERS;
}

/*
 * The time a file was last written has had three names. They are asked for by name when the object
 * is loaded.
 */
struct inode___hidden {
	struct timespec64 __i_mtime;
} __attribute__((preserve_access_index));

struct inode___plain {
	struct timespec64 i_mtime;
} __attribute__((preserve_access_index));

/* sw_written_at returns the time a file was last written, as one number. */
static __always_inline __u64 sw_written_at(const struct inode *inode)
{
	const struct inode___hidden *hidden = (const void *)inode;
	const struct inode___plain *plain = (const void *)inode;
	__u64 sec, nsec;

	if (bpf_core_field_exists(inode->i_mtime_sec)) {
		sec = BPF_CORE_READ(inode, i_mtime_sec);
		nsec = BPF_CORE_READ(inode, i_mtime_nsec);
	} else if (bpf_core_field_exists(hidden->__i_mtime)) {
		sec = BPF_CORE_READ(hidden, __i_mtime.tv_sec);
		nsec = BPF_CORE_READ(hidden, __i_mtime.tv_nsec);
	} else {
		sec = BPF_CORE_READ(plain, i_mtime.tv_sec);
		nsec = BPF_CORE_READ(plain, i_mtime.tv_nsec);
	}
	return sec * 1000000000ULL + nsec;
}

/*
 * A file of the two directories that is open for writing: what is noted down when it is opened, to
 * be compared when it is closed. The tools of the accounts open the files to read and write, lock
 * them and never write to them, so an open says little. A file that was written has another time
 * of last change, or another length.
 */
struct sw_account_open {
	struct sw_task task; /* the process that opened it, then */
	__u64 inode;	     /* the file, as its address: zero while the entry is being filled */
	__u64 written_at;
	__u64 size;
	__u32 dir;
	__u32 flags; /* bits of sw_account_event.flags */
	__u32 told;  /* a write was reported already: nothing is left to say when it is closed */
	__u32 _pad;
	char name[SW_NAME_LEN];
};

/* Keyed by the address of the open file. Not preallocated: an entry is read after it is removed. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, SW_ACCOUNT_OPENS);
	__type(key, __u64);
	__type(value, struct sw_account_open);
} sw_account_opens SEC(".maps");

/* An entry with nothing in it, to make one in the map: a whole one does not fit on the stack. */
static const struct sw_account_open sw_account_blank;

/* What an event says, packed in one argument of sw_account_send. */
#define SW_ACCOUNT_WHAT(how, flags, dir) ((__u64)(how) | (__u64)(flags) << 8 | (__u64)(dir) << 32)

/*
 * sw_account_send sends one event. what is how, the flags and the directory. inode is the file
 * that has the name or is about to, and may be NULL. name and other are strings in kernel memory.
 * task is the process as it was noted down, or NULL for the current one.
 */
static __noinline int sw_account_send(__u64 what, const struct inode *inode, const char *name,
				      const char *other, const struct sw_task *task)
{
	struct sw_account_event *e;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(SW_EVENT_ACCOUNT);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = SW_EVENT_ACCOUNT;
	if (task)
		bpf_probe_read_kernel(&e->task, sizeof(e->task), task);
	else
		sw_fill_task(&e->task, bpf_get_current_task_btf());
	e->how = what & 0xff;
	e->flags = (what >> 8) & 0xffffff;
	e->dir = what >> 32;
	if (inode) {
		e->file.ino = BPF_CORE_READ(inode, i_ino);
		e->file.dev = BPF_CORE_READ(inode, i_sb, s_dev);
		e->owner = BPF_CORE_READ(inode, i_uid.val);
		e->group = BPF_CORE_READ(inode, i_gid.val);
		e->mode = BPF_CORE_READ(inode, i_mode);
		e->nlink = BPF_CORE_READ(inode, i_nlink);
		e->size = BPF_CORE_READ(inode, i_size);
	}
	if (bpf_probe_read_kernel_str(e->name, sizeof(e->name), name) == sizeof(e->name))
		e->flags |= SW_ACCOUNT_NAME_TRUNCATED;
	if (other &&
	    bpf_probe_read_kernel_str(e->other, sizeof(e->other), other) == sizeof(e->other))
		e->flags |= SW_ACCOUNT_OTHER_TRUNCATED;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * sw_account_turn decides which of the two copies of a hook reports an event, when the event has
 * no number of its own to be taken by. The first copy leaves the name of the event in the table,
 * and the second finds it and takes it away, so the same process can do the same again and be
 * reported again. If only one copy ran, the name stays, and the next time the first copy takes it
 * away and the second one reports.
 */
static __always_inline bool sw_account_turn(const void *about, __u32 how)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct sw_seen_key key = {
		.start_ns = BPF_CORE_READ(task, group_leader, start_boottime),
		.number = (__u64)about + how,
		.pid = BPF_CORE_READ(task, tgid),
		.kind = SW_EVENT_ACCOUNT,
	};

	if (sw_take(&key))
		return true;
	bpf_map_delete_elem(&sw_seen, &key);
	return false;
}

/*
 * sw_account_opened looks at a file that is being opened for writing. Most are not in the two
 * directories, and are left after two or three addresses are compared.
 *
 * The file is noted down, to be looked at again when it is closed. The map says which of the two
 * copies of the hook does it: the one that makes the entry. An entry that is there for another
 * file is one whose close was missed, and is used again.
 *
 * Two kinds of open are reported at once. One that made the file: there is a new file under that
 * name. And one that is only to write: nothing reads through it, so it is not the open of a tool
 * that locks the file and reads it, and waiting for the close would let a process hold the file
 * open and never be reported.
 */
static __noinline int sw_account_opened(struct file *file)
{
	const struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	__u32 dir = sw_account_dir(BPF_CORE_READ(dentry, d_parent));
	const struct inode *inode;
	struct sw_account_open *open;
	__u64 key = (__u64)file;
	__u32 flags = 0;
	long err;

	if (!dir)
		return 0;
	inode = BPF_CORE_READ(file, f_inode);
	if ((BPF_CORE_READ(inode, i_mode) & SW_S_IFMT) != SW_S_IFREG)
		return 0;
	/*
	 * Before Linux 6.5 an overlay opens the file below it with the path of the file above, so
	 * the same open comes here twice. The second one is known by its inode, which is not the
	 * one of the name, and is left: the first was already noted down.
	 */
	if (inode != BPF_CORE_READ(dentry, d_inode))
		return 0;

	err = bpf_map_update_elem(&sw_account_opens, &key, &sw_account_blank, BPF_NOEXIST);
	open = bpf_map_lookup_elem(&sw_account_opens, &key);
	if (!open) {
		sw_count_lost(SW_EVENT_ACCOUNT);
		return 0;
	}
	if (!err)
		__sync_fetch_and_add(&sw_account_tracked, 1);
	else if (open->inode == (__u64)inode)
		return 0;
	else
		__builtin_memset(open, 0, sizeof(*open));

	if (BPF_CORE_READ(file, f_mode) & SW_FMODE_CREATED)
		flags |= SW_ACCOUNT_CREATED;
	if ((BPF_CORE_READ(file, f_flags) & SW_O_ACCMODE) == SW_O_WRONLY)
		flags |= SW_ACCOUNT_WRITE_ONLY;
	sw_fill_task(&open->task, bpf_get_current_task_btf());
	open->written_at = sw_written_at(inode);
	open->size = BPF_CORE_READ(inode, i_size);
	open->dir = dir;
	open->flags = flags;
	open->told = flags & SW_ACCOUNT_WRITE_ONLY;
	bpf_probe_read_kernel_str(open->name, sizeof(open->name),
				  BPF_CORE_READ(dentry, d_name.name));
	open->inode = (__u64)inode;

	if (flags)
		sw_account_send(SW_ACCOUNT_WHAT(SW_ACCOUNT_OPENED, flags, dir), inode, open->name,
				NULL, &open->task);
	return 0;
}

/*
 * A file is opened. Every open of the machine goes through here, so the first question is the
 * cheapest one: an open that cannot write is left at once. The two copies are the same, and why
 * there are two is said in lifecycle.bpf.h.
 *
 * The function is the one where the security modules of the kernel are asked about the open, after
 * the owner and the mode of the file allowed it. The programs run when it returns, and an open
 * that a security module refused is left. The same holds for the mapping, the rename, the link and
 * the symbolic link below.
 */
SEC("fexit/security_file_open")
int BPF_PROG(sw_account_open, struct file *file, int ret)
{
	if (ret || !(file->f_mode & SW_FMODE_WRITE))
		return 0;
	return sw_account_opened(file);
}

SEC("fexit/security_file_open")
int BPF_PROG(sw_account_open_spare, struct file *file, int ret)
{
	if (ret || !(file->f_mode & SW_FMODE_WRITE))
		return 0;
	return sw_account_opened(file);
}

/*
 * sw_account_closed looks again at a file that was noted down, when the last reference to its open
 * goes away. Whichever copy of the hook removes the entry does it.
 *
 * An open that was only to write was told as a write already, and so was a file that was mapped.
 * Of the others, one that changed the file is told now: the time of its last change, or its
 * length, is another. The process is the one that opened the file, as it was then. It may have
 * ended, and the file may have been written by another one that was handed the descriptor.
 */
static __noinline int sw_account_closed(struct file *file)
{
	const struct inode *inode = BPF_CORE_READ(file, f_inode);
	struct sw_account_open *open;
	__u64 key = (__u64)file;
	__u32 flags;

	open = bpf_map_lookup_elem(&sw_account_opens, &key);
	if (!open)
		return 0;
	if (bpf_map_delete_elem(&sw_account_opens, &key))
		return 0;
	__sync_fetch_and_add(&sw_account_tracked, -1);

	flags = open->flags;
	if (open->inode != (__u64)inode || open->told)
		return 0;
	if (sw_written_at(inode) == open->written_at && BPF_CORE_READ(inode, i_size) == open->size)
		return 0;
	return sw_account_send(SW_ACCOUNT_WHAT(SW_ACCOUNT_WRITTEN, flags, open->dir), inode,
			       open->name, NULL, &open->task);
}

/*
 * An open file is let go of for good. The function is the one that drops its locks, which the
 * kernel calls for every file while the file is still whole. Every close of the machine goes
 * through here, and is left at once while no file of the two directories is open for writing.
 */
SEC("fentry/locks_remove_file")
int BPF_PROG(sw_account_close, struct file *file)
{
	if (!sw_account_tracked)
		return 0;
	return sw_account_closed(file);
}

SEC("fentry/locks_remove_file")
int BPF_PROG(sw_account_close_spare, struct file *file)
{
	if (!sw_account_tracked)
		return 0;
	return sw_account_closed(file);
}

/*
 * sw_account_mapped looks at a file that is mapped so that what is written to the memory goes to
 * the file. Such a write is no system call, and some file systems do not note the time of it. If
 * the file is one that was noted down, the mapping is reported as a write, once, and nothing more
 * is said when the file is closed. The process is the one that maps.
 */
static __noinline int sw_account_mapped(struct file *file)
{
	struct sw_account_open *open;
	__u64 key = (__u64)file;

	open = bpf_map_lookup_elem(&sw_account_opens, &key);
	if (!open || open->inode != (__u64)BPF_CORE_READ(file, f_inode))
		return 0;
	if (__sync_lock_test_and_set(&open->told, 1))
		return 0;
	return sw_account_send(
		SW_ACCOUNT_WHAT(SW_ACCOUNT_WRITTEN, open->flags | SW_ACCOUNT_MAPPED, open->dir),
		(const struct inode *)open->inode, open->name, NULL, NULL);
}

/*
 * A file is mapped. Left at once while no file of the two directories is open for writing, and for
 * a mapping that is private to the process.
 */
SEC("fexit/security_mmap_file")
int BPF_PROG(sw_account_map, struct file *file, unsigned long prot, unsigned long flags, int ret)
{
	if (ret || !sw_account_tracked || !file || !(flags & SW_MAP_SHARED))
		return 0;
	return sw_account_mapped(file);
}

SEC("fexit/security_mmap_file")
int BPF_PROG(sw_account_map_spare, struct file *file, unsigned long prot, unsigned long flags,
	     int ret)
{
	if (ret || !sw_account_tracked || !file || !(flags & SW_MAP_SHARED))
		return 0;
	return sw_account_mapped(file);
}

/*
 * sw_account_named reports that a file is given a name in one of the two directories: the name of
 * to, and the file of from. how says whether it is a rename or a link.
 */
static __always_inline void sw_account_named(const struct dentry *from, const struct dentry *to,
					     __u32 how)
{
	const struct dentry *dir = BPF_CORE_READ(to, d_parent);
	__u32 flags = BPF_CORE_READ(from, d_parent) == dir ? SW_ACCOUNT_OTHER_HERE : 0;
	__u32 where = sw_account_dir(dir);

	if (!where || !sw_account_turn(to, how))
		return;
	sw_account_send(SW_ACCOUNT_WHAT(how, flags, where), BPF_CORE_READ(from, d_inode),
			(const char *)BPF_CORE_READ(to, d_name.name),
			(const char *)BPF_CORE_READ(from, d_name.name), NULL);
}

/*
 * sw_on_rename looks at a file that is given another name. This is how the tools of the accounts
 * change a file: they write a new one next to it and give it the name. With RENAME_EXCHANGE the
 * two names swap their files, and each is looked at.
 *
 * The kernel has checked that the process may do it, and its security modules have agreed. A
 * rename that the file system then fails is reported all the same.
 */
static __always_inline int sw_on_rename(const struct dentry *from, const struct dentry *to,
					unsigned int flags)
{
	sw_account_named(from, to, SW_ACCOUNT_RENAMED);
	if (flags & SW_RENAME_EXCHANGE)
		sw_account_named(to, from, SW_ACCOUNT_RENAMED);
	return 0;
}

SEC("fexit/security_inode_rename")
int BPF_PROG(sw_account_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, unsigned int flags, int ret)
{
	if (ret)
		return 0;
	return sw_on_rename(old_dentry, new_dentry, flags);
}

SEC("fexit/security_inode_rename")
int BPF_PROG(sw_account_rename_spare, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, unsigned int flags, int ret)
{
	if (ret)
		return 0;
	return sw_on_rename(old_dentry, new_dentry, flags);
}

/*
 * sw_on_link looks at a file that is given one more name. A name in one of the two directories is
 * reported as for a rename. A file of those directories that gets a name somewhere else is
 * reported too: it can be written under that name from then on, and nothing here would see it.
 */
static __always_inline int sw_on_link(const struct dentry *from, const struct dentry *to)
{
	const struct dentry *dir = BPF_CORE_READ(from, d_parent);
	__u32 where;

	if (sw_account_dir(BPF_CORE_READ(to, d_parent))) {
		sw_account_named(from, to, SW_ACCOUNT_LINKED);
		return 0;
	}
	where = sw_account_dir(dir);
	if (!where || !sw_account_turn(from, SW_ACCOUNT_LINKED_OUT))
		return 0;
	return sw_account_send(SW_ACCOUNT_WHAT(SW_ACCOUNT_LINKED_OUT, 0, where),
			       BPF_CORE_READ(from, d_inode),
			       (const char *)BPF_CORE_READ(from, d_name.name),
			       (const char *)BPF_CORE_READ(to, d_name.name), NULL);
}

SEC("fexit/security_inode_link")
int BPF_PROG(sw_account_link, struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry, int ret)
{
	if (ret)
		return 0;
	return sw_on_link(old_dentry, new_dentry);
}

SEC("fexit/security_inode_link")
int BPF_PROG(sw_account_link_spare, struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry, int ret)
{
	if (ret)
		return 0;
	return sw_on_link(old_dentry, new_dentry);
}

/*
 * sw_on_symlink looks at a symbolic link that is made. One in the two directories is reported,
 * with where it leads: whoever reads that name from then on reads another file.
 */
static __always_inline int sw_on_symlink(const struct dentry *dentry, const char *target)
{
	__u32 where = sw_account_dir(BPF_CORE_READ(dentry, d_parent));

	if (!where || !sw_account_turn(dentry, SW_ACCOUNT_SYMLINKED))
		return 0;
	return sw_account_send(SW_ACCOUNT_WHAT(SW_ACCOUNT_SYMLINKED, 0, where), NULL,
			       (const char *)BPF_CORE_READ(dentry, d_name.name), target, NULL);
}

SEC("fexit/security_inode_symlink")
int BPF_PROG(sw_account_symlink, struct inode *dir, struct dentry *dentry, const char *old_name,
	     int ret)
{
	if (ret)
		return 0;
	return sw_on_symlink(dentry, old_name);
}

SEC("fexit/security_inode_symlink")
int BPF_PROG(sw_account_symlink_spare, struct inode *dir, struct dentry *dentry,
	     const char *old_name, int ret)
{
	if (ret)
		return 0;
	return sw_on_symlink(dentry, old_name);
}

/*
 * sw_on_truncate looks at a file that was cut to a length by its path, which needs no open. It
 * runs when the function returns, and only one that did it is reported: the function is entered
 * before the kernel checks that the process may write to the file. A file that is cut through a
 * descriptor was opened for writing, and is seen when it is closed.
 */
static __always_inline int sw_on_truncate(const struct path *path, int ret)
{
	const struct dentry *dentry;
	const struct inode *inode;
	__u32 where;

	if (ret)
		return 0;
	dentry = BPF_CORE_READ(path, dentry);
	where = sw_account_dir(BPF_CORE_READ(dentry, d_parent));
	if (!where || !sw_account_turn(dentry, SW_ACCOUNT_CUT))
		return 0;
	inode = BPF_CORE_READ(dentry, d_inode);
	return sw_account_send(SW_ACCOUNT_WHAT(SW_ACCOUNT_CUT, 0, where), inode,
			       (const char *)BPF_CORE_READ(dentry, d_name.name), NULL, NULL);
}

SEC("fexit/vfs_truncate")
int BPF_PROG(sw_account_truncate, const struct path *path, loff_t length, int ret)
{
	return sw_on_truncate(path, ret);
}

SEC("fexit/vfs_truncate")
int BPF_PROG(sw_account_truncate_spare, const struct path *path, loff_t length, int ret)
{
	return sw_on_truncate(path, ret);
}

#endif /* SHELLWATCH_ACCOUNTS_BPF_H */
