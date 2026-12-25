/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file common.h
 * @brief Maps and helpers shared by every kernel program: the event ring, the per-kind loss
 * counters and the readers of process identity and process facts.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_COMMON_H
#define SHELLWATCH_COMMON_H

#include "kernel.h"

#include "events.h"

/* PF_KTHREAD from linux/sched.h. Macros are not part of BTF, so it is repeated here. */
#define SW_PF_KTHREAD 0x00200000

/* File type bits of an inode mode, from include/uapi/linux/stat.h. */
#define SW_S_IFMT   0170000
#define SW_S_IFSOCK 0140000
#define SW_S_IFCHR  0020000
#define SW_S_IFIFO  0010000

/* Magic number of sockfs, the filesystem every socket lives in (include/uapi/linux/magic.h). */
#define SW_SOCKFS_MAGIC 0x534F434B

/* Magic number of overlayfs, which shows the layers of a container as one (the same header). */
#define SW_OVERLAYFS_MAGIC 0x794C7630

/* Address families, from include/linux/socket.h. */
#define SW_AF_UNIX  1
#define SW_AF_INET  2
#define SW_AF_INET6 10

/*
 * Ring shared by all CPUs. Unlike a perf buffer it keeps one global order of records, which the
 * user-space correlation relies on. User space may resize it before loading.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} sw_events SEC(".maps");

/*
 * Records that were not sent, by kind: the ring was full, or the kernel skipped the hook. A sensor
 * has to know when it is blind.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SW_EVENT_KIND_MAX);
	__type(key, __u32);
	__type(value, __u64);
} sw_lost SEC(".maps");

/* sw_count_lost notes one record of the given kind that was not sent. */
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

/*
 * sw_fill_sock describes the socket behind file. The caller has checked that the inode is a socket
 * of sockfs, where private_data is the socket; comparing its back pointer makes sure of it before
 * anything is read through it.
 */
static __always_inline void sw_fill_sock(struct sw_sock *s, struct file *file)
{
	struct socket *sock = BPF_CORE_READ(file, private_data);
	struct sock *sk;

	if (!sock || BPF_CORE_READ(sock, file) != file)
		return;
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return;

	s->family = BPF_CORE_READ(sk, __sk_common.skc_family);
	s->type = BPF_CORE_READ(sk, sk_type);
	s->state = BPF_CORE_READ(sk, __sk_common.skc_state);

	if (s->family == SW_AF_INET) {
		bpf_core_read(&s->laddr, 4, &sk->__sk_common.skc_rcv_saddr);
		bpf_core_read(&s->raddr, 4, &sk->__sk_common.skc_daddr);
	} else if (s->family == SW_AF_INET6) {
		bpf_core_read(&s->laddr, SW_ADDR_LEN, &sk->__sk_common.skc_v6_rcv_saddr);
		bpf_core_read(&s->raddr, SW_ADDR_LEN, &sk->__sk_common.skc_v6_daddr);
	} else {
		return;
	}
	s->protocol = BPF_CORE_READ(sk, sk_protocol);
	s->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	s->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
}

/* sw_fill_fd describes what an open file is. The caller must have zeroed d. */
static __always_inline void sw_fill_fd(struct sw_fd *d, struct file *file)
{
	struct inode *inode;
	struct super_block *sb;

	if (!file)
		return;
	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return;
	sb = BPF_CORE_READ(inode, i_sb);

	d->file.ino = BPF_CORE_READ(inode, i_ino);
	d->file.dev = BPF_CORE_READ(sb, s_dev);
	d->mode = BPF_CORE_READ(inode, i_mode);
	d->rdev = BPF_CORE_READ(inode, i_rdev);
	d->fs_magic = BPF_CORE_READ(sb, s_magic);
	d->flags = BPF_CORE_READ(file, f_flags);

	if ((d->mode & SW_S_IFMT) == SW_S_IFSOCK && d->fs_magic == SW_SOCKFS_MAGIC)
		sw_fill_sock(&d->sock, file);
}

/*
 * sw_fill_stdio describes descriptors 0, 1 and 2 of a task. They are read from the table of open
 * files itself, so it does not matter how they got there: dup2, dup3, fcntl, inherited, or passed
 * over a socket. The caller must have zeroed out.
 */
static __always_inline void sw_fill_stdio(struct sw_fd *out, struct task_struct *task)
{
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	struct file *files[SW_STDIO_FDS] = {};
	struct file **table;

	/* A task on its way out has already let go of its files. */
	if (!fdt)
		return;
	/* The smallest table the kernel makes has room for a machine word of descriptors. */
	if (BPF_CORE_READ(fdt, max_fds) < SW_STDIO_FDS)
		return;
	table = BPF_CORE_READ(fdt, fd);
	if (bpf_probe_read_kernel(&files, sizeof(files), table))
		return;

	sw_fill_fd(&out[0], files[0]);
	sw_fill_fd(&out[1], files[1]);
	sw_fill_fd(&out[2], files[2]);
}

/*
 * Where overlayfs keeps the files behind one of its inodes. It is a module on most distributions,
 * and its structures are then not in the type information of the kernel but in that of the module,
 * so user space looks them up there and sets these before loading. They stay at zero where there is
 * no overlayfs, and then no layer is reported.
 *
 * The first three count from the inode. A kernel has either sw_ovl_lower or sw_ovl_entry: until 6.4
 * the inode held the lower file itself, and it has pointed to a list of them since.
 */
volatile const __u32 sw_ovl_upper = 0; /* the file of the upper layer: a pointer to its dentry */
volatile const __u32 sw_ovl_lower = 0; /* that of the first lower layer: the same */
volatile const __u32 sw_ovl_entry = 0; /* a pointer to the list of lower files */
volatile const __u32 sw_ovl_count = 0; /* in that list, how many there are */
volatile const __u32 sw_ovl_first = 0; /* in that list, the dentry of the first one */

/*
 * sw_fill_layer identifies the file that an inode of an overlay shows. Every container of an image
 * has an overlay of its own, and the same program is another file in each. What is below is one
 * file for all of them, until somebody writes to it: the overlay then makes a copy in the upper
 * layer of that container, and the copy is what is reported. The caller must have zeroed id.
 */
static __always_inline void sw_fill_layer(struct sw_file_id *id, struct inode *inode)
{
	struct dentry *dentry = NULL;
	struct inode *real;

	if (!sw_ovl_upper || BPF_CORE_READ(inode, i_sb, s_magic) != SW_OVERLAYFS_MAGIC)
		return;
	if (bpf_probe_read_kernel(&dentry, sizeof(dentry), (void *)inode + sw_ovl_upper))
		return;
	if (!dentry && sw_ovl_entry) {
		void *entry = NULL;
		__u32 count = 0;

		if (bpf_probe_read_kernel(&entry, sizeof(entry), (void *)inode + sw_ovl_entry) ||
		    !entry)
			return;
		if (bpf_probe_read_kernel(&count, sizeof(count), entry + sw_ovl_count) || !count)
			return;
		if (bpf_probe_read_kernel(&dentry, sizeof(dentry), entry + sw_ovl_first))
			return;
	} else if (!dentry && sw_ovl_lower) {
		if (bpf_probe_read_kernel(&dentry, sizeof(dentry), (void *)inode + sw_ovl_lower))
			return;
	}
	if (!dentry)
		return;
	real = BPF_CORE_READ(dentry, d_inode);
	if (!real)
		return;
	id->ino = BPF_CORE_READ(real, i_ino);
	id->dev = BPF_CORE_READ(real, i_sb, s_dev);
}

/*
 * sw_fill_task writes what is reported about the process task belongs to. The caller must have
 * zeroed t.
 *
 * Every field is read with a probe read instead of a direct dereference. Direct access is faster,
 * but what the verifier allows for pointers reached through RCU changed between kernel versions;
 * this form is accepted unchanged from 5.15 on.
 */
static __always_inline void sw_fill_task(struct sw_task *t, struct task_struct *task)
{
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);
	const struct cred *cred = BPF_CORE_READ(task, real_cred);
	struct inode *exe = BPF_CORE_READ(task, mm, exe_file, f_inode);

	sw_fill_proc_key(&t->proc, task);
	sw_fill_proc_key(&t->parent, parent);

	/*
	 * A kernel thread has no address space, hence no image. For a script the image is its
	 * interpreter, the file whose code runs.
	 */
	if (exe) {
		t->exe.ino = BPF_CORE_READ(exe, i_ino);
		t->exe.dev = BPF_CORE_READ(exe, i_sb, s_dev);
		t->exe_owner = BPF_CORE_READ(exe, i_uid.val);
		t->exe_mode = BPF_CORE_READ(exe, i_mode);
		t->exe_size = BPF_CORE_READ(exe, i_size);
		sw_fill_layer(&t->layer, exe);
	}

	t->cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
	t->uid = BPF_CORE_READ(cred, uid.val);
	t->euid = BPF_CORE_READ(cred, euid.val);
	t->mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
	t->pid_ns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);

	if (BPF_CORE_READ(task, flags) & SW_PF_KTHREAD)
		t->flags |= SW_TASK_KTHREAD;

	BPF_CORE_READ_STR_INTO(&t->comm, task, comm);
	sw_fill_stdio(t->stdio, task);
}

/*
 * sw_is_helper reports whether a task is one that the kernel created to run a program by itself,
 * such as modprobe, and that program is the one it was created for. It runs as root, in the
 * namespaces of the first process, and which program it is comes from a string in kernel memory.
 *
 * Its parent is a thread of the kernel: the one that waits for the program to end, or else
 * kthreadd. The first process of the machine has a parent of that kind too, the task that the
 * kernel booted with, whose process id is 0.
 *
 * What the program executes later in the same process is its own choice. executed is how many
 * programs the process has executed by now: none when it asks for this one, and one when it has it.
 * No thread of the kernel executes any, so its children start from zero.
 */
static __always_inline bool sw_is_helper(struct task_struct *task, __u64 executed)
{
	struct task_struct *parent = BPF_CORE_READ(task, real_parent);

	return (BPF_CORE_READ(parent, flags) & SW_PF_KTHREAD) && BPF_CORE_READ(parent, tgid) &&
	       BPF_CORE_READ(task, self_exec_id) == executed;
}

/* sw_is_process reports whether task is the leader of its thread group, that is, a process. */
static __always_inline bool sw_is_process(struct task_struct *task)
{
	return BPF_CORE_READ(task, pid) == BPF_CORE_READ(task, tgid);
}

#endif /* SHELLWATCH_COMMON_H */
