/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file holders.bpf.h
 * @brief File iterator that answers who holds a file. A shell that is driven through a pipe or a
 * pseudo-terminal shows nothing of the network on its own descriptors: the connection belongs to
 * whoever holds the other end, and the kernel is the only one that knows who that is.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_HOLDERS_BPF_H
#define SHELLWATCH_HOLDERS_BPF_H

#include "common.h"

/* How many files, and how many processes, one question can name. */
#define SW_WANTED_MAX 1024

/*
 * The master side of a pseudo-terminal is an open /dev/ptmx, and nothing else is: character device
 * 5, 2, in the encoding the kernel uses for a device number. The kind of driver behind a terminal
 * would say the same, but its numbers changed between the kernels this runs on.
 */
#define SW_PTMX_RDEV ((5U << 20) | 2)

/*
 * The question. User space fills these two maps and then reads the iterator; a file is reported
 * when it is one of the wanted files, when the file at its other end is, or when its process is
 * wanted and the file is something data travels through to somewhere else.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, SW_WANTED_MAX);
	__type(key, struct sw_file_id);
	__type(value, __u8);
} sw_wanted_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, SW_WANTED_MAX);
	__type(key, __u32); /* thread group id in the initial pid namespace */
	__type(value, __u8);
} sw_wanted_procs SEC(".maps");

/*
 * sw_fill_peer identifies the file at the other end of file, when the kernel keeps the two tied.
 * mode is the type of inode, already masked. The caller must have zeroed peer, which stays zero
 * when there is no other end to name.
 */
static __always_inline void sw_fill_peer(struct sw_file_id *peer, struct file *file,
					 struct inode *inode, __u32 mode)
{
	struct inode *other = NULL;

	if (mode == SW_S_IFSOCK) {
		struct socket *sock;
		struct unix_sock *u;

		if (BPF_CORE_READ(inode, i_sb, s_magic) != SW_SOCKFS_MAGIC)
			return;
		sock = BPF_CORE_READ(file, private_data);
		if (!sock || BPF_CORE_READ(sock, file) != file)
			return;
		u = (struct unix_sock *)BPF_CORE_READ(sock, sk);
		if (!u || BPF_CORE_READ(u, sk.__sk_common.skc_family) != SW_AF_UNIX)
			return;
		/* A peer that was closed has no file any more, and the chain ends in zero. */
		other = BPF_CORE_READ(u, peer, sk_socket, file, f_inode);
	} else if (mode == SW_S_IFCHR && BPF_CORE_READ(inode, i_rdev) == SW_PTMX_RDEV) {
		struct tty_file_private *priv = BPF_CORE_READ(file, private_data);
		struct dentry *slave;

		/*
		 * Each side of the pair points at the other, and the terminal side keeps the entry
		 * devpts made for it: /dev/pts/N, the file a program opens to get that side. A link
		 * that is missing ends the chain in zero.
		 */
		slave = BPF_CORE_READ(priv, tty, link, driver_data);
		other = BPF_CORE_READ(slave, d_inode);
	}
	if (!other)
		return;
	peer->ino = BPF_CORE_READ(other, i_ino);
	peer->dev = BPF_CORE_READ(other, i_sb, s_dev);
}

/*
 * sw_holders is called once per open file of every process when user space reads the iterator.
 * Threads that share the table of their process are visited once.
 *
 * Most files are of no interest, so the cheap questions come first: a file that is not wanted is
 * dismissed after reading its identity, and only what is reported is described in full.
 */
SEC("iter/task_file")
int sw_holders(struct bpf_iter__task_file *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	struct sw_file_id id = {};
	struct sw_holding rec;
	bool wanted, of_wanted_proc;
	struct inode *inode;
	__u32 mode, tgid;

	/* The iterator calls once more with nothing when it is done. */
	if (!task || !file)
		return 0;
	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;

	__builtin_memset(&rec, 0, sizeof(rec));
	id.ino = BPF_CORE_READ(inode, i_ino);
	id.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	mode = BPF_CORE_READ(inode, i_mode) & SW_S_IFMT;

	wanted = bpf_map_lookup_elem(&sw_wanted_files, &id) != NULL;

	/* Only a socket and a character device can have another end to look for. */
	if (mode == SW_S_IFSOCK || mode == SW_S_IFCHR) {
		sw_fill_peer(&rec.peer, file, inode, mode);
		if (!wanted && rec.peer.ino)
			wanted = bpf_map_lookup_elem(&sw_wanted_files, &rec.peer) != NULL;
	}

	tgid = BPF_CORE_READ(task, tgid);
	of_wanted_proc = bpf_map_lookup_elem(&sw_wanted_procs, &tgid) != NULL;
	if (!wanted && !of_wanted_proc)
		return 0;

	sw_fill_fd(&rec.file, file);
	/*
	 * Of a wanted process, what matters is what data can travel through to somewhere else: its
	 * pipes, and its sockets of the internet families. The rest of its files would be noise.
	 */
	if (!wanted && mode != SW_S_IFIFO && rec.file.sock.family != SW_AF_INET &&
	    rec.file.sock.family != SW_AF_INET6)
		return 0;

	sw_fill_proc_key(&rec.proc, task);
	rec.fd = ctx->fd;
	bpf_seq_write(seq, &rec, sizeof(rec));
	return 0;
}

#endif /* SHELLWATCH_HOLDERS_BPF_H */
