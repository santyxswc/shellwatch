/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file path.bpf.h
 * @brief Writes the names that lead to a file.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_PATH_BPF_H
#define SHELLWATCH_PATH_BPF_H

#include "common.h"

/* How many names and mounts are followed at most from a file to the root. */
#define SW_PATH_STEPS (SW_PATH_NAMES + 8)

/*
 * sw_fill_path writes the names that lead to a file up to the root of its mount namespace. The
 * caller must have zeroed p. bpf_d_path would do it, but the kernel allows it in few hooks, and not
 * in the ones that need this.
 *
 * How many names there are is kept in the record and not in a variable. The verifier follows the
 * value of a variable, and would take each one for another way through the loop.
 */
static __noinline int sw_fill_path(struct sw_path *p, const struct file *file)
{
	const void *vfs = BPF_CORE_READ(file, f_path.mnt);
	const struct mount *mnt = vfs - bpf_core_field_offset(struct mount, mnt);
	const struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	const struct dentry *parent;
	const struct mount *up;
	__u32 n;
	int i;

	for (i = 0; i < SW_PATH_STEPS; i++) {
		parent = BPF_CORE_READ(dentry, d_parent);
		if (dentry == parent || dentry == BPF_CORE_READ(mnt, mnt.mnt_root)) {
			up = BPF_CORE_READ(mnt, mnt_parent);
			if (up != mnt) {
				dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
				mnt = up;
				continue;
			}
			/* A file in no directory, such as one of memfd_create, is a root too. */
			if (!p->names)
				bpf_probe_read_kernel_str(p->name[0], SW_PATH_NAME_LEN,
							  BPF_CORE_READ(dentry, d_name.name));
			return 0;
		}
		n = p->names;
		if (n >= SW_PATH_NAMES)
			break;
		bpf_probe_read_kernel_str(p->name[n], SW_PATH_NAME_LEN,
					  BPF_CORE_READ(dentry, d_name.name));
		if (BPF_CORE_READ(dentry, d_name.len) >= SW_PATH_NAME_LEN)
			p->truncated = 1;
		p->names = n + 1;
		dentry = parent;
	}
	p->truncated = 1;
	return 0;
}

#endif /* SHELLWATCH_PATH_BPF_H */
