/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file cgroup.bpf.h
 * @brief Follows the control groups of the unified hierarchy as they are created and removed, so
 * that user space can turn the group id of a process into a path without asking the filesystem
 * after the fact.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_CGROUP_BPF_H
#define SHELLWATCH_CGROUP_BPF_H

#include "common.h"

/*
 * sw_report_cgroup sends one record about cgrp. path is the string the tracepoint was given: the
 * path of the group from the root of its hierarchy.
 */
static __always_inline int sw_report_cgroup(struct cgroup *cgrp, const char *path, __u32 kind)
{
	struct sw_cgroup_event *e;
	long n;

	/* sw_task.cgroup_id refers to the unified hierarchy, which is hierarchy 0. Skip the rest.
	 */
	if (BPF_CORE_READ(cgrp, root, hierarchy_id) != 0)
		return 0;

	e = bpf_ringbuf_reserve(&sw_events, sizeof(*e), 0);
	if (!e) {
		sw_count_lost(kind);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));

	e->hdr.ts_ns = bpf_ktime_get_boot_ns();
	e->hdr.kind = kind;
	e->id = BPF_CORE_READ(cgrp, kn, id);

	if (kind == SW_EVENT_CGROUP_MKDIR) {
		n = bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);
		if (n == sizeof(e->path))
			e->flags |= SW_CGROUP_PATH_TRUNCATED;
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* sw_cgroup_mkdir reports a new control group, before any process can be moved into it. */
SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(sw_cgroup_mkdir, struct cgroup *cgrp, const char *path)
{
	return sw_report_cgroup(cgrp, path, SW_EVENT_CGROUP_MKDIR);
}

/* sw_cgroup_rmdir reports a control group that was removed. Its id is never used again. */
SEC("tp_btf/cgroup_rmdir")
int BPF_PROG(sw_cgroup_rmdir, struct cgroup *cgrp, const char *path)
{
	return sw_report_cgroup(cgrp, path, SW_EVENT_CGROUP_RMDIR);
}

#endif /* SHELLWATCH_CGROUP_BPF_H */
