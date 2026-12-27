// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/*
 * @file shellwatch.bpf.c
 * @brief Single translation unit of the kernel side. Every hook lives in its own header and is
 * compiled into one object, so all programs share the same maps without pinning.
 * @author Santiago Caicedo
 */
#include "kernel.h"

#include "events.h"

#include "common.h"

#include "lifecycle.bpf.h"

#include "cgroup.bpf.h"

#include "creds.bpf.h"
#include "code.bpf.h"

#include "accounts.bpf.h"

#include "snapshot.bpf.h"
#include "holders.bpf.h"

#include "block.bpf.h"

#include "kernelcode.bpf.h"

/* Make the record types reach the BTF of the object so bpf2go can generate their Go twins. */
const struct sw_proc_key *sw_unused_proc_key __attribute__((unused));
const struct sw_file_id *sw_unused_file_id __attribute__((unused));
const struct sw_task *sw_unused_task __attribute__((unused));
const struct sw_event_hdr *sw_unused_event_hdr __attribute__((unused));
const struct sw_exec_event *sw_unused_exec_event __attribute__((unused));
const struct sw_fork_event *sw_unused_fork_event __attribute__((unused));
const struct sw_exit_event *sw_unused_exit_event __attribute__((unused));
const struct sw_cgroup_event *sw_unused_cgroup_event __attribute__((unused));
const struct sw_cred *sw_unused_cred __attribute__((unused));
const struct sw_program *sw_unused_program __attribute__((unused));
const struct sw_creds_event *sw_unused_creds_event __attribute__((unused));
const struct sw_code_event *sw_unused_code_event __attribute__((unused));
const struct sw_refused_event *sw_unused_refused_event __attribute__((unused));
const struct sw_module_event *sw_unused_module_event __attribute__((unused));
const struct sw_bpf_event *sw_unused_bpf_event __attribute__((unused));
const struct sw_account_event *sw_unused_account_event __attribute__((unused));
const struct sw_path *sw_unused_path __attribute__((unused));
const struct sw_snapshot_record *sw_unused_snapshot_record __attribute__((unused));
const struct sw_holding *sw_unused_holding __attribute__((unused));
const enum sw_event_kind sw_unused_event_kind __attribute__((unused));

/* The helpers used here are GPL-only, so the kernel has to see a GPL-compatible licence. */
char LICENSE[] SEC("license") = "Dual BSD/GPL";
