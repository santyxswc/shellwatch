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

/* Make the record types reach the BTF of the object so bpf2go can generate their Go twins. */
const struct sw_exec_event *sw_unused_exec_event __attribute__((unused));
const enum sw_event_kind sw_unused_event_kind __attribute__((unused));

/* The helpers used here are GPL-only, so the kernel has to see a GPL-compatible licence. */
char LICENSE[] SEC("license") = "Dual BSD/GPL";
