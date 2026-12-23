/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * @file kernel.h
 * @brief Kernel types and libbpf helpers, included from here so every other header is
 * self-contained.
 * @author Santiago Caicedo
 */
#ifndef SHELLWATCH_KERNEL_H
#define SHELLWATCH_KERNEL_H

/*
 * vmlinux.h is generated from kernel BTF and is pinned in bpf/vmlinux. The dump contains a few
 * forward declarations inside structs that clang flags; they are harmless and not ours to fix.
 */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#endif /* SHELLWATCH_KERNEL_H */
