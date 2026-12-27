/*
 * @file gen.go
 * @brief Build recipe of the kernel objects: compiles bpf/shellwatch.bpf.c and generates its Go bindings.
 * @author Santiago Caicedo
 */

package ebpfsource

// The generated objects and bindings are committed, so building shellwatch needs
// no C compiler. Regenerate with `make generate`, which runs this inside the
// pinned builder image; CI fails if the committed files differ from its output.
//
// There is one object for each architecture the sensor runs on. The sources are
// the same; what differs is the header with the types of the kernel, which is
// taken from a kernel of that architecture, and the architecture that the
// headers of libbpf are told. The two lines must stay equal in everything else.
//
//go:generate go tool bpf2go -tags linux -target amd64 -cc clang -strip llvm-strip -cflags "-O2 -g -Wall -Werror -mcpu=v3" -type sw_proc_key -type sw_file_id -type sw_sock -type sw_fd -type sw_task -type sw_event_hdr -type sw_exec_event -type sw_fork_event -type sw_exit_event -type sw_cgroup_event -type sw_cred -type sw_program -type sw_creds_event -type sw_code_event -type sw_refused_event -type sw_module_event -type sw_bpf_event -type sw_account_event -type sw_path -type sw_snapshot_record -type sw_holding shellwatch ../../../bpf/shellwatch.bpf.c -- -I../../../bpf/include -I../../../bpf/vmlinux/x86
//go:generate go tool bpf2go -tags linux -target arm64 -cc clang -strip llvm-strip -cflags "-O2 -g -Wall -Werror -mcpu=v3" -type sw_proc_key -type sw_file_id -type sw_sock -type sw_fd -type sw_task -type sw_event_hdr -type sw_exec_event -type sw_fork_event -type sw_exit_event -type sw_cgroup_event -type sw_cred -type sw_program -type sw_creds_event -type sw_code_event -type sw_refused_event -type sw_module_event -type sw_bpf_event -type sw_account_event -type sw_path -type sw_snapshot_record -type sw_holding shellwatch ../../../bpf/shellwatch.bpf.c -- -I../../../bpf/include -I../../../bpf/vmlinux/arm64
