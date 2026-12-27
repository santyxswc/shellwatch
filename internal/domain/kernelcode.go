/*
 * @file kernelcode.go
 * @brief Code that is put into the running kernel: a module that it took, and a BPF program that it verified.
 * @author Santiago Caicedo
 */

package domain

// What the kernel holds against a module, as the bits of its own word for it
// (include/linux/panic.h). They have had the same places since before the
// oldest kernel that is supported.
const (
	// TaintForced is a module that was loaded although its version did not
	// match, because the loader asked for that.
	TaintForced uint64 = 1 << 1
	// TaintOutOfTree is a module that was not built with the kernel: it does
	// not say that it was, in what it carries about itself.
	TaintOutOfTree uint64 = 1 << 12
	// TaintUnsigned is a module with no signature that the kernel trusts, on
	// a kernel that checks them and does not demand one.
	TaintUnsigned uint64 = 1 << 13
)

// Module is a module that the kernel took from a process. It is reported when
// the module is complete and before any of its code runs. A load that the
// kernel refused is not reported.
//
// Name and Path are chosen by whoever made the module and its directories:
// they may not be valid UTF-8, they must be escaped before they reach a
// terminal and they decide nothing.
type Module struct {
	// Process is the process that asked for the load, at that instant.
	Process
	// Name is the name of the module.
	Name string
	// Taints is what the kernel holds against the module, in its own bits.
	Taints uint64
	// SigChecked is set on a kernel that was built to check the signatures of
	// modules, and Signed when it found a valid one on this module.
	SigChecked bool
	Signed     bool
	// FromFile is set when the kernel read the module from a file, the one
	// behind the descriptor that finit_module was given. FromMemory is set
	// when the process handed it over from its own memory, with init_module:
	// there is no file then. Neither is set when the sensor did not see which
	// of the two it was.
	FromFile   bool
	FromMemory bool

	// The rest is about the file, and is zero unless FromFile is set.

	// File identifies the file, Owner and Group are the user and the group
	// id it belongs to, and Mode its mode bits.
	File  FileID
	Owner uint32
	Group uint32
	Mode  uint32
	// Nameless is set when the file had no name in any directory, and
	// Anonymous when it never was in one, as a file of memfd_create.
	Nameless  bool
	Anonymous bool
	// Kept is set when the file is kept the way the modules of the running
	// kernel are: under a directory with the name of its release, inside one
	// called modules. Who controls that tree is said by the directory below.
	Kept bool
	// DirOwner, DirGroup and DirMode are those of the first directory above
	// the file, all the way up to the root, that somebody other than root can
	// write to. When there is none they are those of the directory the file
	// is in.
	DirOwner uint32
	DirGroup uint32
	DirMode  uint32
	// Path is where the file is, in the mount namespace it was reached
	// through. When it did not fit PathTruncated is set, and Path has no
	// slash at the beginning. It is for display.
	Path          string
	PathTruncated bool
	// Release is the release of the running kernel, as uname gives it.
	Release string
}

// The types of BPF program, as the kernel numbers them (enum bpf_prog_type in
// include/uapi/linux/bpf.h). The numbers are part of the interface of the
// kernel and never change.
const (
	BPFSocketFilter        uint32 = 1
	BPFKprobe              uint32 = 2
	BPFSchedCls            uint32 = 3
	BPFSchedAct            uint32 = 4
	BPFTracepoint          uint32 = 5
	BPFXDP                 uint32 = 6
	BPFPerfEvent           uint32 = 7
	BPFCgroupSKB           uint32 = 8
	BPFCgroupSock          uint32 = 9
	BPFLwtIn               uint32 = 10
	BPFLwtOut              uint32 = 11
	BPFLwtXmit             uint32 = 12
	BPFSockOps             uint32 = 13
	BPFSkSKB               uint32 = 14
	BPFCgroupDevice        uint32 = 15
	BPFSkMsg               uint32 = 16
	BPFRawTracepoint       uint32 = 17
	BPFCgroupSockAddr      uint32 = 18
	BPFLwtSeg6Local        uint32 = 19
	BPFLircMode2           uint32 = 20
	BPFSkReuseport         uint32 = 21
	BPFFlowDissector       uint32 = 22
	BPFCgroupSysctl        uint32 = 23
	BPFRawTracepointWrites uint32 = 24
	BPFCgroupSockopt       uint32 = 25
	BPFTracing             uint32 = 26
	BPFStructOps           uint32 = 27
	BPFExt                 uint32 = 28
	BPFLSM                 uint32 = 29
	BPFSkLookup            uint32 = 30
	BPFSyscall             uint32 = 31
	BPFNetfilter           uint32 = 32
)

// bpfTypeNames are the names of the types of program, as the tools of the
// kernel write them.
var bpfTypeNames = map[uint32]string{
	BPFSocketFilter: "socket_filter", BPFKprobe: "kprobe", BPFSchedCls: "sched_cls", BPFSchedAct: "sched_act",
	BPFTracepoint: "tracepoint", BPFXDP: "xdp", BPFPerfEvent: "perf_event", BPFCgroupSKB: "cgroup_skb",
	BPFCgroupSock: "cgroup_sock", BPFLwtIn: "lwt_in", BPFLwtOut: "lwt_out", BPFLwtXmit: "lwt_xmit",
	BPFSockOps: "sock_ops", BPFSkSKB: "sk_skb", BPFCgroupDevice: "cgroup_device", BPFSkMsg: "sk_msg",
	BPFRawTracepoint: "raw_tracepoint", BPFCgroupSockAddr: "cgroup_sock_addr", BPFLwtSeg6Local: "lwt_seg6local",
	BPFLircMode2: "lirc_mode2", BPFSkReuseport: "sk_reuseport", BPFFlowDissector: "flow_dissector",
	BPFCgroupSysctl: "cgroup_sysctl", BPFRawTracepointWrites: "raw_tracepoint_writable",
	BPFCgroupSockopt: "cgroup_sockopt", BPFTracing: "tracing", BPFStructOps: "struct_ops", BPFExt: "ext",
	BPFLSM: "lsm", BPFSkLookup: "sk_lookup", BPFSyscall: "syscall", BPFNetfilter: "netfilter",
}

// BPFTypeName returns the name of a type of BPF program, or nothing for one
// that is not known here.
func BPFTypeName(kind uint32) string {
	return bpfTypeNames[kind]
}

// BPFProgram is a BPF program that the kernel took from a process. It is
// reported once the verifier has accepted it and it has a number. A load that
// was refused is not reported, and neither is a classic filter that a socket
// is given with setsockopt. The programs that the sensor itself loads are left
// out in the kernel.
//
// Name and AttachTo are chosen by whoever loads the program: they must be
// escaped before they reach a terminal, and the first decides nothing.
type BPFProgram struct {
	// Process is the process that asked for the load, at that instant.
	Process
	// ID is the number the kernel gave the program.
	ID uint32
	// Type says what the program can be attached to, and with it what it can
	// see and do. AttachType narrows it for the types that say it at load.
	Type       uint32
	AttachType uint32
	// Insns is how many instructions it has.
	Insns uint32
	// Name is the name its loader gave it, at most 15 bytes.
	Name string
	// AttachTo is the function of the kernel that the program is for, when
	// its type has it say one as it is loaded. It is cut at 63 bytes.
	AttachTo string
}
