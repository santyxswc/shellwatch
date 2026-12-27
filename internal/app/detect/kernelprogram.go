/*
 * @file kernelprogram.go
 * @brief The detection of a kernel program: a BPF program that the kernel took and that can see or change the whole machine.
 * @author Santiago Caicedo
 */

package detect

import (
	"fmt"

	"github.com/santyxswc/shellwatch/internal/domain"
)

// reach is how far a BPF program of some type sees.
type reach uint8

// How far a program sees, from the least.
const (
	// reachOwn is a program for a socket or for a control group: what it sees
	// belongs to whoever attaches it, or to one service.
	reachOwn reach = iota
	// reachNetwork is a program for a network device or for the path of the
	// packets: it sees and changes those of every process.
	reachNetwork
	// reachKernel is a program that runs inside the functions of the kernel:
	// it reads the memory of the kernel and of every process.
	reachKernel
	// reachUnknown is a type that this sensor does not know.
	reachUnknown
)

// reaches are the types of program by how far they see. The kernel draws
// nearly the same line when it decides which capability a type needs: the
// first ones ask for none, or for the one of networking, and the last ones
// for the one that lets a process read kernel memory.
//
// A type that is not here is one that the kernel added later. It is taken as
// unknown, and reported: only what is known to be narrow is left alone.
var reaches = map[uint32]reach{
	domain.BPFSocketFilter:   reachOwn,
	domain.BPFCgroupSKB:      reachOwn,
	domain.BPFCgroupSock:     reachOwn,
	domain.BPFSockOps:        reachOwn,
	domain.BPFSkSKB:          reachOwn,
	domain.BPFCgroupDevice:   reachOwn,
	domain.BPFSkMsg:          reachOwn,
	domain.BPFCgroupSockAddr: reachOwn,
	domain.BPFLircMode2:      reachOwn,
	domain.BPFSkReuseport:    reachOwn,
	domain.BPFCgroupSysctl:   reachOwn,
	domain.BPFCgroupSockopt:  reachOwn,
	// It is attached to nothing: its loader runs it, once, as itself.
	domain.BPFSyscall: reachOwn,

	domain.BPFSchedCls:      reachNetwork,
	domain.BPFSchedAct:      reachNetwork,
	domain.BPFXDP:           reachNetwork,
	domain.BPFLwtIn:         reachNetwork,
	domain.BPFLwtOut:        reachNetwork,
	domain.BPFLwtXmit:       reachNetwork,
	domain.BPFLwtSeg6Local:  reachNetwork,
	domain.BPFFlowDissector: reachNetwork,
	domain.BPFSkLookup:      reachNetwork,
	domain.BPFNetfilter:     reachNetwork,

	domain.BPFKprobe:              reachKernel,
	domain.BPFTracepoint:          reachKernel,
	domain.BPFPerfEvent:           reachKernel,
	domain.BPFRawTracepoint:       reachKernel,
	domain.BPFRawTracepointWrites: reachKernel,
	domain.BPFTracing:             reachKernel,
	domain.BPFStructOps:           reachKernel,
	domain.BPFExt:                 reachKernel,
	domain.BPFLSM:                 reachKernel,
}

// reachOf returns how far a program of a type sees.
func reachOf(kind uint32) reach {
	if r, ok := reaches[kind]; ok {
		return r
	}
	return reachUnknown
}

// kernelProgram checks K2 on a BPF program that the kernel took: can it see
// or change more than what belongs to the one who loaded it.
//
// What a BPF program can be attached to is its type, and the kernel holds it
// to that. A program for a socket sees the packets of that socket, and one for
// a control group the processes of that group: a service filters its own
// traffic with them, an init system the devices of each unit, a runtime those
// of each container. Nothing is raised about those, whoever loads them.
//
// A program for the functions of the kernel, its tracepoints or its security
// hooks reads the memory of the kernel and of every process, and one for a
// network device sees every packet of the machine. That is what a tool that
// watches a machine loads, this sensor among them, and what an implant loads
// to hide itself and to listen. The two look the same to the kernel, so it is
// medium, and an exception names the tools that a machine is known to run.
//
// It is high when the program that loaded it is one that somebody other than
// root can change, or when it runs in a container: code of a container that
// watches the whole machine.
//
// The name that a loader gives its program decides nothing. Nor does the
// function that the program says it is for, which is shown.
func kernelProgram(b *domain.BPFProgram, contained bool) (finding, bool) {
	if b.KernelThread {
		return finding{}, false
	}
	var sees string
	switch reachOf(b.Type) {
	case reachOwn:
		return finding{}, false
	case reachNetwork:
		sees = "the program is of a type that sees and changes the packets of the whole machine: " + domain.BPFTypeName(b.Type)
	case reachKernel:
		sees = "the program is of a type that reads the memory of the kernel and of every process: " + domain.BPFTypeName(b.Type)
	default:
		sees = fmt.Sprintf("the program is of a type that the sensor does not know, number %d", b.Type)
	}
	f := finding{
		rule:     KernelProgram,
		severity: SeverityMedium,
		reasons:  []string{"it loaded a BPF program into the running kernel", sees},
	}
	if !trusted(b.ExeOwner, b.ExeMode) {
		f.severity = SeverityHigh
		f.reasons = append(f.reasons, "somebody other than root can change the program that loaded it")
	}
	if contained {
		f.severity = SeverityHigh
		f.reasons = append(f.reasons, "it was loaded from inside a container: code of the container watches the whole machine")
	}
	return f, true
}
