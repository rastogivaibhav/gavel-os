//go:build linux

package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const (
	hostLSMCapabilityEnv = "GAVEL_AGENT_BPF_LSM_CAPABILITY"
	hostLSMHook = "file_open"
	hostLSMActivePath = "/sys/kernel/security/lsm"
	hostLSMBTFPath = "/sys/kernel/btf/vmlinux"
)

var hostLSMName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

type hostLSMEvidence struct {
	Target uint32
	Program ebpf.ProgramID
	Link link.ID
}

// The probe deliberately returns the previous BPF LSM decision, including
// any denial. There is one pointer argument to file_open; the BPF LSM
// chaining return value occupies the next eight-byte context slot.
// No helpers, maps, policy decisions, pinning or replacement of other hooks.
func hostLSMProbeInstructions() asm.Instructions {
	return asm.Instructions{asm.LoadMem(asm.R0, asm.R1, 8, asm.DWord), asm.Return()}
}

func parseActiveHostLSM(raw string) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return fmt.Errorf("active LSM list empty or oversized")
	}
	raw = strings.TrimSuffix(raw, "\n")
	seen := make(map[string]bool)
	for _, name := range strings.Split(raw, ",") {
		if !hostLSMName.MatchString(name) || seen[name] {
			return fmt.Errorf("active LSM list malformed")
		}
		seen[name] = true
	}
	if !seen["bpf"] {
		return fmt.Errorf("BPF LSM is not active in running kernel")
	}
	return nil
}

func hostLSMPrivilege(capMask uint64) bool {
	// Tracing/LSM load needs BPF and PERFMON or the legacy SYS_ADMIN
	// authority. The actual kernel load is mandatory even with these bits.
	return hasCapability(capMask, 21) || (hasCapability(capMask, 39) && hasCapability(capMask, 38))
}

func verifyHostLSMHook(fn *btf.Func) error {
	if fn == nil || fn.Name != "bpf_lsm_"+hostLSMHook {
		return fmt.Errorf("required BTF hook missing")
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 1 {
		return fmt.Errorf("unsupported BTF hook prototype")
	}
	ret, ok := proto.Return.(*btf.Int)
	if !ok || ret.Size != 4 || ret.Encoding != btf.Signed {
		return fmt.Errorf("unsupported BTF hook return")
	}
	ptr, ok := proto.Params[0].Type.(*btf.Pointer)
	if !ok {
		return fmt.Errorf("unsupported BTF hook parameter")
	}
	file, ok := ptr.Target.(*btf.Struct)
	if !ok || file.Name != "file" {
		return fmt.Errorf("unsupported BTF hook parameter")
	}
	return nil
}

func discoverHostLSM() (uint32, error) {
	return discoverHostLSMTarget(hostLSMHook, verifyHostLSMHook)
}

// Common active-LSM/privilege/BTF discovery; each hook validates its ABI.
func discoverHostLSMTarget(hook string, verify func(*btf.Func) error) (uint32, error) {
	if !archSupportsEnforcement(runtime.GOARCH) {
		return 0, fmt.Errorf("unsupported architecture for BPF LSM probe")
	}
	f, err := os.Open(hostLSMActivePath)
	if err != nil {
		return 0, fmt.Errorf("active LSM list unavailable: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, 4097))
	closeErr := f.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return 0, fmt.Errorf("active LSM list unavailable: %w", err)
	}
	if err := parseActiveHostLSM(string(raw)); err != nil {
		return 0, err
	}
	if !hostLSMPrivilege(readEffectiveCapabilityMask()) {
		return 0, fmt.Errorf("missing effective BPF LSM privileges")
	}
	// Use only running-kernel sysfs BTF, not a guessed build artifact.
	spec, err := btf.LoadSpec(hostLSMBTFPath)
	if err != nil {
		return 0, fmt.Errorf("running kernel BTF unavailable: %w", err)
	}
	var fn *btf.Func
	if err := spec.TypeByName("bpf_lsm_"+hook, &fn); err != nil {
		return 0, fmt.Errorf("required BTF hook unavailable: %w", err)
	}
	if err := verify(fn); err != nil {
		return 0, err
	}
	id, err := spec.TypeID(fn)
	if err != nil || id == 0 {
		return 0, fmt.Errorf("required BTF hook identity unavailable")
	}
	return uint32(id), nil
}

// Explicit stages make every failure path testable without privileges.
// Only the real backend can return actual kernel capability evidence.
type hostLSMProbeOps struct {
	discover func() (uint32, error)
	load func() (io.Closer, error)
	attach func(io.Closer) (io.Closer, error)
	verify func(io.Closer, io.Closer, uint32) (hostLSMEvidence, error)
	gone func(hostLSMEvidence) error
}

func executeHostLSMProbe(ops hostLSMProbeOps) (hostLSMEvidence, error) {
	target, err := ops.discover()
	if err != nil || target == 0 {
		if err == nil { err = fmt.Errorf("missing target identity") }
		return hostLSMEvidence{}, fmt.Errorf("discovery: %w", err)
	}
	program, err := ops.load()
	if err != nil || program == nil {
		if err == nil { err = fmt.Errorf("missing program") }
		if program != nil { err = errors.Join(err, program.Close()) }
		return hostLSMEvidence{}, fmt.Errorf("load: %w", err)
	}
	attached, err := ops.attach(program)
	if err != nil || attached == nil {
		if err == nil { err = fmt.Errorf("missing link") }
		if attached != nil { err = errors.Join(err, attached.Close()) }
		return hostLSMEvidence{}, fmt.Errorf("attach: %w", errors.Join(err, program.Close()))
	}
	evidence, verifyErr := ops.verify(program, attached, target)
	// Close our link before our program, even on verification failure.
	// No pin is ever created or foreign hook detached.
	closeErr := errors.Join(attached.Close(), program.Close())
	if verifyErr != nil {
		return hostLSMEvidence{}, fmt.Errorf("readback: %w", errors.Join(verifyErr, closeErr))
	}
	if evidence.Target != target || evidence.Program == 0 || evidence.Link == 0 {
		return hostLSMEvidence{}, fmt.Errorf("readback: invalid owned identity: %v", closeErr)
	}
	if closeErr != nil {
		return hostLSMEvidence{}, fmt.Errorf("cleanup: %w", closeErr)
	}
	if err := ops.gone(evidence); err != nil {
		return hostLSMEvidence{}, fmt.Errorf("cleanup: %w", err)
	}
	return evidence, nil
}

func loadHostLSMProbe() (io.Closer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("memlock unavailable: %w", err)
	}
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "gavel_lsm_probe", Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac,
		AttachTo: hostLSMHook, License: "GPL", Instructions: hostLSMProbeInstructions(),
	})
	if err != nil { return nil, err }
	return p, nil
}

func attachHostLSMProbe(program io.Closer) (io.Closer, error) {
	l, err := link.AttachLSM(link.LSMOptions{Program: program.(*ebpf.Program)})
	if err != nil { return nil, err }
	return l, nil
}

// The assembler requires concrete LittleEndian or BigEndian, not the
// NativeEndian wrapper. Reuse the established device-program conversion.
func verifyHostLSMProbeTag(tag string) error {
	decoded, err := hex.DecodeString(tag)
	if err != nil || len(decoded) != 8 || tag == "0000000000000000" {
		return fmt.Errorf("LSM probe program tag unavailable or malformed: %q", tag)
	}
	order := hostDeviceInstructionByteOrder(binary.NativeEndian)
	matches, err := hostLSMProbeInstructions().HasTag(tag, order)
	if err != nil {
		return fmt.Errorf("encode/hash expected LSM probe program: %w", err)
	}
	if !matches {
		return fmt.Errorf("LSM probe program tag mismatch: actual=%q", tag)
	}
	return nil
}

func verifyHostLSMProbe(program, attached io.Closer, target uint32) (hostLSMEvidence, error) {
	pi, err := program.(*ebpf.Program).Info()
	if err != nil { return hostLSMEvidence{}, fmt.Errorf("LSM program info: %w", err) }
	pid, ok := pi.ID()
	if !ok || pid == 0 || pi.Type != ebpf.LSM {
		return hostLSMEvidence{}, fmt.Errorf("owned LSM program identity mismatch: id=%d available=%t type=%s", pid, ok, pi.Type)
	}
	if err := verifyHostLSMProbeTag(pi.Tag); err != nil {
		return hostLSMEvidence{}, fmt.Errorf("owned LSM program id=%d type=%s: %w", pid, pi.Type, err)
	}
	li, err := attached.(link.Link).Info()
	if err != nil { return hostLSMEvidence{}, fmt.Errorf("LSM link info: %w", err) }
	trace := li.Tracing()
	if li.Type != link.TracingType || li.ID == 0 || li.Program != pid || trace == nil {
		return hostLSMEvidence{}, fmt.Errorf("owned LSM link identity mismatch: link=%d type=%d program=%d expected_program=%d tracing_info=%t", li.ID, li.Type, li.Program, pid, trace != nil)
	}
	if ebpf.AttachType(trace.AttachType) != ebpf.AttachLSMMac || uint32(trace.TargetBtfId) != target {
		return hostLSMEvidence{}, fmt.Errorf("owned LSM link target mismatch: link=%d attach=%d target=%d expected_target=%d", li.ID, trace.AttachType, trace.TargetBtfId, target)
	}
	return hostLSMEvidence{Target: target, Program: pid, Link: li.ID}, nil
}

func verifyHostLSMProbeGone(evidence hostLSMEvidence) error {
	// Query only the exact IDs we created. Do not detach an ID or modify
	// any foreign object; close only an observation handle if still present.
	deadline := time.Now().Add(3 * time.Second)
	for {
		l, le := link.NewFromID(evidence.Link)
		if le == nil {
			if err := l.Close(); err != nil { return err }
		} else if !errors.Is(le, os.ErrNotExist) { return le }
		p, pe := ebpf.NewProgramFromID(evidence.Program)
		if pe == nil {
			if err := p.Close(); err != nil { return err }
		} else if !errors.Is(pe, os.ErrNotExist) { return pe }
		if errors.Is(le, os.ErrNotExist) && errors.Is(pe, os.ErrNotExist) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("owned LSM probe IDs still present")
		}
		time.Sleep(20*time.Millisecond)
	}
}

func probeHostLSMCapability() (hostLSMEvidence, error) {
	return executeHostLSMProbe(hostLSMProbeOps{
		discoverHostLSM, loadHostLSMProbe, attachHostLSMProbe, verifyHostLSMProbe, verifyHostLSMProbeGone,
	})
}

func checkHostLSMCapabilityContract(raw string, set bool, probe func() (hostLSMEvidence, error)) error {
	if !set { return nil }
	if raw != "required" { return fmt.Errorf("invalid BPF LSM capability contract") }
	evidence, err := probe()
	if err != nil { return err }
	if evidence.Target == 0 || evidence.Program == 0 || evidence.Link == 0 {
		return fmt.Errorf("BPF LSM capability evidence unavailable")
	}
	return nil
}

func requireHostLSMCapability() error {
	raw, set := os.LookupEnv(hostLSMCapabilityEnv)
	err := checkHostLSMCapabilityContract(raw, set, probeHostLSMCapability)
	if err == nil && set {
		log.Print("BPF LSM capability probe verified and removed; no operative LSM policy installed")
	}
	return err
}
