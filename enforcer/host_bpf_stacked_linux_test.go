//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const stackedProbeSentinel int32 = 123456789

// Test-only independent LSM policy. It restricts exactly two disposable
// leaf IDs, and observes the incoming chained decision only for their
// BPF_MAP_CREATE operations. The fixture does not use Gavel's instruction
// generator and never replaces another link. Observation failure cannot
// turn a denial into an allow.
func stackedIndependentInstructions(overlap, independent uint64, offset int16, observationFD int) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(asm.R6, asm.R1, offset, asm.DWord),
		asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord),
		asm.JNE.Imm(asm.R2, 0, "prior"),
		asm.FnGetCurrentCgroupId.Call(),
		asm.LoadImm(asm.R1, int64(overlap), asm.DWord),
		asm.JEq.Reg(asm.R0, asm.R1, "overlap"),
		asm.LoadImm(asm.R1, int64(independent), asm.DWord),
		asm.JNE.Reg(asm.R0, asm.R1, "prior"),
		asm.StoreImm(asm.RFP, -4, 1, asm.Word),
		asm.Ja.Label("observe"),
		asm.StoreImm(asm.RFP, -4, 0, asm.Word).WithSymbol("overlap"),
		asm.StoreMem(asm.RFP, -8, asm.R6, asm.Word).WithSymbol("observe"),
		asm.LoadMapPtr(asm.R1, observationFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -8),
		asm.Mov.Imm(asm.R4, 0),
		asm.FnMapUpdateElem.Call(),
		asm.JNE.Imm(asm.R6, 0, "prior"),
		asm.Mov.Imm(asm.R0, -int32(unix.EACCES)),
		asm.Return(),
		asm.Mov.Reg(asm.R0, asm.R6).WithSymbol("prior"),
		asm.Return(),
	}
}

type stackedIndependentPolicy struct {
	program *ebpf.Program
	attached link.Link
	observation *ebpf.Map
	evidence hostLSMEvidence
	overlap, independent uint64
	offset int16
	target uint32
}

func (s *stackedIndependentPolicy) verify() error {
	e, err := verifyHostBPFLinkTag(s.attached, s.target, func(tag string) error {
		if tag == "" || tag == "0000000000000000" {
			return fmt.Errorf("independent program tag unavailable")
		}
		ins := stackedIndependentInstructions(s.overlap, s.independent, s.offset, s.observation.FD())
		order := hostDeviceInstructionByteOrder(binary.NativeEndian)
		if err := ins.Marshal(io.Discard, order); err != nil { return err }
		match, err := ins.HasTag(tag, order)
		if err != nil { return err }
		if !match { return fmt.Errorf("independent program tag mismatch: %q", tag) }
		return nil
	})
	if err != nil { return err }
	pi, err := s.program.Info()
	if err != nil { return err }
	id, ok := pi.ID()
	if !ok || id != e.Program { return fmt.Errorf("independent program identity mismatch") }
	mi, err := s.observation.Info()
	if err != nil { return err }
	mid, mok := mi.ID()
	maps, pok := pi.MapIDs()
	if !mok || mid == 0 || !pok || len(maps) != 1 || maps[0] != mid ||
		mi.Type != ebpf.Array || mi.KeySize != 4 || mi.ValueSize != 4 || mi.MaxEntries != 2 {
		return fmt.Errorf("independent observation map identity mismatch")
	}
	if s.evidence != (hostLSMEvidence{}) && s.evidence != e {
		return fmt.Errorf("independent link identity changed")
	}
	s.evidence = e
	return nil
}

func (s *stackedIndependentPolicy) close() error {
	var result error
	if s.attached != nil { result = errors.Join(result, s.attached.Close()); s.attached = nil }
	if s.program != nil { result = errors.Join(result, s.program.Close()); s.program = nil }
	if s.observation != nil { result = errors.Join(result, s.observation.Close()); s.observation = nil }
	if s.evidence != (hostLSMEvidence{}) {
		result = errors.Join(result, verifyHostLSMProbeGone(s.evidence))
		s.evidence = hostLSMEvidence{}
	}
	return result
}

func startStackedIndependent(t *testing.T, overlap, independent string) *stackedIndependentPolicy {
	t.Helper()
	a, err := hostBPFMapScope(overlap)
	if err != nil { t.Fatal(err) }
	b, err := hostBPFMapScope(independent)
	if err != nil || a == b { t.Fatalf("invalid distinct independent scopes: %d %d %v", a, b, err) }
	target, offset, err := discoverHostBPFMap()
	if err != nil { t.Fatal(err) }
	s := &stackedIndependentPolicy{overlap:a, independent:b, target:target, offset:offset}
	t.Cleanup(func(){ if err := s.close(); err != nil { t.Errorf("independent owned cleanup: %v", err) } })
	s.observation, err = ebpf.NewMap(&ebpf.MapSpec{Name:"stacked_prior",Type:ebpf.Array,KeySize:4,ValueSize:4,MaxEntries:2})
	if err != nil { t.Fatal(err) }
	s.program, err = ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:"fixture_prior", Type:ebpf.LSM, AttachType:ebpf.AttachLSMMac,
		AttachTo:hostBPFMapHook, License:"GPL",
		Instructions:stackedIndependentInstructions(a,b,offset,s.observation.FD()),
	})
	if err != nil { t.Fatal(err) }
	s.attached, err = link.AttachLSM(link.LSMOptions{Program:s.program})
	if err != nil { t.Fatal(err) }
	if err := s.verify(); err != nil { t.Fatal(err) }
	t.Logf("KERNEL PROOF: independent fixture attached program=%d link=%d target=%d overlap=%d independent_only=%d",s.evidence.Program,s.evidence.Link,s.target,a,b)
	return s
}

// One real, benign map creation attempt. No program execution, pinning,
// sensitive data, or privileged operation outside the disposable VM fixture.
func TestHostBPFStackedMapProbe(t *testing.T) {
	args := os.Args
	if len(args)<3 || args[len(args)-2]!="gavel-stacked-fixture" { t.Skip("synthetic fixture") }
	cg := args[len(args)-1]
	placement,err := os.ReadFile("/proc/self/cgroup")
	if err != nil { t.Fatal(err) }
	rel,err := filepath.Rel("/sys/fs/cgroup",cg)
	if err != nil || strings.TrimSpace(string(placement))!="0::/"+rel || os.Geteuid()!=0 {
		t.Fatalf("unexpected fixture identity or placement: %q",placement)
	}
	attr := [5]uint32{2,4,4,1,0}
	fd,_,errno := unix.Syscall(unix.SYS_BPF,0,uintptr(unsafe.Pointer(&attr[0])),uintptr(unsafe.Sizeof(attr)))
	if errno==0 {
		if err := unix.Close(int(fd)); err != nil { t.Fatal(err) }
	} else if fd != ^uintptr(0) {
		t.Fatalf("denied map returned unexpected descriptor: %d",fd)
	}
	fmt.Printf("STACKED_MAP_RESULT capeff=%x errno=%d\n",readEffectiveCapabilityMask(),errno)
}

func TestKernelHostBPFStackedPrecedence(t *testing.T) {
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1" { t.Skip("authorized disposable VM only") }
	if os.Geteuid()!=0 { t.Fatal("requires root") }
	if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
	parent,ok:=resolveLinuxCgroupPath()
	if !ok { t.Fatal("missing cgroup parent") }
	exe,err:=os.Executable()
	if err!=nil { t.Fatal(err) }

	for _,mode:=range []string{"leaf","subtree"} {
		t.Run(mode,func(t *testing.T){
			makeChild:=func(parent string)string{
				t.Helper()
				cg,err:=os.MkdirTemp(parent,"gavel-stacked-")
				if err!=nil{t.Fatal(err)}
				t.Cleanup(func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}})
				return cg
			}
			scope,independent,clear:=makeChild(parent),makeChild(parent),makeChild(parent)
			overlap:=scope
			gavelOnly:=""
			install,verify,remove:=installHostBPFMapPolicy,verifyHostBPFMapPolicy,removeHostBPFMapPolicy
			if mode=="subtree" {
				overlap=makeChild(makeChild(scope))
				gavelOnly=makeChild(scope)
				install,verify,remove=installHostBPFSubtreePolicy,verifyHostBPFSubtreePolicy,removeHostBPFSubtreePolicy
			}

			probe:=func(cg string)unix.Errno{
				t.Helper()
				f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
				cmd:=exec.Command(exe,"-test.run=^TestHostBPFStackedMapProbe$","-test.v","--","gavel-stacked-fixture",cg)
				cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
				cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
				out,err:=cmd.CombinedOutput()
				if err!=nil||!strings.Contains(string(out),"PASS: TestHostBPFStackedMapProbe"){t.Fatalf("raw stacked map probe: %v %s",err,out)}
				prefix:=fmt.Sprintf("STACKED_MAP_RESULT capeff=%x errno=",readEffectiveCapabilityMask())
				var result unix.Errno
				count:=0
				for _,line:=range strings.Split(string(out),"\n"){
					if !strings.HasPrefix(line,prefix){continue}
					n,err:=strconv.ParseUint(strings.TrimPrefix(line,prefix),10,32)
					if err!=nil{t.Fatal(err)}
					result=unix.Errno(n);count++
				}
				if count!=1{t.Fatalf("expected one exact result and matching privileges: %s",out)}
				t.Logf("KERNEL PROOF: mode=%s placement=%s capeff=%x errno=%d",mode,cg,readEffectiveCapabilityMask(),result)
				return result
			}
			expect:=func(cg string,want unix.Errno){
				t.Helper()
				if got:=probe(cg);got!=want{t.Fatalf("scope=%s expected errno=%d got=%d",cg,want,got)}
			}
			// The independent policy records the exact incoming return. Reset
			// the entry before every operation. A retained sentinel is NOT a
			// recorded decision. The coexistence assertion alone may accept it
			// with an exact earlier denial and fresh independent-only controls:
			// Linux modify-return trampolines can short-circuit after denial.
			observed:=func(s *stackedIndependentPolicy,cg string,key uint32)(unix.Errno,int32){
				t.Helper()
				if err:=s.verify();err!=nil{t.Fatal(err)}
				if err:=s.observation.Put(key,stackedProbeSentinel);err!=nil{t.Fatal(err)}
				got:=probe(cg)
				var prior int32
				if err:=s.observation.Lookup(key,&prior);err!=nil{t.Fatal(err)}
				if prior==stackedProbeSentinel{
					t.Logf("KERNEL PROOF: independent link=%d scope=%s no fresh observation final_errno=%d",s.evidence.Link,cg,got)
				}else{
					t.Logf("KERNEL PROOF: independent link=%d scope=%s incoming=%d final_errno=%d",s.evidence.Link,cg,prior,got)
				}
				return got,prior
			}
			expectObserved:=func(s *stackedIndependentPolicy,cg string,key uint32,want unix.Errno,wantPrior int32){
				t.Helper()
				got,prior:=observed(s,cg,key)
				if got!=want||prior!=wantPrior{t.Fatalf("expected errno=%d prior=%d, got errno=%d prior=%d",want,wantPrior,got,prior)}
			}

			// Gavel uses its actual persistent production install/verify/remove
			// paths. Never detach an unrelated or unverified link.
			var gavel hostLSMEvidence
			startGavel:=func(){
				t.Helper()
				if gavel!=(hostLSMEvidence{}){t.Fatal("fixture policy already installed")}
				e,err:=install(scope);if err!=nil{t.Fatal(err)}
				gavel=e
				t.Logf("KERNEL PROOF: Gavel %s attached program=%d link=%d target=%d",mode,e.Program,e.Link,e.Target)
			}
			verifyGavel:=func(){
				t.Helper()
				e,err:=verify(scope)
				if err!=nil||e!=gavel||e==(hostLSMEvidence{}){t.Fatalf("Gavel policy identity changed: %v %v",e,err)}
			}
			stopGavel:=func(){
				t.Helper()
				verifyGavel()
				if err:=remove(scope);err!=nil{t.Fatal(err)}
				if _,err:=verify(scope);err==nil{t.Fatal("removed Gavel policy still verified")}
				gavel=hostLSMEvidence{}
			}
			t.Cleanup(func(){
				if gavel!=(hostLSMEvidence{}){
					e,err:=verify(scope)
					if err!=nil||e!=gavel{t.Errorf("refuse unverified Gavel cleanup: %v %v",e,err);return}
					if err:=remove(scope);err!=nil{t.Errorf("owned Gavel cleanup: %v",err)}
				}
			})
			allAllowed:=func(){
				expect(overlap,0);expect(independent,0);expect(clear,0)
				if gavelOnly!=""{expect(gavelOnly,0)}
			}
			independentOnly:=func(s *stackedIndependentPolicy){
				expectObserved(s,overlap,0,unix.EACCES,0)
				expectObserved(s,independent,1,unix.EACCES,0)
				expect(clear,0)
				if gavelOnly!=""{expect(gavelOnly,0)}
			}
			gavelAlone:=func(){
				verifyGavel()
				expect(overlap,unix.EUCLEAN);expect(independent,0);expect(clear,0)
				if gavelOnly!=""{expect(gavelOnly,unix.EUCLEAN)}
			}
			coexist:=func(s *stackedIndependentPolicy,sequence string)string{
				t.Helper()
				verifyGavel()
				if err:=s.verify();err!=nil{t.Fatal(err)}
				if s.evidence.Target!=gavel.Target||s.evidence.Link==gavel.Link||s.evidence.Program==gavel.Program{
					t.Fatal("expected distinct attached programs at same LSM target")
				}
				got,prior:=observed(s,overlap,0)
				var order string
				switch prior {
				case 0:
					// The independent hook ran and returned EACCES. Gavel
					// must not change that observable denial, whether the
					// kernel short-circuits or runs the later hook.
					if got!=unix.EACCES{t.Fatalf("Gavel overrode prior independent denial: errno=%d",got)}
					order="independent-first"
				case -int32(unix.EUCLEAN):
					if got!=unix.EUCLEAN{t.Fatalf("prior Gavel denial overwritten: errno=%d",got)}
					order="gavel-first-chained"
				case stackedProbeSentinel:
					// Linux v7.0 x86 invoke_bpf_mod_ret branches to fexit
					// on a nonzero return. No later observation is expected
					// after Gavel denies. Require its exact distinct errno;
					// the independent-only probe below MUST record fresh 0
					// and return EACCES, with both identities still live.
					if got!=unix.EUCLEAN{t.Fatalf("unobserved hook without exact earlier Gavel denial: errno=%d",got)}
					order="gavel-first-short-circuit"
				default:
					t.Fatalf("unexpected prior decision in overlap: %d",prior)
				}
				expectObserved(s,independent,1,unix.EACCES,0)
				expect(clear,0)
				if gavelOnly!=""{expect(gavelOnly,unix.EUCLEAN)}
				verifyGavel()
				if err:=s.verify();err!=nil{t.Fatal(err)}
				t.Logf("KERNEL PROOF: mode=%s attachment_sequence=%s independent_link=%d gavel_link=%d effective_order=%s observation_present=%t final_errno=%d",mode,sequence,s.evidence.Link,gavel.Link,order,prior!=stackedProbeSentinel,got)
				return order
			}

			allAllowed()
			s:=startStackedIndependent(t,overlap,independent)
			independentOnly(s)
			startGavel()
			first:=coexist(s,"independent-then-gavel")
			stopGavel()
			independentOnly(s)
			if err:=s.close();err!=nil{t.Fatal(err)}
			allAllowed()

			startGavel()
			gavelAlone()
			s=startStackedIndependent(t,overlap,independent)
			second:=coexist(s,"gavel-then-independent")
			// Different Gavel-first subtypes alone do not prove both
			// effective orders. Require a real independent-first denial.
			if (first=="independent-first")==(second=="independent-first"){
				t.Fatalf("attachment sequences did not establish both effective denial orders: %s %s",first,second)
			}
			if err:=s.close();err!=nil{t.Fatal(err)}
			gavelAlone()
			stopGavel()
			allAllowed()
			t.Logf("KERNEL PROOF: %s both effective denial orders established; first denial retained (kernel short-circuit or chaining); independent and Gavel policies retained distinct identities; owned removal restored permitted operations",mode)
		})
	}
}
