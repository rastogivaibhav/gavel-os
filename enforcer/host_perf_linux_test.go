//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func TestHostPerfABIAndTag(t *testing.T){
	i:=&btf.Int{Name:"int",Size:4,Encoding:btf.Signed}
	proto:=&btf.FuncProto{Return:i,Params:[]btf.FuncParam{{Type:&btf.Typedef{Name:"type_alias",Type:i}}}}
	fn:=&btf.Func{Name:"bpf_lsm_perf_event_open",Type:proto}
	if off,err:=hostPerfReturnOffset(fn);err!=nil||off!=8{t.Fatalf("valid hook: %d %v",off,err)}
	for _,bad:=range []btf.Type{&btf.Int{Size:4,Encoding:btf.Unsigned},&btf.Int{Size:8,Encoding:btf.Signed},&btf.Pointer{Target:i}}{
		proto.Params[0].Type=bad
		if _,err:=hostPerfReturnOffset(fn);err==nil{t.Fatal("incompatible perf ABI accepted")}
	}
	proto.Params=nil
	if _,err:=hostPerfReturnOffset(fn);err==nil{t.Fatal("missing arg accepted")}
	scope:=hostBPFSubtreeIdentity{ID:123456789,Device:42,Level:2}
	ins:=hostPerfInstructions(scope,8)
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	if err:=ins.Marshal(io.Discard,order);err!=nil{t.Fatal(err)}
	tag,err:=ins.Tag(order);if err!=nil{t.Fatal(err)}
	if err:=verifyHostPerfTag(scope,8,tag);err!=nil{t.Fatal(err)}
	wrong:=scope;wrong.ID++
	if verifyHostPerfTag(wrong,8,tag)==nil{t.Fatal("wrong scope accepted")}
	wrong=scope;wrong.Level++
	if verifyHostPerfTag(wrong,8,tag)==nil||verifyHostPerfTag(scope,16,tag)==nil||verifyHostBPFSubtreeTag(scope,8,tag)==nil{t.Fatal("wrong level/ABI/operation accepted")}
	if ins[1].Reference()!="return"||ins[len(ins)-1].Symbol()!="return"{t.Fatal("prior denial not preserved")}
	if got:=guardedWorkloadEnvironment([]string{hostPerfScopeEnv+"=/scope","PATH=/bin"});len(got)!=1||got[0]!="PATH=/bin"{t.Fatal("perf contract leaked")}
}

// Disabled per-thread software counter. No monitoring of another task,
// no event enablement or collected data. Same request in every phase.
func TestHostPerfOpenProbe(t *testing.T){
	a:=os.Args
	if len(a)<4||a[len(a)-3]!="gavel-perf-fixture"{t.Skip("synthetic fixture")}
	cg,want:=a[len(a)-2],a[len(a)-1]
	raw,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
	rel,err:=filepath.Rel("/sys/fs/cgroup",cg)
	if err!=nil||strings.TrimSpace(string(raw))!="0::/"+rel||os.Geteuid()!=0{t.Fatalf("unexpected placement/identity: %q",raw)}
	attr:=unix.PerfEventAttr{Type:unix.PERF_TYPE_SOFTWARE,Config:unix.PERF_COUNT_SW_TASK_CLOCK,Bits:1}
	attr.Size=uint32(unsafe.Sizeof(attr))
	fd,err:=unix.PerfEventOpen(&attr,0,-1,-1,unix.PERF_FLAG_FD_CLOEXEC)
	if want=="deny"{
		if err==nil{unix.Close(fd);t.Fatal("protected perf event created")}
		if err!=unix.EUCLEAN||fd!=-1{t.Fatalf("expected exact perf LSM denial without descriptor: fd=%d err=%v",fd,err)}
	}else if want=="allow"{
		if err!=nil{t.Fatalf("positive perf control unavailable: %v",err)}
		if err:=unix.Close(fd);err!=nil{t.Fatal(err)}
	}else{t.Fatal("unknown fixture expectation")}
	t.Logf("KERNEL PROOF: perf_open placement=%s uid=%d capeff=%x result=%s err=%v",strings.TrimSpace(string(raw)),os.Geteuid(),readEffectiveCapabilityMask(),want,err)
}

func TestKernelHostPerfSubtreePolicy(t *testing.T){
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("missing cgroup parent")}
	makeChild:=func(parent string)string{
		cg,err:=os.MkdirTemp(parent,"gavel-perf-proof-");if err!=nil{t.Fatal(err)}
		t.Cleanup(func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}})
		return cg
	}
	scope,outside:=makeChild(parent),makeChild(parent)
	child:=makeChild(scope)
	deep:=makeChild(child)
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	probe:=func(cg,kind,want string){
		t.Helper()
		name,fixture:="TestHostPerfOpenProbe","gavel-perf-fixture"
		if kind=="bpf"{name,fixture="TestHostBPFMapCreateProbe","gavel-bpf-map-fixture"}
		f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
		cmd:=exec.Command(exe,"-test.run=^"+name+"$","-test.v","--",fixture,cg,want)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
		cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
		out,err:=cmd.CombinedOutput()
		if err!=nil||!strings.Contains(string(out),"PASS: "+name)||!strings.Contains(string(out),fmt.Sprintf("capeff=%x result=%s",readEffectiveCapabilityMask(),want)){t.Fatalf("actual %s control: %v %s",kind,err,out)}
		t.Log(string(out))
	}
	for _,cg:=range []string{scope,child,deep,outside}{probe(cg,"perf","allow")}
	probe(deep,"bpf","allow");probe(outside,"bpf","allow")
	bpf,err:=installHostBPFSubtreePolicy(scope);if err!=nil{t.Fatal(err)}
	defer func(){if err:=removeHostBPFSubtreePolicy(scope);err!=nil{t.Error(err)}}()
	probe(deep,"bpf","deny");probe(deep,"perf","allow")
	t.Setenv(hostBPFSubtreeScopeEnv,scope)
	t.Setenv(hostPerfScopeEnv,scope)
	guarded:=prepareGuardedDevicePrecedenceFixture(t,scope,exe)
	guarded("refuse:required perf policy absent or invalid")
	e,err:=installHostPerfPolicy(scope);if err!=nil{t.Fatal(err)}
	removed:=false
	defer func(){if !removed{if err:=removeHostPerfPolicy(scope);err!=nil{t.Error(err)}}}()
	if _,err:=installHostPerfPolicy(scope);err==nil{t.Fatal("overwrote perf policy")}
	if actual,err:=verifyHostPerfPolicy(scope);err!=nil||actual!=e{t.Fatalf("perf policy readback: %v %v",actual,err)}
	if bpf.Link==e.Link||bpf.Program==e.Program||bpf.Target==e.Target{t.Fatal("perf and BPF policy identities not distinct")}
	pin,id,err:=hostScopedLSMPin(scope,hostPerfPinRoot,false);if err!=nil{t.Fatal(err)}
	target,offset,err:=discoverHostPerf();if err!=nil{t.Fatal(err)}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{t.Fatal(err)}
	wrong:=id;wrong.Level++
	_,wrongErr:=verifyHostPerfLink(l,wrong,target,offset)
	if err:=l.Close();err!=nil{t.Fatal(err)}
	if wrongErr==nil||!strings.Contains(wrongErr.Error(),"tag mismatch"){t.Fatalf("wrong perf scope accepted: %v",wrongErr)}
	t.Logf("KERNEL PROOF: perf policy scope=%d level=%d target=%d program=%d link=%d",id.ID,id.Level,e.Target,e.Program,e.Link)
	newChild:=makeChild(deep)
	for _,cg:=range []string{scope,child,deep,newChild}{probe(cg,"perf","deny")}
	probe(outside,"perf","allow")
	probe(newChild,"bpf","deny");probe(outside,"bpf","allow")
	t.Setenv(hostPerfScopeEnv,child)
	guarded("refuse:required perf policy absent or invalid")
	t.Setenv(hostPerfScopeEnv,scope)
	guarded("allowed")
	// Keep the BPF contract enabled; change only the perf admission parent
	// check directly so the preexisting BPF contract cannot mask this case.
	if _,err:=hostPerfAdmission(outside);err==nil||!strings.Contains(err.Error(),"outside protected subtree"){t.Fatalf("wrong perf placement accepted: %v",err)}
	if actual,err:=verifyHostPerfPolicy(scope);err!=nil||actual!=e{t.Fatalf("perf policy lost: %v %v",actual,err)}
	if err:=removeHostPerfPolicy(scope);err!=nil{t.Fatal(err)}
	removed=true
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){t.Fatal("perf pin retained")}
	if _,err:=verifyHostPerfPolicy(scope);err==nil{t.Fatal("removed perf policy verified")}
	for _,cg:=range []string{scope,child,deep,newChild,outside}{probe(cg,"perf","allow")}
	if actual,err:=verifyHostBPFSubtreePolicy(scope);err!=nil||actual!=bpf{t.Fatalf("existing BPF policy altered: %v %v",actual,err)}
	probe(newChild,"bpf","deny");probe(outside,"bpf","allow")
	guarded("refuse:required perf policy absent or invalid")
	t.Log("KERNEL PROOF: perf protected subtree denied before event creation, sibling allowed, owned perf removal restored perf controls while existing BPF denial remained")
}
