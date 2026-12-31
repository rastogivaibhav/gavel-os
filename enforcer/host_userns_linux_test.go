//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func TestHostUserNSABIAndTag(t *testing.T){
	i:=&btf.Int{Name:"int",Size:4,Encoding:btf.Signed}
	cred:=&btf.Struct{Name:"cred"}
	arg:=&btf.Pointer{Target:&btf.Const{Type:cred}}
	proto:=&btf.FuncProto{Return:i,Params:[]btf.FuncParam{{Type:&btf.Typedef{Name:"arg_alias",Type:arg}}}}
	fn:=&btf.Func{Name:"bpf_lsm_userns_create",Type:proto}
	if off,err:=hostUserNSReturnOffset(fn);err!=nil||off!=8{t.Fatalf("valid hook: %d %v",off,err)}
	for _,bad:=range []btf.Type{i,cred,&btf.Pointer{Target:&btf.Struct{Name:"other"}},&btf.Pointer{Target:i}}{
		proto.Params[0].Type=bad
		if _,err:=hostUserNSReturnOffset(fn);err==nil{t.Fatal("incompatible user namespace ABI accepted")}
	}
	proto.Params[0].Type=arg
	proto.Return=&btf.Int{Size:4,Encoding:btf.Unsigned}
	if _,err:=hostUserNSReturnOffset(fn);err==nil{t.Fatal("wrong return accepted")}
	proto.Return=i
	proto.Params=nil
	if _,err:=hostUserNSReturnOffset(fn);err==nil{t.Fatal("missing arg accepted")}
	scope:=hostBPFSubtreeIdentity{ID:123456789,Device:42,Level:2}
	ins:=hostUserNSInstructions(scope,8)
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	if err:=ins.Marshal(io.Discard,order);err!=nil{t.Fatal(err)}
	tag,err:=ins.Tag(order);if err!=nil{t.Fatal(err)}
	if err:=verifyHostUserNSTag(scope,8,tag);err!=nil{t.Fatal(err)}
	wrong:=scope;wrong.ID++
	if verifyHostUserNSTag(wrong,8,tag)==nil{t.Fatal("wrong ID accepted")}
	wrong=scope;wrong.Level++
	if verifyHostUserNSTag(wrong,8,tag)==nil||verifyHostUserNSTag(scope,16,tag)==nil{t.Fatal("wrong level or ABI accepted")}
	if ins[1].Reference()!="return"||ins[len(ins)-1].Symbol()!="return"{t.Fatal("prior denial not preserved")}
	if got:=guardedWorkloadEnvironment([]string{hostUserNSScopeEnv+"=/scope","PATH=/bin"});len(got)!=1||got[0]!="PATH=/bin"{t.Fatal("user namespace contract leaked")}
}

// Single-threaded CPython process, already atomically placed in the
// selected cgroup. One unshare(CLONE_NEWUSER) call, no mapping writes,
// nested exec, mounts, host access or credential changes outside this
// short-lived process. No Go runtime thread-count ambiguity.
const userNSFixtureScript = `import ctypes, os, sys
expected = sys.argv[1]
with open("/proc/self/cgroup") as f:
    placement = f.read().strip()
if placement != "0::/" + expected or os.geteuid() != 0:
    raise RuntimeError("incorrect fixture placement or credentials")
with open("/proc/self/status") as f:
    cap = next(line.split()[1] for line in f if line.startswith("CapEff:"))
before = os.stat("/proc/self/ns/user")
libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
ctypes.set_errno(0)
rc = libc.unshare(0x10000000)
err = ctypes.get_errno()
after = os.stat("/proc/self/ns/user")
print("USERNS_RESULT uid=0 capeff=%x errno=%d rc=%d before=%d:%d after=%d:%d" % (
    int(cap,16),err,rc,before.st_dev,before.st_ino,after.st_dev,after.st_ino), flush=True)
`

func TestKernelHostUserNSSubtreePolicy(t *testing.T){
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("missing cgroup parent")}
	makeChild:=func(parent string)string{
		cg,err:=os.MkdirTemp(parent,"gavel-userns-proof-");if err!=nil{t.Fatal(err)}
		t.Cleanup(func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}})
		return cg
	}
	scope,outside:=makeChild(parent),makeChild(parent)
	child:=makeChild(scope)
	deep:=makeChild(child)
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	// Record the actual initial namespace identity from the supervisor.
	var initial unix.Stat_t
	if err:=unix.Stat("/proc/self/ns/user",&initial);err!=nil{t.Fatal(err)}
	initialID:=fmt.Sprintf("%d:%d",initial.Dev,initial.Ino)
	probeNS:=func(cg string,denied bool){
		t.Helper()
		rel,err:=filepath.Rel("/sys/fs/cgroup",cg);if err!=nil{t.Fatal(err)}
		f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
		cmd:=exec.Command("/usr/bin/python3","-I","-S","-c",userNSFixtureScript,rel)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
		cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
		out,err:=cmd.CombinedOutput()
		if err!=nil{t.Fatalf("user namespace operation: %v %s",err,out)}
		prefix:=fmt.Sprintf("USERNS_RESULT uid=0 capeff=%x ",readEffectiveCapabilityMask())
		line:=strings.TrimSpace(string(out))
		if !strings.HasPrefix(line,prefix){t.Fatalf("fixture privilege or output mismatch: %s",out)}
		fields:=strings.Fields(strings.TrimPrefix(line,prefix))
		if len(fields)!=4||!strings.HasPrefix(fields[0],"errno=")||!strings.HasPrefix(fields[1],"rc=")||fields[2]!="before="+initialID||!strings.HasPrefix(fields[3],"after="){
			t.Fatalf("namespace identity/result unavailable: %s",out)
		}
		n,err:=strconv.Atoi(strings.TrimPrefix(fields[0],"errno="));if err!=nil{t.Fatal(err)}
		after:=strings.TrimPrefix(fields[3],"after=")
		parts:=strings.Split(after,":")
		if len(parts)!=2{t.Fatal("invalid namespace identity")}
		for _,part:=range parts{v,err:=strconv.ParseUint(part,10,64);if err!=nil||v==0{t.Fatalf("invalid namespace identity: %s",after)}}
		if denied{
			if n!=int(unix.EUCLEAN)||fields[1]!="rc=-1"||after!=initialID{t.Fatalf("expected exact denial without namespace transition: %s",out)}
		}else{
			if n!=0||fields[1]!="rc=0"||after==initialID{t.Fatalf("positive user namespace creation unavailable: %s",out)}
		}
		t.Logf("KERNEL PROOF: userns scope=%s denied=%t %s",cg,denied,line)
	}
	probeOther:=func(cg,kind,want string){
		t.Helper()
		name,fixture:="TestHostPerfOpenProbe","gavel-perf-fixture"
		if kind=="bpf"{name,fixture="TestHostBPFMapCreateProbe","gavel-bpf-map-fixture"}
		f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
		cmd:=exec.Command(exe,"-test.run=^"+name+"$","-test.v","--",fixture,cg,want)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
		cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
		out,err:=cmd.CombinedOutput()
		if err!=nil||!strings.Contains(string(out),"PASS: "+name)||!strings.Contains(string(out),fmt.Sprintf("capeff=%x result=%s",readEffectiveCapabilityMask(),want)){t.Fatalf("coexisting %s control: %v %s",kind,err,out)}
		t.Log(string(out))
	}
	for _,cg:=range []string{scope,child,deep,outside}{probeNS(cg,false)}
	for _,kind:=range []string{"bpf","perf"}{probeOther(deep,kind,"allow");probeOther(outside,kind,"allow")}
	bpf,err:=installHostBPFSubtreePolicy(scope);if err!=nil{t.Fatal(err)}
	defer func(){if err:=removeHostBPFSubtreePolicy(scope);err!=nil{t.Error(err)}}()
	perf,err:=installHostPerfPolicy(scope);if err!=nil{t.Fatal(err)}
	defer func(){if err:=removeHostPerfPolicy(scope);err!=nil{t.Error(err)}}()
	for _,kind:=range []string{"bpf","perf"}{probeOther(deep,kind,"deny");probeOther(outside,kind,"allow")}
	probeNS(deep,false)
	t.Setenv(hostBPFSubtreeScopeEnv,scope)
	t.Setenv(hostPerfScopeEnv,scope)
	t.Setenv(hostUserNSScopeEnv,scope)
	guarded:=prepareGuardedDevicePrecedenceFixture(t,scope,exe)
	guarded("refuse:required user namespace policy absent or invalid")
	e,err:=installHostUserNSPolicy(scope);if err!=nil{t.Fatal(err)}
	removed:=false
	defer func(){if !removed{if err:=removeHostUserNSPolicy(scope);err!=nil{t.Error(err)}}}()
	if _,err:=installHostUserNSPolicy(scope);err==nil{t.Fatal("overwrote user namespace policy")}
	if actual,err:=verifyHostUserNSPolicy(scope);err!=nil||actual!=e{t.Fatalf("user namespace readback: %v %v",actual,err)}
	for _,other:=range []hostLSMEvidence{bpf,perf}{if other.Link==e.Link||other.Program==e.Program||other.Target==e.Target{t.Fatal("LSM policy identities not distinct")}}
	pin,id,err:=hostScopedLSMPin(scope,hostUserNSPinRoot,false);if err!=nil{t.Fatal(err)}
	target,offset,err:=discoverHostUserNS();if err!=nil{t.Fatal(err)}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{t.Fatal(err)}
	wrong:=id;wrong.Level++
	_,wrongErr:=verifyHostUserNSLink(l,wrong,target,offset)
	_,foreignErr:=verifyHostUserNSLink(l,id,perf.Target,offset)
	if err:=l.Close();err!=nil{t.Fatal(err)}
	if wrongErr==nil||!strings.Contains(wrongErr.Error(),"tag mismatch")||foreignErr==nil{t.Fatalf("wrong scope or hook accepted: %v %v",wrongErr,foreignErr)}
	t.Logf("KERNEL PROOF: userns scope=%d level=%d target=%d program=%d link=%d",id.ID,id.Level,e.Target,e.Program,e.Link)
	newChild:=makeChild(deep)
	for _,cg:=range []string{scope,child,deep,newChild}{probeNS(cg,true)}
	probeNS(outside,false)
	for _,kind:=range []string{"bpf","perf"}{probeOther(newChild,kind,"deny");probeOther(outside,kind,"allow")}
	t.Setenv(hostUserNSScopeEnv,child)
	guarded("refuse:required user namespace policy absent or invalid")
	t.Setenv(hostUserNSScopeEnv,scope)
	guarded("allowed")
	if _,err:=hostUserNSAdmission(outside);err==nil||!strings.Contains(err.Error(),"outside protected subtree"){t.Fatalf("wrong user namespace placement accepted: %v",err)}
	if actual,err:=verifyHostUserNSPolicy(scope);err!=nil||actual!=e{t.Fatalf("user namespace policy lost: %v %v",actual,err)}
	if err:=removeHostUserNSPolicy(scope);err!=nil{t.Fatal(err)}
	removed=true
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){t.Fatal("user namespace pin retained")}
	if _,err:=verifyHostUserNSPolicy(scope);err==nil{t.Fatal("removed policy verified")}
	for _,cg:=range []string{scope,child,deep,newChild,outside}{probeNS(cg,false)}
	if actual,err:=verifyHostBPFSubtreePolicy(scope);err!=nil||actual!=bpf{t.Fatalf("existing BPF policy altered: %v %v",actual,err)}
	if actual,err:=verifyHostPerfPolicy(scope);err!=nil||actual!=perf{t.Fatalf("existing perf policy altered: %v %v",actual,err)}
	for _,kind:=range []string{"bpf","perf"}{probeOther(newChild,kind,"deny");probeOther(outside,kind,"allow")}
	guarded("refuse:required user namespace policy absent or invalid")
	var after unix.Stat_t
	if err:=unix.Stat("/proc/self/ns/user",&after);err!=nil||after.Dev!=initial.Dev||after.Ino!=initial.Ino{t.Fatalf("supervisor user namespace changed: %v",err)}
	t.Log("KERNEL PROOF: user namespace creation denied before identity transition; outside allowed; removal restored controls while BPF/perf retained")
}
