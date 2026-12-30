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
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func TestHostBPFMapABIAndTag(t *testing.T){
	i:=&btf.Int{Name:"int",Size:4,Encoding:btf.Signed}
	p:=&btf.FuncProto{Return:i,Params:[]btf.FuncParam{
		{Type:i},{Type:&btf.Pointer{Target:&btf.Union{Name:"bpf_attr"}}},{Type:&btf.Int{Size:4,Encoding:btf.Unsigned}},
	}}
	fn:=&btf.Func{Name:"bpf_lsm_bpf",Type:p}
	if off,err:=hostBPFMapReturnOffset(fn);err!=nil||off!=24{t.Fatalf("three-arg hook: %d %v",off,err)}
	p.Params=append(p.Params,btf.FuncParam{Type:&btf.Int{Size:1,Encoding:btf.Bool}})
	if off,err:=hostBPFMapReturnOffset(fn);err!=nil||off!=32{t.Fatalf("four-arg hook: %d %v",off,err)}
	p.Params[3].Type=i
	if _,err:=hostBPFMapReturnOffset(fn);err==nil{t.Fatal("accepted incompatible kernel flag")}
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	ins:=hostBPFMapInstructions(0x123456789,32,int32(unix.EUCLEAN))
	if err:=ins.Marshal(io.Discard,order);err!=nil{t.Fatal(err)}
	tag,err:=ins.Tag(order);if err!=nil{t.Fatal(err)}
	if err:=verifyHostBPFMapTag(0x123456789,32,tag);err!=nil{t.Fatal(err)}
	if err:=verifyHostBPFMapTag(0x123456788,32,tag);err==nil{t.Fatal("wrong exact scope accepted")}
	if err:=verifyHostBPFMapTag(0x123456789,24,tag);err==nil{t.Fatal("wrong ABI accepted")}
	for _,bad:=range []string{"","0000000000000000","wrong"}{if verifyHostBPFMapTag(0x123456789,32,bad)==nil{t.Fatal("invalid tag accepted")}}
	if ins[0].OpCode!=asm.LoadMem(asm.R0,asm.R1,32,asm.DWord).OpCode||ins[1].Reference()!="return"||ins[len(ins)-1].Symbol()!="return"{t.Fatal("prior LSM result must return before own decision")}
}

func TestHostBPFMapWrappedABI(t *testing.T){
	signed:=&btf.Int{Name:"int",Size:4,Encoding:btf.Signed}
	size:=&btf.Int{Name:"unsigned int",Size:4,Encoding:btf.Unsigned}
	boolean:=&btf.Int{Name:"_Bool",Size:1,Encoding:btf.Bool}
	wrap:=func(v btf.Type)btf.Type{return &btf.Typedef{Name:"fixture_alias",Type:&btf.Const{Type:v}}}
	proto:=&btf.FuncProto{Return:wrap(signed),Params:[]btf.FuncParam{
		{Type:wrap(signed)},
		{Type:wrap(&btf.Pointer{Target:wrap(&btf.Union{Name:"bpf_attr"})})},
		{Type:wrap(size)},
		{Name:"kernel",Type:&btf.Typedef{Name:"bool",Type:boolean}},
	}}
	fn:=&btf.Func{Name:"bpf_lsm_bpf",Type:wrap(proto)}
	for _,flag:=range []btf.Type{boolean,&btf.Typedef{Name:"bool",Type:boolean},wrap(boolean)}{
		proto.Params[3].Type=flag
		if off,err:=hostBPFMapReturnOffset(fn);err!=nil||off!=32{t.Fatalf("valid wrapped ABI: offset=%d err=%v",off,err)}
	}
	cycle:=&btf.Typedef{Name:"cycle"}
	cycle.Type=cycle
	for _,tc:=range []struct{name string; typ btf.Type}{
		{"signed",wrap(signed)},
		{"unsigned byte",wrap(&btf.Int{Size:1,Encoding:btf.Unsigned})},
		{"wrong bool size",wrap(&btf.Int{Size:4,Encoding:btf.Bool})},
		{"enum",wrap(&btf.Enum{Name:"bool",Size:1})},
		{"pointer",wrap(&btf.Pointer{Target:boolean})},
		{"cycle",cycle},
		{"nil underlying",&btf.Typedef{Name:"empty"}},
	}{
		t.Run(tc.name,func(t *testing.T){
			proto.Params[3].Type=tc.typ
			if off,err:=hostBPFMapReturnOffset(fn);err==nil||off!=0||!strings.Contains(err.Error(),"kernel flag ABI"){t.Fatalf("accepted incompatible ABI: %d %v",off,err)}
		})
	}
	proto.Params[3].Type=wrap(boolean)
	for _,mutate:=range []func(*btf.FuncProto){
		func(p *btf.FuncProto){p.Return=wrap(size)},
		func(p *btf.FuncProto){p.Params[0].Type=wrap(size)},
		func(p *btf.FuncProto){p.Params[1].Type=wrap(&btf.Pointer{Target:wrap(&btf.Union{Name:"foreign"})})},
		func(p *btf.FuncProto){p.Params[2].Type=wrap(signed)},
		func(p *btf.FuncProto){p.Params=append(p.Params,btf.FuncParam{Type:boolean})},
	}{
		p:=*proto
		p.Params=append([]btf.FuncParam(nil),proto.Params...)
		mutate(&p)
		if off,err:=hostBPFMapReturnOffset(&btf.Func{Name:"bpf_lsm_bpf",Type:&p});err==nil||off!=0{t.Fatalf("accepted incompatible wrapped prototype: %d %v",off,err)}
	}
}

func TestHostBPFMapAdmissionContract(t *testing.T){
	for _,tc:=range []struct{raw string;set bool;calls int;want string}{
		{"",false,0,""},{"",true,0,"invalid"},{"relative",true,0,"invalid"},
		{"/sys/fs/cgroup",true,0,"invalid"},{"/sys/fs/cgroup/x",true,1,"descendant admission"},
	}{
		calls:=0
		err:=checkHostBPFMapAdmission(tc.raw,tc.set,func(string)(hostLSMEvidence,error){calls++;return hostLSMEvidence{7,8,9},nil})
		if calls!=tc.calls||(tc.want==""&&err!=nil)||(tc.want!=""&&(err==nil||!strings.Contains(err.Error(),tc.want))){t.Fatalf("contract %q: %v calls=%d",tc.raw,err,calls)}
	}
	for _,probe:=range []func(string)(hostLSMEvidence,error){
		func(string)(hostLSMEvidence,error){return hostLSMEvidence{},errors.New("fixture missing")},
		func(string)(hostLSMEvidence,error){return hostLSMEvidence{},nil},
	}{
		if err:=checkHostBPFMapAdmission("/sys/fs/cgroup/x",true,probe);err==nil{t.Fatal("missing or invalid evidence accepted")}
	}
}

// Independent process with identical credentials in every phase. One
// harmless ARRAY map, no attachment, pin, privileged data or lasting effect.
func TestHostBPFMapCreateProbe(t *testing.T){
	args:=os.Args
	if len(args)<4||args[len(args)-3]!="gavel-bpf-map-fixture"{t.Skip("synthetic fixture")}
	cg,want:=args[len(args)-2],args[len(args)-1]
	placement,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
	rel,err:=filepath.Rel("/sys/fs/cgroup",cg)
	if err!=nil||strings.TrimSpace(string(placement))!="0::/"+rel||os.Geteuid()!=0{t.Fatalf("unexpected fixture scope/identity: %q",placement)}
	// Raw command, not a library feature probe that might create additional
	// maps and obscure the observed errno of this single operation.
	attr:=[5]uint32{2,4,4,1,0}
	fd,_,errno:=unix.Syscall(unix.SYS_BPF,0,uintptr(unsafe.Pointer(&attr[0])),uintptr(unsafe.Sizeof(attr)))
	if want=="deny"{
		if errno==0{unix.Close(int(fd));t.Fatal("protected map created")}
		if errno!=unix.EUCLEAN{t.Fatalf("expected exact LSM denial EUCLEAN, got %v",errno)}
	}else{
		if errno!=0{t.Fatalf("positive map creation failed: %v",errno)}
		if err:=unix.Close(int(fd));err!=nil{t.Fatal(err)}
	}
	t.Logf("KERNEL PROOF: unregistered map-create placement=%s uid=%d capeff=%x result=%s errno=%d",strings.TrimSpace(string(placement)),os.Geteuid(),readEffectiveCapabilityMask(),want,errno)
}

func TestKernelHostBPFMapPolicy(t *testing.T){
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("requires authorized isolated VM")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("missing cgroup parent")}
	makeLeaf:=func()string{
		cg,err:=os.MkdirTemp(parent,"gavel-bpf-proof-");if err!=nil{t.Fatal(err)}
		t.Cleanup(func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}})
		return cg
	}
	inside,outside:=makeLeaf(),makeLeaf()
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	probe:=func(cg,want string){
		t.Helper()
		f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
		cmd:=exec.Command(exe,"-test.run=^TestHostBPFMapCreateProbe$","-test.v","--","gavel-bpf-map-fixture",cg,want)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
		cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
		out,err:=cmd.CombinedOutput()
		if err!=nil||!strings.Contains(string(out),"PASS: TestHostBPFMapCreateProbe"){t.Fatalf("map probe %s: %v %s",want,err,out)}
		if !strings.Contains(string(out),fmt.Sprintf("capeff=%x result=%s",readEffectiveCapabilityMask(),want)){t.Fatal("fixture privilege changed")}
		t.Log(string(out))
	}
	probe(inside,"allow");probe(outside,"allow")
	marker:=filepath.Join(t.TempDir(),"unexpected")
	t.Setenv(hostBPFMapScopeEnv,inside)
	refuse:=func(want string){
		t.Helper()
		err:=runGuardedAgent([]string{"/usr/bin/touch",marker})
		if err==nil||!strings.Contains(err.Error(),want){t.Fatalf("guarded prerequisite: %v",err)}
		if _,err:=os.Lstat(marker);!os.IsNotExist(err){t.Fatal("refused guarded launch executed")}
		_,err=hostAdmissionCommand(hostAdmissionRequest{})
		if err==nil||!strings.Contains(err.Error(),want){t.Fatalf("systemd prerequisite: %v",err)}
	}
	refuse("required BPF map policy absent or invalid")
	e,err:=installHostBPFMapPolicy(inside);if err!=nil{t.Fatal(err)}
	removed:=false
	defer func(){if !removed{if err:=removeHostBPFMapPolicy(inside);err!=nil{t.Errorf("owned policy cleanup: %v",err)}}}()
	if _,err:=installHostBPFMapPolicy(inside);err==nil{t.Fatal("overwrote live policy")}
	actual,err:=verifyHostBPFMapPolicy(inside);if err!=nil||actual!=e{t.Fatalf("persistent exact policy readback: %v %v",actual,err)}
	t.Logf("KERNEL PROOF: persistent BPF LSM link=%d program=%d target=%d exact leaf=%s",e.Link,e.Program,e.Target,inside)
	// Verify real attached program against another scope, not merely a
	// missing path. Exact leaf pins cannot authorize a descendant launch.
	pin,_,err:=hostBPFMapPin(inside,false);if err!=nil{t.Fatal(err)}
	otherID,err:=hostBPFMapScope(outside);if err!=nil{t.Fatal(err)}
	if err:=verifyHostBPFMapWrongScope(pin,otherID);err==nil||!strings.Contains(err.Error(),"tag mismatch"){t.Fatalf("wrong scope accepted: %v",err)}
	t.Setenv(hostBPFMapScopeEnv,outside)
	refuse("required BPF map policy absent or invalid")
	t.Setenv(hostBPFMapScopeEnv,inside)
	refuse("cannot authorize descendant admission")
	probe(inside,"deny");probe(outside,"allow")
	if err:=removeHostBPFMapPolicy(inside);err!=nil{t.Fatal(err)}
	removed=true
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){t.Fatal("owned pin retained")}
	if _,err:=verifyHostBPFMapPolicy(inside);err==nil{t.Fatal("removed policy verified")}
	probe(inside,"allow");probe(outside,"allow")
	t.Log("KERNEL PROOF: exact BPF_MAP_CREATE denied before effect independently of launcher/registration; outside scope allowed; owned removal restored positive control")
}

func verifyHostBPFMapWrongScope(pin string,scope uint64)error{
	target,offset,err:=discoverHostBPFMap();if err!=nil{return err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err};defer l.Close()
	_,err=verifyHostBPFMapLink(l,scope,target,offset)
	return err
}
