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

	"github.com/cilium/ebpf/link"
)

func TestHostBPFSubtreeContract(t *testing.T){
	good:="23 22 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
	if err:=hostBPFSubtreeMountValid(good);err!=nil{t.Fatal(err)}
	for _,bad:=range []string{"",strings.Replace(good," / /"," /partial /",1),strings.Replace(good,"cgroup2","tmpfs",1),good+good}{
		if err:=hostBPFSubtreeMountValid(bad);err==nil{t.Fatal("accepted incompatible mount")}
	}
	scope:=hostBPFSubtreeIdentity{ID:0x123456789,Device:42,Level:3}
	ins:=hostBPFSubtreeInstructions(scope,32)
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	if err:=ins.Marshal(io.Discard,order);err!=nil{t.Fatal(err)}
	tag,err:=ins.Tag(order);if err!=nil{t.Fatal(err)}
	if err:=verifyHostBPFSubtreeTag(scope,32,tag);err!=nil{t.Fatal(err)}
	wrong:=scope;wrong.ID++
	if verifyHostBPFSubtreeTag(wrong,32,tag)==nil{t.Fatal("wrong ID accepted")}
	wrong=scope;wrong.Level++
	if verifyHostBPFSubtreeTag(wrong,32,tag)==nil{t.Fatal("wrong level accepted")}
	if verifyHostBPFSubtreeTag(scope,24,tag)==nil||verifyHostBPFMapTag(scope.ID,32,tag)==nil{t.Fatal("wrong ABI or exact-leaf policy accepted")}
	if ins[1].Reference()!="return"||ins[len(ins)-1].Symbol()!="return"{t.Fatal("prior LSM return must be preserved")}
	for _,entry:=range guardedWorkloadEnvironment([]string{hostBPFSubtreeScopeEnv+"=/scope",hostBPFMapScopeEnv+"=/leaf",hostLSMCapabilityEnv+"=required","PATH=/bin"}){
		if entry!="PATH=/bin"{t.Fatalf("host contract leaked: %s",entry)}
	}
}

func TestKernelHostBPFSubtreePolicy(t *testing.T){
	if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
	if os.Geteuid()!=0{t.Fatal("requires root")}
	parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("missing cgroup parent")}
	makeChild:=func(parent string)string{
		cg,err:=os.MkdirTemp(parent,"gavel-subtree-proof-");if err!=nil{t.Fatal(err)}
		t.Cleanup(func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}})
		return cg
	}
	scope,outside:=makeChild(parent),makeChild(parent)
	existing:=makeChild(scope)
	deep:=makeChild(existing)
	exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
	probe:=func(cg,want string){
		t.Helper()
		f,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer f.Close()
		cmd:=exec.Command(exe,"-test.run=^TestHostBPFMapCreateProbe$","-test.v","--","gavel-bpf-map-fixture",cg,want)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
		cmd.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(f.Fd())}
		out,err:=cmd.CombinedOutput()
		if err!=nil||!strings.Contains(string(out),"PASS: TestHostBPFMapCreateProbe")||!strings.Contains(string(out),fmt.Sprintf("capeff=%x result=%s",readEffectiveCapabilityMask(),want)){t.Fatalf("subtree operation control: %v %s",err,out)}
		t.Log(string(out))
	}
	// Existing descendants, root and sibling have identical credentials.
	for _,cg:=range []string{scope,existing,deep,outside}{probe(cg,"allow")}
	t.Setenv(hostBPFSubtreeScopeEnv,scope)
	guarded:=prepareGuardedDevicePrecedenceFixture(t,scope,exe)
	guarded("refuse:required subtree policy absent or invalid")
	e,err:=installHostBPFSubtreePolicy(scope);if err!=nil{t.Fatal(err)}
	removed:=false
	defer func(){if !removed{if err:=removeHostBPFSubtreePolicy(scope);err!=nil{t.Errorf("owned subtree cleanup: %v",err)}}}()
	if _,err:=installHostBPFSubtreePolicy(scope);err==nil{t.Fatal("overwrote immutable subtree policy")}
	if actual,err:=verifyHostBPFSubtreePolicy(scope);err!=nil||actual!=e{t.Fatalf("live subtree pin: %v %v",actual,err)}
	pin,id,err:=hostBPFSubtreePin(scope,false);if err!=nil{t.Fatal(err)}
	target,offset,err:=discoverHostBPFMap();if err!=nil{t.Fatal(err)}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{t.Fatal(err)}
	wrong:=id;wrong.Level++
	_,wrongErr:=verifyHostBPFSubtreeLink(l,wrong,target,offset)
	if err:=l.Close();err!=nil{t.Fatal(err)}
	if wrongErr==nil||!strings.Contains(wrongErr.Error(),"tag mismatch"){t.Fatalf("wrong hierarchy level accepted: %v",wrongErr)}
	t.Logf("KERNEL PROOF: subtree scope=%s ID=%d level=%d BTF=%d program=%d link=%d",scope,id.ID,id.Level,e.Target,e.Program,e.Link)
	newChild:=makeChild(deep)
	// Existing and new descendants all denied by kernel, not an inventory.
	for _,cg:=range []string{scope,existing,deep,newChild}{probe(cg,"deny")}
	probe(outside,"allow")
	// A verified policy on a different hierarchy cannot authorize placement.
	t.Setenv("GAVEL_CGROUP_PATH",outside)
	guarded("refuse:outside protected subtree")
	t.Setenv("GAVEL_CGROUP_PATH",scope)
	t.Setenv(hostBPFSubtreeScopeEnv,existing)
	guarded("refuse:required subtree policy absent or invalid")
	t.Setenv(hostBPFSubtreeScopeEnv,scope)
	guarded("allowed")
	if actual,err:=verifyHostBPFSubtreePolicy(scope);err!=nil||actual!=e{t.Fatalf("subtree policy lost after authorized guarded launch: %v %v",actual,err)}
	probe(newChild,"deny")
	// A deeper existing admission parent is also covered by actual ancestry.
	t.Setenv("GAVEL_CGROUP_PATH",existing)
	guardedDescendant:=prepareGuardedDevicePrecedenceFixture(t,existing,exe)
	guardedDescendant("allowed")
	probe(outside,"allow")
	if err:=removeHostBPFSubtreePolicy(scope);err!=nil{t.Fatal(err)}
	removed=true
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){t.Fatal("owned subtree pin retained")}
	for _,cg:=range []string{scope,existing,deep,newChild,outside}{probe(cg,"allow")}
	guardedDescendant("refuse:required subtree policy absent or invalid")
	t.Log("KERNEL PROOF: root, existing descendants and new deeper child denied before effect; sibling retained access; valid guarded placement permitted; owned removal restored controls")
}
