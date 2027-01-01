//go:build linux

package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const hostUserNSScopeEnv = "GAVEL_AGENT_USERNS_SCOPE"
const hostUserNSPinRoot = "/sys/fs/bpf/gavel-host-userns"
const hostUserNSHook = "userns_create"

// Linux userns_create LSM hook has a const struct cred pointer argument
// and signed int return. Resolve bounded BTF wrappers; no guessed ABI.
func hostUserNSReturnOffset(fn *btf.Func)(int16,error){
	if fn==nil||fn.Name!="bpf_lsm_"+hostUserNSHook{return 0,fmt.Errorf("unexpected user namespace hook")}
	p,ok:=btf.UnderlyingType(fn.Type).(*btf.FuncProto)
	if !ok||p==nil||len(p.Params)!=1{return 0,fmt.Errorf("unsupported user namespace hook arity")}
	isInt:=func(t btf.Type)bool{
		v,ok:=btf.UnderlyingType(t).(*btf.Int)
		return ok&&v!=nil&&v.Size==4&&v.Encoding==btf.Signed
	}
	if !isInt(p.Return){return 0,fmt.Errorf("unsupported user namespace hook return ABI")}
	ptr,ok:=btf.UnderlyingType(p.Params[0].Type).(*btf.Pointer)
	if !ok||ptr==nil{return 0,fmt.Errorf("unsupported user namespace credential pointer ABI")}
	cred,ok:=btf.UnderlyingType(ptr.Target).(*btf.Struct)
	if !ok||cred==nil||cred.Name!="cred"{return 0,fmt.Errorf("unsupported user namespace credential type")}
	return 8,nil
}

func discoverHostUserNS()(uint32,int16,error){
	var offset int16
	id,err:=discoverHostLSMTarget(hostUserNSHook,func(fn *btf.Func)error{
		var err error
		offset,err=hostUserNSReturnOffset(fn)
		return err
	})
	return id,offset,err
}

// Deny userns_create requests from this exact verified subtree before
// namespace allocation. Does not mediate setns or non-user namespace types.
 // The instruction shape matches perf, but the live BTF hook target is
// independently verified. Identical tags alone cannot identify the hook.
func hostUserNSInstructions(scope hostBPFSubtreeIdentity,offset int16)asm.Instructions{
	return asm.Instructions{
		asm.LoadMem(asm.R0,asm.R1,offset,asm.DWord),
		asm.JNE.Imm(asm.R0,0,"return"),
		asm.Mov.Imm(asm.R1,int32(scope.Level)),
		asm.FnGetCurrentAncestorCgroupId.Call(),
		asm.LoadImm(asm.R1,int64(scope.ID),asm.DWord),
		asm.JNE.Reg(asm.R0,asm.R1,"allow"),
		asm.Mov.Imm(asm.R0,-int32(unix.EUCLEAN)),
		asm.Return(),
		asm.Mov.Imm(asm.R0,0).WithSymbol("allow"),
		asm.Return().WithSymbol("return"),
	}
}

func verifyHostUserNSTag(scope hostBPFSubtreeIdentity,offset int16,tag string)error{
	raw,err:=hex.DecodeString(tag)
	if err!=nil||len(raw)!=8||tag=="0000000000000000"||scope.ID==0||scope.Level<1||scope.Level>hostBPFSubtreeMaxDepth{return fmt.Errorf("invalid user namespace policy tag or scope")}
	ins:=hostUserNSInstructions(scope,offset)
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	if err:=ins.Marshal(io.Discard,order);err!=nil{return err}
	match,err:=ins.HasTag(tag,order)
	if err!=nil{return err}
	if !match{return fmt.Errorf("user namespace policy scope/level tag mismatch: %q",tag)}
	return nil
}

func verifyHostUserNSLink(l link.Link,scope hostBPFSubtreeIdentity,target uint32,offset int16)(hostLSMEvidence,error){
	return verifyHostBPFLinkTag(l,target,func(tag string)error{return verifyHostUserNSTag(scope,offset,tag)})
}

func installHostUserNSPolicy(cg string)(hostLSMEvidence,error){
	pin,scope,err:=hostScopedLSMPin(cg,hostUserNSPinRoot,true);if err!=nil{return hostLSMEvidence{},err}
	f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return hostLSMEvidence{},err};defer f.Close()
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){return hostLSMEvidence{},fmt.Errorf("refusing existing or inaccessible user namespace policy")}
	target,offset,err:=discoverHostUserNS();if err!=nil{return hostLSMEvidence{},err}
	if err:=rlimit.RemoveMemlock();err!=nil{return hostLSMEvidence{},err}
	p,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"gavel_ns_deny",Type:ebpf.LSM,AttachType:ebpf.AttachLSMMac,AttachTo:hostUserNSHook,License:"GPL",Instructions:hostUserNSInstructions(scope,offset)})
	if err!=nil{return hostLSMEvidence{},fmt.Errorf("user namespace LSM load: %w",err)};defer p.Close()
	if actual,err:=hostBPFSubtreeScope(cg);err!=nil||actual!=scope{return hostLSMEvidence{},fmt.Errorf("user namespace scope identity changed")}
	l,err:=link.AttachLSM(link.LSMOptions{Program:p});if err!=nil{return hostLSMEvidence{},fmt.Errorf("user namespace LSM attach: %w",err)};defer l.Close()
	e,err:=verifyHostUserNSLink(l,scope,target,offset);if err!=nil{return hostLSMEvidence{},err}
	pi,err:=p.Info();if err!=nil{return hostLSMEvidence{},err}
	pid,ok:=pi.ID();if !ok||pid!=e.Program{return hostLSMEvidence{},fmt.Errorf("user namespace program not owned")}
	if err:=l.Pin(pin);err!=nil{return hostLSMEvidence{},err}
	return e,nil
}

func verifyHostUserNSPolicy(cg string)(hostLSMEvidence,error){
	pin,scope,err:=hostScopedLSMPin(cg,hostUserNSPinRoot,false);if err!=nil{return hostLSMEvidence{},err}
	target,offset,err:=discoverHostUserNS();if err!=nil{return hostLSMEvidence{},err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return hostLSMEvidence{},err};defer l.Close()
	e,err:=verifyHostUserNSLink(l,scope,target,offset);if err!=nil{return hostLSMEvidence{},err}
	if actual,err:=hostBPFSubtreeScope(cg);err!=nil||actual!=scope{return hostLSMEvidence{},fmt.Errorf("user namespace scope changed during readback")}
	return e,nil
}

func removeHostUserNSPolicy(cg string)error{
	pin,scope,err:=hostScopedLSMPin(cg,hostUserNSPinRoot,false);if err!=nil{return err}
	f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return err};defer f.Close()
	target,offset,err:=discoverHostUserNS();if err!=nil{return err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err}
	e,err:=verifyHostUserNSLink(l,scope,target,offset)
	if err!=nil{return errors.Join(err,l.Close())}
	if err:=os.Remove(pin);err!=nil{return errors.Join(err,l.Close())}
	if err:=l.Close();err!=nil{return err}
	return verifyHostLSMProbeGone(e)
}

func hostUserNSAdmission(parent string)(*hostBPFSubtreeAdmissionState,error){
	raw,set:=os.LookupEnv(hostUserNSScopeEnv)
	if !set{return nil,nil}
	scope,err:=hostBPFSubtreeScope(raw);if err!=nil{return nil,err}
	e,err:=verifyHostUserNSPolicy(raw);if err!=nil{return nil,fmt.Errorf("required user namespace policy absent or invalid: %w",err)}
	p,err:=hostBPFSubtreeScope(parent);if err!=nil{return nil,err}
	s:=&hostBPFSubtreeAdmissionState{raw,scope,e,p}
	if err:=s.verifyPlacementWith(parent,nil,verifyHostUserNSPolicy);err!=nil{return nil,err}
	return s,nil
}

func guardedHostUserNSAdmission()(*hostBPFSubtreeAdmissionState,error){
	if _,set:=os.LookupEnv(hostUserNSScopeEnv);!set{return nil,nil}
	parent,ok:=resolveLinuxCgroupPath();if !ok{return nil,fmt.Errorf("user namespace admission parent unavailable")}
	return hostUserNSAdmission(parent)
}
