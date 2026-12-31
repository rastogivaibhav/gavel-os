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

const hostPerfScopeEnv = "GAVEL_AGENT_PERF_SCOPE"
const hostPerfPinRoot = "/sys/fs/bpf/gavel-host-perf"
const hostPerfHook = "perf_event_open"

// Linux perf_event_open LSM hook has one signed int argument and int return.
// Resolve bounded BTF wrappers; no guessed offsets or alternate hook.
func hostPerfReturnOffset(fn *btf.Func)(int16,error){
	if fn==nil||fn.Name!="bpf_lsm_"+hostPerfHook{return 0,fmt.Errorf("unexpected perf hook")}
	p,ok:=btf.UnderlyingType(fn.Type).(*btf.FuncProto)
	if !ok||p==nil||len(p.Params)!=1{return 0,fmt.Errorf("unsupported perf hook arity")}
	isInt:=func(t btf.Type)bool{
		v,ok:=btf.UnderlyingType(t).(*btf.Int)
		return ok&&v!=nil&&v.Size==4&&v.Encoding==btf.Signed
	}
	if !isInt(p.Return)||!isInt(p.Params[0].Type){return 0,fmt.Errorf("unsupported perf hook integer ABI")}
	return 8,nil
}

func discoverHostPerf()(uint32,int16,error){
	var offset int16
	id,err:=discoverHostLSMTarget(hostPerfHook,func(fn *btf.Func)error{
		var err error
		offset,err=hostPerfReturnOffset(fn)
		return err
	})
	return id,offset,err
}

// Deny all perf_event_open hook requests from this exact verified subtree.
// The hook runs before event creation. This is not mediation of already
// open event descriptors, subsequent reads/writes, or other kernel APIs.
func hostPerfInstructions(scope hostBPFSubtreeIdentity,offset int16)asm.Instructions{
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

func verifyHostPerfTag(scope hostBPFSubtreeIdentity,offset int16,tag string)error{
	raw,err:=hex.DecodeString(tag)
	if err!=nil||len(raw)!=8||tag=="0000000000000000"||scope.ID==0||scope.Level<1||scope.Level>hostBPFSubtreeMaxDepth{return fmt.Errorf("invalid perf policy tag or scope")}
	ins:=hostPerfInstructions(scope,offset)
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	if err:=ins.Marshal(io.Discard,order);err!=nil{return err}
	match,err:=ins.HasTag(tag,order)
	if err!=nil{return err}
	if !match{return fmt.Errorf("perf policy scope/level tag mismatch: %q",tag)}
	return nil
}

func verifyHostPerfLink(l link.Link,scope hostBPFSubtreeIdentity,target uint32,offset int16)(hostLSMEvidence,error){
	return verifyHostBPFLinkTag(l,target,func(tag string)error{return verifyHostPerfTag(scope,offset,tag)})
}

func installHostPerfPolicy(cg string)(hostLSMEvidence,error){
	pin,scope,err:=hostScopedLSMPin(cg,hostPerfPinRoot,true);if err!=nil{return hostLSMEvidence{},err}
	f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return hostLSMEvidence{},err};defer f.Close()
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){return hostLSMEvidence{},fmt.Errorf("refusing existing or inaccessible perf policy")}
	target,offset,err:=discoverHostPerf();if err!=nil{return hostLSMEvidence{},err}
	if err:=rlimit.RemoveMemlock();err!=nil{return hostLSMEvidence{},err}
	p,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"gavel_perf_deny",Type:ebpf.LSM,AttachType:ebpf.AttachLSMMac,AttachTo:hostPerfHook,License:"GPL",Instructions:hostPerfInstructions(scope,offset)})
	if err!=nil{return hostLSMEvidence{},fmt.Errorf("perf LSM load: %w",err)};defer p.Close()
	if actual,err:=hostBPFSubtreeScope(cg);err!=nil||actual!=scope{return hostLSMEvidence{},fmt.Errorf("perf scope identity changed")}
	l,err:=link.AttachLSM(link.LSMOptions{Program:p});if err!=nil{return hostLSMEvidence{},fmt.Errorf("perf LSM attach: %w",err)};defer l.Close()
	e,err:=verifyHostPerfLink(l,scope,target,offset);if err!=nil{return hostLSMEvidence{},err}
	pi,err:=p.Info();if err!=nil{return hostLSMEvidence{},err}
	pid,ok:=pi.ID();if !ok||pid!=e.Program{return hostLSMEvidence{},fmt.Errorf("perf program not owned")}
	if err:=l.Pin(pin);err!=nil{return hostLSMEvidence{},err}
	return e,nil
}

func verifyHostPerfPolicy(cg string)(hostLSMEvidence,error){
	pin,scope,err:=hostScopedLSMPin(cg,hostPerfPinRoot,false);if err!=nil{return hostLSMEvidence{},err}
	target,offset,err:=discoverHostPerf();if err!=nil{return hostLSMEvidence{},err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return hostLSMEvidence{},err};defer l.Close()
	e,err:=verifyHostPerfLink(l,scope,target,offset);if err!=nil{return hostLSMEvidence{},err}
	if actual,err:=hostBPFSubtreeScope(cg);err!=nil||actual!=scope{return hostLSMEvidence{},fmt.Errorf("perf scope changed during readback")}
	return e,nil
}

func removeHostPerfPolicy(cg string)error{
	pin,scope,err:=hostScopedLSMPin(cg,hostPerfPinRoot,false);if err!=nil{return err}
	f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return err};defer f.Close()
	target,offset,err:=discoverHostPerf();if err!=nil{return err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err}
	e,err:=verifyHostPerfLink(l,scope,target,offset)
	if err!=nil{return errors.Join(err,l.Close())}
	if err:=os.Remove(pin);err!=nil{return errors.Join(err,l.Close())}
	if err:=l.Close();err!=nil{return err}
	return verifyHostLSMProbeGone(e)
}

func hostPerfAdmission(parent string)(*hostBPFSubtreeAdmissionState,error){
	raw,set:=os.LookupEnv(hostPerfScopeEnv)
	if !set{return nil,nil}
	scope,err:=hostBPFSubtreeScope(raw);if err!=nil{return nil,err}
	e,err:=verifyHostPerfPolicy(raw);if err!=nil{return nil,fmt.Errorf("required perf policy absent or invalid: %w",err)}
	p,err:=hostBPFSubtreeScope(parent);if err!=nil{return nil,err}
	s:=&hostBPFSubtreeAdmissionState{raw,scope,e,p}
	if err:=s.verifyPlacementWith(parent,nil,verifyHostPerfPolicy);err!=nil{return nil,err}
	return s,nil
}

func guardedHostPerfAdmission()(*hostBPFSubtreeAdmissionState,error){
	if _,set:=os.LookupEnv(hostPerfScopeEnv);!set{return nil,nil}
	parent,ok:=resolveLinuxCgroupPath();if !ok{return nil,fmt.Errorf("perf admission parent unavailable")}
	return hostPerfAdmission(parent)
}
