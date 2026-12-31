//go:build linux

package main

import (
 "encoding/binary"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "runtime"

 "github.com/cilium/ebpf"
 "github.com/cilium/ebpf/asm"
 "github.com/cilium/ebpf/btf"
 "github.com/cilium/ebpf/link"
 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

const hostSetnsScopeEnv="GAVEL_AGENT_SETNS_SCOPE"

// Linux x86 syscall wrappers are explicitly marked ALLOW_ERROR_INJECTION.
// The v7.0 verifier permits BPF_MODIFY_RETURN at such targets. Runtime
// load/attach/readback remains mandatory. Common x32 setns uses x64 wrapper;
// ia32 dispatch is separate. Require BOTH even if compat is disabled, and
// refuse other architectures rather than silently leave an entry uncovered.
var hostSetnsHooks=[2]string{"__x64_sys_setns","__ia32_sys_setns"}
var hostSetnsRoots=[2]string{"/sys/fs/bpf/gavel-host-setns-native","/sys/fs/bpf/gavel-host-setns-compat"}

type hostSetnsEvidence [2]hostLSMEvidence

func hostSetnsReturnOffset(fn *btf.Func,name string)(int16,error){
 if fn==nil||fn.Name!=name||(name!=hostSetnsHooks[0]&&name!=hostSetnsHooks[1]){return 0,fmt.Errorf("wrong setns entry")}
 p,ok:=btf.UnderlyingType(fn.Type).(*btf.FuncProto)
 if !ok||p==nil||len(p.Params)!=1{return 0,fmt.Errorf("unsupported setns wrapper arity")}
 ret,ok:=btf.UnderlyingType(p.Return).(*btf.Int)
 if !ok||ret==nil||ret.Size!=8||ret.Encoding!=btf.Signed{return 0,fmt.Errorf("unsupported setns wrapper return ABI")}
 ptr,ok:=btf.UnderlyingType(p.Params[0].Type).(*btf.Pointer)
 if !ok||ptr==nil{return 0,fmt.Errorf("unsupported setns wrapper argument")}
 regs,ok:=btf.UnderlyingType(ptr.Target).(*btf.Struct)
 if !ok||regs==nil||regs.Name!="pt_regs"{return 0,fmt.Errorf("unsupported setns wrapper register ABI")}
 return 8,nil
}

func discoverHostSetns()([2]uint32,error){
 var ids [2]uint32
 if runtime.GOARCH!="amd64"{return ids,fmt.Errorf("setns policy requires supported amd64 native and compat wrappers")}
 if os.Geteuid()!=0||!hostLSMPrivilege(readEffectiveCapabilityMask()){return ids,fmt.Errorf("missing trusted operator BPF privileges")}
 // Keep the same existing active BPF LSM capability prerequisite.
 if _,_,err:=discoverHostUserNS();err!=nil{return ids,fmt.Errorf("existing LSM capability: %w",err)}
 spec,err:=btf.LoadSpec(hostLSMBTFPath)
 if err!=nil{return ids,err}
 for i,name:=range hostSetnsHooks{
  var fn *btf.Func
  if err:=spec.TypeByName(name,&fn);err!=nil{return ids,fmt.Errorf("required running-kernel setns entry %s: %w",name,err)}
  if _,err:=hostSetnsReturnOffset(fn,name);err!=nil{return ids,fmt.Errorf("%s: %w",name,err)}
  id,err:=spec.TypeID(fn);if err!=nil||id==0{return ids,fmt.Errorf("missing target identity %s",name)}
  ids[i]=uint32(id)
 }
 if ids[0]==ids[1]{return ids,fmt.Errorf("ambiguous setns targets")}
 return ids,nil
}

// Only an early denial of setns, never an injected successful operation.
// Preserve prior nonzero returns. No syscall argument or target namespace
// data is dereferenced. All setns requests from this scope are denied.
func hostSetnsInstructions(scope hostBPFSubtreeIdentity)asm.Instructions{
 return hostUserNSInstructions(scope,8)
}

func verifyHostSetnsTag(scope hostBPFSubtreeIdentity,tag string)error{
 raw,err:=hex.DecodeString(tag)
 if err!=nil||len(raw)!=8||tag=="0000000000000000"||scope.ID==0||scope.Level<1||scope.Level>hostBPFSubtreeMaxDepth{return fmt.Errorf("invalid setns policy scope or tag")}
 ins:=hostSetnsInstructions(scope)
 order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
 if err:=ins.Marshal(io.Discard,order);err!=nil{return err}
 ok,err:=ins.HasTag(tag,order)
 if err!=nil{return err};if !ok{return fmt.Errorf("setns policy scope/level tag mismatch")}
 return nil
}

func verifyHostSetnsLink(l link.Link,scope hostBPFSubtreeIdentity,target uint32)(hostLSMEvidence,error){
 return verifyHostTracingLinkTag(l,target,ebpf.AttachModifyReturn,ebpf.Tracing,func(tag string)error{return verifyHostSetnsTag(scope,tag)})
}

func hostSetnsPins(cg string,create bool)([2]string,hostBPFSubtreeIdentity,error){
 var pins [2]string
 var scope hostBPFSubtreeIdentity
 for i,root:=range hostSetnsRoots{
  pin,s,err:=hostScopedLSMPin(cg,root,create)
  if err!=nil{return pins,scope,err}
  if i==0{scope=s}else if scope!=s{return pins,scope,fmt.Errorf("setns scope changed")}
  pins[i]=pin
 }
 return pins,scope,nil
}

func installHostSetnsPolicy(cg string)(e hostSetnsEvidence,resultErr error){
 pins,scope,err:=hostSetnsPins(cg,true);if err!=nil{return e,err}
 f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return e,err};defer f.Close()
 for _,pin:=range pins{if _,err:=os.Lstat(pin);!os.IsNotExist(err){return e,fmt.Errorf("refusing existing or inaccessible setns policy")}}
 targets,err:=discoverHostSetns();if err!=nil{return e,err}
 if err:=rlimit.RemoveMemlock();err!=nil{return e,err}
 var progs [2]*ebpf.Program
 var links [2]link.Link
 var pinned [2]bool
 defer func(){
  // Root serializes lifecycle in empty trusted scope. Roll back only
  // pins successfully created by this call, and only after readback.
  if resultErr!=nil{
   for i:=range pins{
    if !pinned[i]{continue}
    l,err:=link.LoadPinnedLink(pins[i],nil)
    if err!=nil{resultErr=errors.Join(resultErr,err);continue}
    actual,err:=verifyHostSetnsLink(l,scope,targets[i])
    if err!=nil||actual!=e[i]{resultErr=errors.Join(resultErr,fmt.Errorf("retain unverified setns rollback pin: %v",err),l.Close());continue}
    resultErr=errors.Join(resultErr,os.Remove(pins[i]),l.Close())
   }
  }
  for i:=range links{
   if links[i]!=nil{resultErr=errors.Join(resultErr,links[i].Close())}
   if progs[i]!=nil{resultErr=errors.Join(resultErr,progs[i].Close())}
  }
 }()
 for i,name:=range hostSetnsHooks{
  p,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"gavel_setns",Type:ebpf.Tracing,AttachType:ebpf.AttachModifyReturn,AttachTo:name,License:"GPL",Instructions:hostSetnsInstructions(scope)})
  if err!=nil{return e,fmt.Errorf("setns modify-return load %s: %w",name,err)}
  progs[i]=p
  l,err:=link.AttachTracing(link.TracingOptions{Program:p,AttachType:ebpf.AttachModifyReturn})
  if err!=nil{return e,fmt.Errorf("setns modify-return attach %s: %w",name,err)}
  links[i]=l
  ev,err:=verifyHostSetnsLink(l,scope,targets[i]);if err!=nil{return e,err}
  pi,err:=p.Info();if err!=nil{return e,err}
  pid,ok:=pi.ID();if !ok||pid!=ev.Program{return e,fmt.Errorf("setns program not owned")}
  e[i]=ev
 }
 if e[0].Link==e[1].Link||e[0].Program==e[1].Program{return e,fmt.Errorf("setns links not distinct")}
 if current,err:=hostBPFSubtreeScope(cg);err!=nil||current!=scope{return e,fmt.Errorf("setns scope changed")}
 for i,l:=range links{
  if err:=l.Pin(pins[i]);err!=nil{return e,err}
  pinned[i]=true
 }
 actual,err:=verifyHostSetnsPolicy(cg)
 if err!=nil||actual!=e{return e,fmt.Errorf("setns complete readback mismatch: %v",err)}
 return e,nil
}

func verifyHostSetnsPolicy(cg string)(e hostSetnsEvidence,err error){
 pins,scope,err:=hostSetnsPins(cg,false);if err!=nil{return e,err}
 targets,err:=discoverHostSetns();if err!=nil{return e,err}
 for i,pin:=range pins{
  l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return e,err}
  ev,err:=verifyHostSetnsLink(l,scope,targets[i])
  if err=errors.Join(err,l.Close());err!=nil{return e,err}
  e[i]=ev
 }
 if e[0].Link==e[1].Link||e[0].Program==e[1].Program{return e,fmt.Errorf("setns links not distinct")}
 if current,err:=hostBPFSubtreeScope(cg);err!=nil||current!=scope{return e,fmt.Errorf("setns scope changed during readback")}
 return e,nil
}

func removeHostSetnsPolicy(cg string)error{
 pins,scope,err:=hostSetnsPins(cg,false);if err!=nil{return err}
 f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return err};defer f.Close()
 expected,err:=verifyHostSetnsPolicy(cg);if err!=nil{return err}
 // Verify BOTH before removing either. Interrupted removal leaves the
 // incomplete contract fail-closed for admission, not a valid policy.
 var links [2]link.Link
 defer func(){for _,l:=range links{if l!=nil{l.Close()}}}()
 for i,pin:=range pins{
  l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err};links[i]=l
  actual,err:=verifyHostSetnsLink(l,scope,expected[i].Target);if err!=nil||actual!=expected[i]{return fmt.Errorf("setns removal identity changed: %v",err)}
 }
 for i,pin:=range pins{
  if err:=os.Remove(pin);err!=nil{return err}
  if err:=links[i].Close();err!=nil{return err};links[i]=nil
  if err:=verifyHostLSMProbeGone(expected[i]);err!=nil{return err}
 }
 return nil
}

type hostSetnsAdmissionState struct{
 placement hostBPFSubtreeAdmissionState
 evidence hostSetnsEvidence
}

func hostSetnsAdmission(parent string)(*hostSetnsAdmissionState,error){
 raw,set:=os.LookupEnv(hostSetnsScopeEnv);if !set{return nil,nil}
 scope,err:=hostBPFSubtreeScope(raw);if err!=nil{return nil,err}
 e,err:=verifyHostSetnsPolicy(raw);if err!=nil{return nil,fmt.Errorf("required setns policy absent or invalid: %w",err)}
 p,err:=hostBPFSubtreeScope(parent);if err!=nil{return nil,err}
 s:=&hostSetnsAdmissionState{hostBPFSubtreeAdmissionState{raw,scope,e[0],p},e}
 if err:=s.verifyPlacement(parent,nil);err!=nil{return nil,err}
 return s,nil
}

func(s *hostSetnsAdmissionState)verifyPlacement(parent string,child *os.File)error{
 return s.placement.verifyPlacementWith(parent,child,func(cg string)(hostLSMEvidence,error){
  e,err:=verifyHostSetnsPolicy(cg)
  if err!=nil||e!=s.evidence{return hostLSMEvidence{},fmt.Errorf("required setns policy pair changed: %v",err)}
  return e[0],nil
 })
}

func guardedHostSetnsAdmission()(*hostSetnsAdmissionState,error){
 if _,set:=os.LookupEnv(hostSetnsScopeEnv);!set{return nil,nil}
 parent,ok:=resolveLinuxCgroupPath();if !ok{return nil,fmt.Errorf("setns admission parent unavailable")}
 return hostSetnsAdmission(parent)
}
