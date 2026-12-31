//go:build linux

package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const hostBPFSubtreeScopeEnv = "GAVEL_AGENT_BPF_SUBTREE_SCOPE"
const hostBPFSubtreePinRoot = "/sys/fs/bpf/gavel-host-bpf-subtree"
const hostBPFSubtreeMount = "/sys/fs/cgroup"
const hostBPFSubtreeMaxDepth = 64

type hostBPFSubtreeIdentity struct {
	ID, Device uint64
	Level int
}

// Only a full host cgroup2 mount is supported. A delegated/bind-mounted
// subtree, ambiguous mount or private cgroup namespace is not a supported
// basis for deriving an absolute kernel ancestor level. Trusted host PID1,
// mount namespace, operator and cgroup lifetime are explicit assumptions.
func hostBPFSubtreeMountValid(raw string)error{
	matches:=0
	for _,line:=range strings.Split(raw,"\n"){
		fields:=strings.Fields(line)
		if len(fields)<6||fields[4]!=hostBPFSubtreeMount{continue}
		matches++
		sep:=-1
		for i:=6;i<len(fields);i++{if fields[i]=="-"{sep=i;break}}
		if fields[3]!="/"||sep<0||sep+3>=len(fields)||fields[sep+1]!="cgroup2"{
			return fmt.Errorf("unsupported cgroup2 mount root or type")
		}
	}
	if matches!=1{return fmt.Errorf("full unique host cgroup2 mount required")}
	return nil
}

func hostBPFSubtreeHostView()error{
	var self,init unix.Stat_t
	if err:=unix.Stat("/proc/self/ns/cgroup",&self);err!=nil{return err}
	if err:=unix.Stat("/proc/1/ns/cgroup",&init);err!=nil{return err}
	if self.Dev!=init.Dev||self.Ino!=init.Ino{return fmt.Errorf("host cgroup namespace required")}
	f,err:=os.Open("/proc/self/mountinfo");if err!=nil{return err};defer f.Close()
	raw,err:=io.ReadAll(io.LimitReader(f,(4<<20)+1))
	if err!=nil||len(raw)>4<<20{return fmt.Errorf("host mount inventory unavailable or oversized")}
	return hostBPFSubtreeMountValid(string(raw))
}

func hostBPFSubtreeScope(cg string)(hostBPFSubtreeIdentity,error){
	var zero hostBPFSubtreeIdentity
	if !filepath.IsAbs(cg)||filepath.Clean(cg)!=cg{return zero,fmt.Errorf("canonical non-root cgroup required")}
	rel,err:=filepath.Rel(hostBPFSubtreeMount,cg)
	if err!=nil||rel=="."||rel==".."||strings.HasPrefix(rel,"../"){return zero,fmt.Errorf("scope outside host cgroup mount")}
	level:=len(strings.Split(rel,"/"))
	if level<1||level>hostBPFSubtreeMaxDepth{return zero,fmt.Errorf("unsupported subtree depth")}
	if err:=hostBPFSubtreeHostView();err!=nil{return zero,err}
	id,err:=hostDeviceScope(cg);if err!=nil||id==0{return zero,fmt.Errorf("subtree scope unavailable: %v",err)}
	var root,st unix.Stat_t
	if err:=unix.Stat(hostBPFSubtreeMount,&root);err!=nil{return zero,err}
	if err:=unix.Stat(cg,&st);err!=nil||st.Ino!=id||st.Dev!=root.Dev{return zero,fmt.Errorf("subtree hierarchy identity mismatch")}
	// Validate every edge of the full mount's actual filesystem hierarchy,
	// not a lexical path prefix; reject nested mounts/aliases.
	fd,err:=unix.Open(cg,unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)
	if err!=nil{return zero,err};defer unix.Close(fd)
	if err:=verifyHostBPFAncestorFD(fd,hostBPFSubtreeIdentity{root.Ino,uint64(root.Dev),0},level);err!=nil{return zero,err}
	return hostBPFSubtreeIdentity{id,uint64(st.Dev),level},nil
}

// Walk actual parent directory descriptors on the cgroup2 filesystem.
// A path prefix alone never establishes membership. expectedDistance >=0
// requires that exact number of edges; -1 permits any bounded ancestor.
func verifyHostBPFAncestorFD(fd int,ancestor hostBPFSubtreeIdentity,expectedDistance int)error{
	current,err:=unix.FcntlInt(uintptr(fd),unix.F_DUPFD_CLOEXEC,0)
	if err!=nil{return err}
	defer func(){unix.Close(current)}()
	for depth:=0;depth<=hostBPFSubtreeMaxDepth;depth++{
		var st unix.Stat_t
		var fs unix.Statfs_t
		if err:=unix.Fstat(current,&st);err!=nil{return err}
		if err:=unix.Fstatfs(current,&fs);err!=nil||fs.Type!=unix.CGROUP2_SUPER_MAGIC||uint64(st.Dev)!=ancestor.Device{return fmt.Errorf("outside protected subtree filesystem")}
		if st.Ino==ancestor.ID{
			if expectedDistance>=0&&depth!=expectedDistance{return fmt.Errorf("subtree hierarchy level mismatch")}
			return nil
		}
		next,err:=unix.Openat(current,"..",unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)
		if err!=nil{return err}
		unix.Close(current);current=next
	}
	return fmt.Errorf("outside protected subtree or unsupported hierarchy depth")
}

// Kernel helper returns the actual cgroup ID at an absolute hierarchy
// level. This matches the root itself and every descendant (including
// future children), without registration, maps or a userspace PID list.
// Preserve any previous nonzero LSM return before our own operation test.
func hostBPFSubtreeInstructions(scope hostBPFSubtreeIdentity,offset int16)asm.Instructions{
	return asm.Instructions{
		asm.LoadMem(asm.R0,asm.R1,offset,asm.DWord),
		asm.JNE.Imm(asm.R0,0,"return"),
		asm.LoadMem(asm.R2,asm.R1,0,asm.DWord),
		asm.JNE.Imm(asm.R2,0,"allow"),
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

func verifyHostBPFSubtreeTag(scope hostBPFSubtreeIdentity,offset int16,tag string)error{
	raw,err:=hex.DecodeString(tag)
	if err!=nil||len(raw)!=8||tag=="0000000000000000"||scope.ID==0||scope.Level<1||scope.Level>hostBPFSubtreeMaxDepth{return fmt.Errorf("invalid BPF subtree tag or scope")}
	ins:=hostBPFSubtreeInstructions(scope,offset)
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	if err:=ins.Marshal(io.Discard,order);err!=nil{return err}
	match,err:=ins.HasTag(tag,order)
	if err!=nil{return err}
	if !match{return fmt.Errorf("BPF subtree scope/level/operation tag mismatch: actual=%q",tag)}
	return nil
}

func hostBPFSubtreePin(cg string,create bool)(string,hostBPFSubtreeIdentity,error){
	return hostScopedLSMPin(cg,hostBPFSubtreePinRoot,create)
}

func hostScopedLSMPin(cg,root string,create bool)(string,hostBPFSubtreeIdentity,error){
	var zero hostBPFSubtreeIdentity
	scope,err:=hostBPFSubtreeScope(cg);if err!=nil{return "",zero,err}
	if err:=validateTrustedDirectoryChain("/sys/fs/bpf");err!=nil{return "",zero,err}
	var fs unix.Statfs_t
	if err:=unix.Statfs("/sys/fs/bpf",&fs);err!=nil||uint64(fs.Type)!=uint64(unix.BPF_FS_MAGIC){return "",zero,fmt.Errorf("bpffs required")}
	if create {if err:=os.Mkdir(root,0700);err!=nil&&!os.IsExist(err){return "",zero,err}}
	if err:=validateTrustedDirectoryChain(root);err!=nil{return "",zero,err}
	info,err:=os.Lstat(root)
	if err!=nil||info.Mode().Perm()!=0700{return "",zero,fmt.Errorf("invalid BPF subtree pin root")}
	return filepath.Join(root,strconv.FormatUint(scope.ID,10)),scope,nil
}

func verifyHostBPFSubtreeLink(l link.Link,scope hostBPFSubtreeIdentity,target uint32,offset int16)(hostLSMEvidence,error){
	return verifyHostBPFLinkTag(l,target,func(tag string)error{return verifyHostBPFSubtreeTag(scope,offset,tag)})
}

func installHostBPFSubtreePolicy(cg string)(hostLSMEvidence,error){
	pin,scope,err:=hostBPFSubtreePin(cg,true);if err!=nil{return hostLSMEvidence{},err}
	f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return hostLSMEvidence{},err};defer f.Close()
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){return hostLSMEvidence{},fmt.Errorf("refusing existing or inaccessible BPF subtree policy")}
	target,offset,err:=discoverHostBPFMap();if err!=nil{return hostLSMEvidence{},err}
	if err:=rlimit.RemoveMemlock();err!=nil{return hostLSMEvidence{},err}
	p,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"gavel_sub_deny",Type:ebpf.LSM,AttachType:ebpf.AttachLSMMac,AttachTo:hostBPFMapHook,License:"GPL",Instructions:hostBPFSubtreeInstructions(scope,offset)})
	if err!=nil{return hostLSMEvidence{},fmt.Errorf("BPF subtree load (ancestor helper required): %w",err)};defer p.Close()
	if actual,err:=hostBPFSubtreeScope(cg);err!=nil||actual!=scope{return hostLSMEvidence{},fmt.Errorf("BPF subtree identity changed")}
	l,err:=link.AttachLSM(link.LSMOptions{Program:p});if err!=nil{return hostLSMEvidence{},err};defer l.Close()
	e,err:=verifyHostBPFSubtreeLink(l,scope,target,offset);if err!=nil{return hostLSMEvidence{},err}
	pi,err:=p.Info();if err!=nil{return hostLSMEvidence{},err}
	pid,ok:=pi.ID();if !ok||pid!=e.Program{return hostLSMEvidence{},fmt.Errorf("subtree program not owned")}
	if err:=l.Pin(pin);err!=nil{return hostLSMEvidence{},err}
	return e,nil
}

func verifyHostBPFSubtreePolicy(cg string)(hostLSMEvidence,error){
	pin,scope,err:=hostBPFSubtreePin(cg,false);if err!=nil{return hostLSMEvidence{},err}
	target,offset,err:=discoverHostBPFMap();if err!=nil{return hostLSMEvidence{},err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return hostLSMEvidence{},err};defer l.Close()
	e,err:=verifyHostBPFSubtreeLink(l,scope,target,offset);if err!=nil{return hostLSMEvidence{},err}
	if actual,err:=hostBPFSubtreeScope(cg);err!=nil||actual!=scope{return hostLSMEvidence{},fmt.Errorf("BPF subtree identity changed during verification")}
	return e,nil
}

func removeHostBPFSubtreePolicy(cg string)error{
	pin,scope,err:=hostBPFSubtreePin(cg,false);if err!=nil{return err}
	f,err:=openEmptyHostBPFMapScope(cg,scope.ID);if err!=nil{return err};defer f.Close()
	target,offset,err:=discoverHostBPFMap();if err!=nil{return err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err}
	e,err:=verifyHostBPFSubtreeLink(l,scope,target,offset)
	if err!=nil{return errors.Join(err,l.Close())}
	if err:=os.Remove(pin);err!=nil{return errors.Join(err,l.Close())}
	if err:=l.Close();err!=nil{return err}
	return verifyHostLSMProbeGone(e)
}

type hostBPFSubtreeAdmissionState struct{
	path string
	scope hostBPFSubtreeIdentity
	evidence hostLSMEvidence
	parent hostBPFSubtreeIdentity
}

func hostBPFSubtreeAdmission(parent string)(*hostBPFSubtreeAdmissionState,error){
	raw,set:=os.LookupEnv(hostBPFSubtreeScopeEnv)
	if !set{return nil,nil}
	// Keep leaf compatibility: simultaneous distinct contracts are not a
	// supported way to authorize descendant admission.
	if _,leaf:=os.LookupEnv(hostBPFMapScopeEnv);leaf{return nil,fmt.Errorf("conflicting exact-leaf and subtree contracts")}
	scope,err:=hostBPFSubtreeScope(raw);if err!=nil{return nil,err}
	e,err:=verifyHostBPFSubtreePolicy(raw);if err!=nil{return nil,fmt.Errorf("required subtree policy absent or invalid: %w",err)}
	p,err:=hostBPFSubtreeScope(parent);if err!=nil{return nil,err}
	s:=&hostBPFSubtreeAdmissionState{raw,scope,e,p}
	if err:=s.verifyPlacement(parent,nil);err!=nil{return nil,err}
	return s,nil
}

func guardedHostBPFSubtreeAdmission()(*hostBPFSubtreeAdmissionState,error){
	if _,set:=os.LookupEnv(hostBPFSubtreeScopeEnv);!set{return nil,nil}
	parent,ok:=resolveLinuxCgroupPath();if !ok{return nil,fmt.Errorf("subtree admission parent unavailable")}
	return hostBPFSubtreeAdmission(parent)
}

func(s *hostBPFSubtreeAdmissionState)verifyPlacement(parent string,child *os.File)error{
	return s.verifyPlacementWith(parent,child,verifyHostBPFSubtreePolicy)
}

func(s *hostBPFSubtreeAdmissionState)verifyPlacementWith(parent string,child *os.File,verify func(string)(hostLSMEvidence,error))error{
	if actual,err:=hostBPFSubtreeScope(s.path);err!=nil||actual!=s.scope{return fmt.Errorf("subtree scope changed")}
	if actual,err:=hostBPFSubtreeScope(parent);err!=nil||actual!=s.parent{return fmt.Errorf("subtree admission parent changed")}
	e,err:=verify(s.path)
	if err!=nil||e!=s.evidence{return fmt.Errorf("required subtree policy identity changed or unavailable: %v",err)}
	fd,err:=unix.Open(parent,unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)
	if err!=nil{return err};defer unix.Close(fd)
	var st unix.Stat_t
	if err:=unix.Fstat(fd,&st);err!=nil||st.Ino!=s.parent.ID||uint64(st.Dev)!=s.parent.Device{return fmt.Errorf("subtree parent descriptor mismatch")}
	distance:=s.parent.Level-s.scope.Level
	if distance<0{return fmt.Errorf("outside protected subtree")}
	if err:=verifyHostBPFAncestorFD(fd,s.scope,distance);err!=nil{return fmt.Errorf("outside protected subtree: %w",err)}
	if child!=nil{
		if err:=verifyHostBPFAncestorFD(int(child.Fd()),s.parent,1);err!=nil{return fmt.Errorf("child is not inside verified admission parent: %w",err)}
		if err:=verifyHostBPFAncestorFD(int(child.Fd()),s.scope,distance+1);err!=nil{return fmt.Errorf("child is outside protected subtree: %w",err)}
	}
	return nil
}
