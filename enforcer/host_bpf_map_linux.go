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
	"path/filepath"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const hostBPFMapScopeEnv = "GAVEL_AGENT_BPF_MAP_SCOPE"
const hostBPFMapPinRoot = "/sys/fs/bpf/gavel-host-bpf-map"
const hostBPFMapHook = "bpf"

// The signed return follows the original hook arguments. Accept only the
// two known kernel ABIs, never guess the chaining-return slot.
func hostBPFMapReturnOffset(fn *btf.Func) (int16, error) {
	if fn == nil || fn.Name != "bpf_lsm_bpf" { return 0, fmt.Errorf("wrong BPF LSM hook") }
	p, ok := btf.UnderlyingType(fn.Type).(*btf.FuncProto)
	if !ok || p==nil || (len(p.Params)!=3 && len(p.Params)!=4) { return 0, fmt.Errorf("unsupported BPF hook ABI") }
	intType := func(t btf.Type, enc btf.IntEncoding, size uint32) bool {
		v, ok := btf.UnderlyingType(t).(*btf.Int)
		return ok && v != nil && v.Encoding==enc && v.Size==size
	}
	if !intType(p.Return,btf.Signed,4) || !intType(p.Params[0].Type,btf.Signed,4) || !intType(p.Params[2].Type,btf.Unsigned,4) {
		return 0, fmt.Errorf("unsupported BPF hook integer ABI")
	}
	ptr,ok:=btf.UnderlyingType(p.Params[1].Type).(*btf.Pointer)
	if !ok || ptr==nil { return 0,fmt.Errorf("unsupported BPF hook attr ABI") }
	u,ok:=btf.UnderlyingType(ptr.Target).(*btf.Union)
	if !ok || u==nil || u.Name!="bpf_attr" { return 0,fmt.Errorf("unsupported BPF hook attr ABI") }
	if len(p.Params)==4 && !intType(p.Params[3].Type,btf.Bool,1) {
		return 0,fmt.Errorf("unsupported BPF hook kernel flag ABI: %s", describeHostBPFMapFlag(p.Params[3]))
	}
	return int16(8*len(p.Params)),nil
}

// Do not recursively format arbitrary BTF graphs: malformed typedef cycles
// must remain a bounded rejection. Report the concrete wrapper and underlying
// integer properties without guessing what an incompatible type means.
func describeHostBPFMapFlag(param btf.FuncParam) string {
	underlying:=btf.UnderlyingType(param.Type)
	wrapperName:=""
	if alias,ok:=param.Type.(*btf.Typedef);ok && alias!=nil { wrapperName=alias.Name }
	detail:=fmt.Sprintf("param=%q wrapper=%T wrapper_name=%q underlying=%T",param.Name,param.Type,wrapperName,underlying)
	if v,ok:=underlying.(*btf.Int);ok && v!=nil {
		detail+=fmt.Sprintf(" integer=%q size=%d encoding=%s(%d)",v.Name,v.Size,v.Encoding,v.Encoding)
	}
	return detail
}

func discoverHostBPFMap() (uint32,int16,error) {
	var offset int16
	id,err:=discoverHostLSMTarget(hostBPFMapHook,func(fn *btf.Func)error{
		if p,ok:=btf.UnderlyingType(fn.Type).(*btf.FuncProto);ok && p!=nil && len(p.Params)==4 {
			log.Printf("BPF hook observed kernel flag: %s",describeHostBPFMapFlag(p.Params[3]))
		}
		var err error
		offset,err=hostBPFMapReturnOffset(fn)
		return err
	})
	return id,offset,err
}

// Immutable exact cgroup ID and command BPF_MAP_CREATE (0). Return any
// previous BPF LSM denial unchanged, and otherwise deny only this command
// in the selected leaf. No registration, userspace classification or map.
func hostBPFMapInstructions(scope uint64, offset int16, errno int32) asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(asm.R0,asm.R1,offset,asm.DWord),
		asm.JNE.Imm(asm.R0,0,"return"),
		asm.LoadMem(asm.R2,asm.R1,0,asm.DWord),
		asm.JNE.Imm(asm.R2,0,"allow"),
		asm.FnGetCurrentCgroupId.Call(),
		asm.LoadImm(asm.R1,int64(scope),asm.DWord),
		asm.JNE.Reg(asm.R0,asm.R1,"allow"),
		asm.Mov.Imm(asm.R0,-errno),
		asm.Return(),
		asm.Mov.Imm(asm.R0,0).WithSymbol("allow"),
		asm.Return().WithSymbol("return"),
	}
}

func hostBPFMapScope(cg string) (uint64,error) {
	if !filepath.IsAbs(cg)||filepath.Clean(cg)!=cg||cg=="/sys/fs/cgroup" { return 0,fmt.Errorf("canonical non-root cgroup required") }
	id,err:=hostDeviceScope(cg)
	if err!=nil||id==0 { return 0,fmt.Errorf("BPF map scope unavailable: %v",err) }
	entries,err:=os.ReadDir(cg)
	if err!=nil { return 0,err }
	for _,entry:=range entries { if entry.IsDir() { return 0,fmt.Errorf("BPF map policy requires an exact leaf cgroup") } }
	return id,nil
}

func hostBPFMapPin(cg string,create bool)(string,uint64,error){
	id,err:=hostBPFMapScope(cg);if err!=nil{return "",0,err}
	if err:=validateTrustedDirectoryChain("/sys/fs/bpf");err!=nil{return "",0,err}
	var fs unix.Statfs_t
	if err:=unix.Statfs("/sys/fs/bpf",&fs);err!=nil||uint64(fs.Type)!=uint64(unix.BPF_FS_MAGIC){return "",0,fmt.Errorf("bpffs required")}
	if create {
		if err:=os.Mkdir(hostBPFMapPinRoot,0700);err!=nil&&!os.IsExist(err){return "",0,err}
	}
	if err:=validateTrustedDirectoryChain(hostBPFMapPinRoot);err!=nil{return "",0,err}
	info,err:=os.Lstat(hostBPFMapPinRoot)
	if err!=nil||info.Mode().Perm()!=0700{return "",0,fmt.Errorf("invalid BPF map pin root")}
	return filepath.Join(hostBPFMapPinRoot,strconv.FormatUint(id,10)),id,nil
}

func verifyHostBPFMapTag(scope uint64,offset int16,tag string)error{
	raw,err:=hex.DecodeString(tag)
	if err!=nil||len(raw)!=8||tag=="0000000000000000"{return fmt.Errorf("invalid BPF map policy tag")}
	ins:=hostBPFMapInstructions(scope,offset,int32(unix.EUCLEAN))
	order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
	// HasTag hashes individual instructions, so resolve labels first.
	if err:=ins.Marshal(io.Discard,order);err!=nil{return fmt.Errorf("encode BPF map policy: %w",err)}
	match,err:=ins.HasTag(tag,order)
	if err!=nil{return fmt.Errorf("hash BPF map policy: %w",err)}
	if !match{return fmt.Errorf("BPF map policy scope/operation tag mismatch: actual=%q",tag)}
	return nil
}

func verifyHostBPFMapLink(l link.Link,scope uint64,target uint32,offset int16)(hostLSMEvidence,error){
	return verifyHostBPFLinkTag(l,target,func(tag string)error{return verifyHostBPFMapTag(scope,offset,tag)})
}

func verifyHostBPFLinkTag(l link.Link,target uint32,verifyTag func(string)error)(hostLSMEvidence,error){
	return verifyHostTracingLinkTag(l,target,ebpf.AttachLSMMac,ebpf.LSM,verifyTag)
}

func verifyHostTracingLinkTag(l link.Link,target uint32,attach ebpf.AttachType,programType ebpf.ProgramType,verifyTag func(string)error)(hostLSMEvidence,error){
	li,err:=l.Info();if err!=nil{return hostLSMEvidence{},err}
	trace:=li.Tracing()
	if li.Type!=link.TracingType||li.ID==0||li.Program==0||trace==nil||ebpf.AttachType(trace.AttachType)!=attach||uint32(trace.TargetBtfId)!=target{
		return hostLSMEvidence{},fmt.Errorf("BPF map link target or identity mismatch")
	}
	p,err:=ebpf.NewProgramFromID(li.Program);if err!=nil{return hostLSMEvidence{},err}
	defer p.Close()
	pi,err:=p.Info();if err!=nil{return hostLSMEvidence{},err}
	pid,ok:=pi.ID()
	if !ok||pid!=li.Program||pi.Type!=programType{return hostLSMEvidence{},fmt.Errorf("BPF map program identity mismatch")}
	if err:=verifyTag(pi.Tag);err!=nil{return hostLSMEvidence{},err}
	return hostLSMEvidence{Target:target,Program:pid,Link:li.ID},nil
}

func openEmptyHostBPFMapScope(cg string,id uint64)(*os.File,error){
	fd,err:=unix.Open(cg,unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0)
	if err!=nil{return nil,err}
	f:=os.NewFile(uintptr(fd),cg)
	var st unix.Stat_t
	if err:=unix.Fstat(fd,&st);err!=nil||st.Ino!=id{f.Close();return nil,fmt.Errorf("BPF map scope identity changed")}
	empty,err:=responseState(fd,"populated","0")
	if err!=nil||!empty{f.Close();return nil,fmt.Errorf("BPF map policy requires empty scope")}
	return f,nil
}

func installHostBPFMapPolicy(cg string)(hostLSMEvidence,error){
	pin,id,err:=hostBPFMapPin(cg,true);if err!=nil{return hostLSMEvidence{},err}
	f,err:=openEmptyHostBPFMapScope(cg,id);if err!=nil{return hostLSMEvidence{},err};defer f.Close()
	if _,err:=os.Lstat(pin);!os.IsNotExist(err){return hostLSMEvidence{},fmt.Errorf("refusing existing or inaccessible BPF map policy")}
	target,offset,err:=discoverHostBPFMap();if err!=nil{return hostLSMEvidence{},err}
	if err:=rlimit.RemoveMemlock();err!=nil{return hostLSMEvidence{},err}
	p,err:=ebpf.NewProgram(&ebpf.ProgramSpec{Name:"gavel_map_deny",Type:ebpf.LSM,AttachType:ebpf.AttachLSMMac,AttachTo:hostBPFMapHook,License:"GPL",Instructions:hostBPFMapInstructions(id,offset,int32(unix.EUCLEAN))})
	if err!=nil{return hostLSMEvidence{},fmt.Errorf("BPF map policy load: %w",err)};defer p.Close()
	if actual,err:=hostBPFMapScope(cg);err!=nil||actual!=id{return hostLSMEvidence{},fmt.Errorf("BPF map scope changed")}
	l,err:=link.AttachLSM(link.LSMOptions{Program:p});if err!=nil{return hostLSMEvidence{},fmt.Errorf("BPF map policy attach: %w",err)};defer l.Close()
	evidence,err:=verifyHostBPFMapLink(l,id,target,offset);if err!=nil{return hostLSMEvidence{},err}
	pi,err:=p.Info();if err!=nil{return hostLSMEvidence{},err}
	pid,ok:=pi.ID();if !ok||pid!=evidence.Program{return hostLSMEvidence{},fmt.Errorf("BPF map attached program not owned")}
	// BPF_OBJ_PIN is no-replace. Only this owned link is persisted.
	if err:=l.Pin(pin);err!=nil{return hostLSMEvidence{},err}
	return evidence,nil
}

func verifyHostBPFMapPolicy(cg string)(hostLSMEvidence,error){
	pin,id,err:=hostBPFMapPin(cg,false);if err!=nil{return hostLSMEvidence{},err}
	target,offset,err:=discoverHostBPFMap();if err!=nil{return hostLSMEvidence{},err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return hostLSMEvidence{},err};defer l.Close()
	e,err:=verifyHostBPFMapLink(l,id,target,offset);if err!=nil{return hostLSMEvidence{},err}
	if actual,err:=hostBPFMapScope(cg);err!=nil||actual!=id{return hostLSMEvidence{},fmt.Errorf("BPF map scope changed during verification")}
	return e,nil
}

func removeHostBPFMapPolicy(cg string)error{
	pin,id,err:=hostBPFMapPin(cg,false);if err!=nil{return err}
	f,err:=openEmptyHostBPFMapScope(cg,id);if err!=nil{return err};defer f.Close()
	target,offset,err:=discoverHostBPFMap();if err!=nil{return err}
	l,err:=link.LoadPinnedLink(pin,nil);if err!=nil{return err}
	e,err:=verifyHostBPFMapLink(l,id,target,offset)
	if err!=nil{return errors.Join(err,l.Close())}
	// Trusted operator serializes this root-only inventory; never remove
	// an unverified pin, detach foreign links, or kill any process.
	if err:=os.Remove(pin);err!=nil{return errors.Join(err,l.Close())}
	if err:=l.Close();err!=nil{return err}
	return verifyHostLSMProbeGone(e)
}

func checkHostBPFMapAdmission(raw string,set bool,verify func(string)(hostLSMEvidence,error))error{
	if !set{return nil}
	if !filepath.IsAbs(raw)||filepath.Clean(raw)!=raw||raw=="/sys/fs/cgroup" {return fmt.Errorf("invalid exact-leaf BPF map contract")}
	e,err:=verify(raw)
	if err!=nil{return fmt.Errorf("required BPF map policy absent or invalid: %w",err)}
	if e.Target==0||e.Program==0||e.Link==0{return fmt.Errorf("required BPF map policy identity unavailable")}
	// Neither existing launcher places tasks in the exact leaf. Refuse
	// rather than treat a verified parent pin as descendant protection.
	return fmt.Errorf("verified exact-leaf BPF map policy cannot authorize descendant admission")
}

func requireHostBPFMapAdmission()error{
	raw,set:=os.LookupEnv(hostBPFMapScopeEnv)
	return checkHostBPFMapAdmission(raw,set,verifyHostBPFMapPolicy)
}
