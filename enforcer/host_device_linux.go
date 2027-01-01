//go:build linux

package main

import (
 "context"
 "bytes"
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "time"

 "github.com/cilium/ebpf"
 "github.com/cilium/ebpf/asm"
 "github.com/cilium/ebpf/link"
 "github.com/cilium/ebpf/ringbuf"
 "golang.org/x/sys/unix"
)

const hostDevicePinRoot="/sys/fs/bpf/gavel-host-devices"

type hostDeviceRule struct{Kind,Major,Minor uint32}

func parseHostDeviceRule(args []string)(hostDeviceRule,error){
 var r hostDeviceRule
 if len(args)!=3{return r,fmt.Errorf("expected char|block MAJOR MINOR")}
 switch args[0]{case "block":r.Kind=1;case "char":r.Kind=2;default:return r,fmt.Errorf("unknown device kind")}
 major,err:=strconv.ParseUint(args[1],10,31);if err!=nil{return r,err}
 minor,err:=strconv.ParseUint(args[2],10,31);if err!=nil{return r,err}
 r.Major,r.Minor=uint32(major),uint32(minor)
 return r,r.validate()
}

func(r hostDeviceRule) validate()error{
 if (r.Kind!=1&&r.Kind!=2)||r.Major>4095||r.Minor>1048575{return fmt.Errorf("invalid exact device identity")}
 return nil
}

func(r hostDeviceRule) policyID()string{return fmt.Sprintf("gavel-device-v1:%d:%d:%d",r.Kind,r.Major,r.Minor)}

type hostDeviceViolation struct{
 PIDTGID uint64
 CgroupID uint64
 BootNS uint64
 AccessType uint32
 Major uint32
 Minor uint32
}

type hostDeviceEvent struct{
 Kind string `json:"kind"`
 Policy string `json:"policy"`
 ScopeCgroupID uint64 `json:"scope_cgroup_id"`
 Violation *hostDeviceViolation `json:"violation,omitempty"`
 Identity *HostProcessIdentity `json:"identity,omitempty"`
 Attribution string `json:"attribution,omitempty"`
 Lost uint64 `json:"lost,omitempty"`
}

// The exact device tuple is embedded in the program, not a mutable policy
// map. Denial happens at the device hook, regardless of agent registration.
// Telemetry failure always branches back to DENY, never to ALLOW.
func hostDeviceInstructions(r hostDeviceRule)asm.Instructions{
 return asm.Instructions{
  asm.LoadMem(asm.R2,asm.R1,0,asm.Word),
  asm.Mov.Reg(asm.R3,asm.R2),
  asm.And.Imm(asm.R3,0xffff),
  asm.JNE.Imm(asm.R3,int32(r.Kind),"allow"),
  asm.LoadMem(asm.R3,asm.R1,4,asm.Word),
  asm.JNE.Imm(asm.R3,int32(r.Major),"allow"),
  asm.LoadMem(asm.R4,asm.R1,8,asm.Word),
  asm.JNE.Imm(asm.R4,int32(r.Minor),"allow"),
  asm.StoreMem(asm.RFP,-16,asm.R2,asm.Word),
  asm.StoreMem(asm.RFP,-12,asm.R3,asm.Word),
  asm.StoreMem(asm.RFP,-8,asm.R4,asm.Word),
  asm.StoreImm(asm.RFP,-4,0,asm.Word),
  asm.FnGetCurrentPidTgid.Call(),
  asm.StoreMem(asm.RFP,-40,asm.R0,asm.DWord),
  asm.FnGetCurrentCgroupId.Call(),
  asm.StoreMem(asm.RFP,-32,asm.R0,asm.DWord),
  asm.FnKtimeGetBootNs.Call(),
  asm.StoreMem(asm.RFP,-24,asm.R0,asm.DWord),
  asm.LoadMapPtr(asm.R1,0).WithReference("device_events"),
  asm.Mov.Reg(asm.R2,asm.RFP),
  asm.Add.Imm(asm.R2,-40),
  asm.Mov.Imm(asm.R3,40),
  asm.Mov.Imm(asm.R4,0),
  asm.FnRingbufOutput.Call(),
  asm.JEq.Imm(asm.R0,0,"deny"),
  asm.StoreImm(asm.RFP,-48,0,asm.Word),
  asm.LoadMapPtr(asm.R1,0).WithReference("device_lost"),
  asm.Mov.Reg(asm.R2,asm.RFP),
  asm.Add.Imm(asm.R2,-48),
  asm.FnMapLookupElem.Call(),
  asm.JEq.Imm(asm.R0,0,"deny"),
  asm.Mov.Imm(asm.R1,1),
  asm.StoreXAdd(asm.R0,asm.R1,asm.DWord),
  asm.Mov.Imm(asm.R0,0).WithSymbol("deny"),
  asm.Return(),
  asm.Mov.Imm(asm.R0,1).WithSymbol("allow"),
  asm.Return(),
 }
}

func decodeHostDeviceViolation(raw []byte,r hostDeviceRule)(hostDeviceViolation,error){
 var d hostDeviceViolation
 if len(raw)!=40{return d,fmt.Errorf("invalid device record length")}
 d=hostDeviceViolation{binary.NativeEndian.Uint64(raw),binary.NativeEndian.Uint64(raw[8:]),binary.NativeEndian.Uint64(raw[16:]),binary.NativeEndian.Uint32(raw[24:]),binary.NativeEndian.Uint32(raw[28:]),binary.NativeEndian.Uint32(raw[32:])}
 access:=d.AccessType>>16
 if d.PIDTGID>>32==0||d.CgroupID==0||d.BootNS==0||d.AccessType&0xffff!=r.Kind||d.Major!=r.Major||d.Minor!=r.Minor||access==0||access&^uint32(7)!=0||binary.NativeEndian.Uint32(raw[36:])!=0{return d,fmt.Errorf("device record does not match policy")}
 return d,nil
}

func hostDeviceScope(cg string)(uint64,error){
 if os.Geteuid()!=0{return 0,fmt.Errorf("device policy requires trusted host operator")}
 if err:=validateGuardedCgroup(cg);err!=nil{return 0,err}
 var fs unix.Statfs_t
 if err:=unix.Statfs(filepath.Dir(cg),&fs);err!=nil||fs.Type!=unix.CGROUP2_SUPER_MAGIC{return 0,fmt.Errorf("refusing device policy on cgroup mount root")}
 var st unix.Stat_t
 if err:=unix.Stat(cg,&st);err!=nil{return 0,err}
 return st.Ino,nil
}

func hostDevicePins(cg string,r hostDeviceRule)(string,uint64,error){
 if err:=r.validate();err!=nil{return "",0,err}
 id,err:=hostDeviceScope(cg);if err!=nil{return "",0,err}
 if err:=validateTrustedDirectoryChain("/sys/fs/bpf");err!=nil{return "",0,err}
 var fs unix.Statfs_t
 if err:=unix.Statfs("/sys/fs/bpf",&fs);err!=nil||uint64(fs.Type)!=uint64(unix.BPF_FS_MAGIC){return "",0,fmt.Errorf("bpffs required")}
 if err:=os.Mkdir(hostDevicePinRoot,0700);err!=nil&&!os.IsExist(err){return "",0,err}
 if err:=validateTrustedDirectoryChain(hostDevicePinRoot);err!=nil{return "",0,err}
 info,err:=os.Lstat(hostDevicePinRoot);if err!=nil||info.Mode().Perm()!=0700{return "",0,fmt.Errorf("invalid device pin root")}
 return filepath.Join(hostDevicePinRoot,fmt.Sprintf("%d_%d_%d_%d",id,r.Kind,r.Major,r.Minor)),id,nil
}

// Install before workload admission into an empty dedicated subtree. Keep
// policy pinned independently of observer lifetime. Trusted root must
// serialize provisioning/admission and must not migrate tasks around it.
func installHostDeviceRule(cg string,r hostDeviceRule)error{
 pins,id,err:=hostDevicePins(cg,r);if err!=nil{return err}
 fd,err:=unix.Open(cg,unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,0);if err!=nil{return err}
 defer unix.Close(fd)
 var st unix.Stat_t
 if err:=unix.Fstat(fd,&st);err!=nil||st.Ino!=id{return fmt.Errorf("device scope changed")}
 empty,err:=responseState(fd,"populated","0");if err!=nil||!empty{return fmt.Errorf("device baseline must precede workload admission")}
 if err:=os.Mkdir(pins,0700);err!=nil{return fmt.Errorf("refusing existing device policy pin inventory: %w",err)}
 committed:=false
 defer func(){if !committed{for _,name:=range []string{"link","events","lost"}{_ = os.Remove(filepath.Join(pins,name))};_ = os.Remove(pins)}}()
 spec:=&ebpf.CollectionSpec{
  Maps:map[string]*ebpf.MapSpec{
   "device_events":{Type:ebpf.RingBuf,MaxEntries:1<<16},
   "device_lost":{Type:ebpf.PerCPUArray,KeySize:4,ValueSize:8,MaxEntries:1},
  },
  Programs:map[string]*ebpf.ProgramSpec{
   "device_deny":{Type:ebpf.CGroupDevice,AttachType:ebpf.AttachCGroupDevice,License:"GPL",Instructions:hostDeviceInstructions(r)},
  },
 }
 c,err:=ebpf.NewCollection(spec);if err!=nil{return err}
 defer c.Close()
 if err:=c.Maps["device_events"].Pin(filepath.Join(pins,"events"));err!=nil{return err}
 if err:=c.Maps["device_lost"].Pin(filepath.Join(pins,"lost"));err!=nil{return err}
 current,err:=hostDeviceScope(cg);if err!=nil||current!=id{return fmt.Errorf("device scope changed before attachment")}
 l,err:=link.AttachCgroup(link.CgroupOptions{Path:cg,Attach:ebpf.AttachCGroupDevice,Program:c.Programs["device_deny"]});if err!=nil{return err}
 defer l.Close()
 info,err:=l.Info();if err!=nil{return err}
 cgInfo:=info.Cgroup()
 if cgInfo==nil||cgInfo.CgroupId!=id||ebpf.AttachType(cgInfo.AttachType)!=ebpf.AttachCGroupDevice{return fmt.Errorf("wrong device link identity")}
 if err:=l.Pin(filepath.Join(pins,"link"));err!=nil{return err}
 committed=true
 return nil
}

type hostDeviceSource struct{
 reader *ringbuf.Reader
 events,lostMap *ebpf.Map
 scope uint64
 rule hostDeviceRule
}
func(s *hostDeviceSource) close(){
 if s.reader!=nil{_ = s.reader.Close()}
 if s.events!=nil{_ = s.events.Close()}
 if s.lostMap!=nil{_ = s.lostMap.Close()}
}

func openHostDeviceSource(cg string,r hostDeviceRule)(*hostDeviceSource,error){
 pins,id,err:=hostDevicePins(cg,r);if err!=nil{return nil,err}
 if err:=validateTrustedDirectoryChain(pins);err!=nil{return nil,err}
 l,err:=link.LoadPinnedLink(filepath.Join(pins,"link"),nil);if err!=nil{return nil,err}
 defer l.Close()
 info,err:=l.Info();if err!=nil{return nil,err}
 cgInfo:=info.Cgroup()
 if cgInfo==nil||cgInfo.CgroupId!=id||ebpf.AttachType(cgInfo.AttachType)!=ebpf.AttachCGroupDevice{return nil,fmt.Errorf("device pin does not bind expected scope")}
 s:=&hostDeviceSource{scope:id,rule:r}
 s.events,err=ebpf.LoadPinnedMap(filepath.Join(pins,"events"),nil);if err!=nil{s.close();return nil,err}
 s.lostMap,err=ebpf.LoadPinnedMap(filepath.Join(pins,"lost"),nil);if err!=nil{s.close();return nil,err}
 // Bind the telemetry pins to the actual attached program, not just
 // the pin directory name or map type. Missing kernel metadata fails closed.
 if err:=verifyHostDeviceMaps(info.Program,s.events,s.lostMap,r);err!=nil{s.close();return nil,err}
 s.reader,err=ringbuf.NewReader(s.events);if err!=nil{s.close();return nil,err}
 return s,nil
}

func(s *hostDeviceSource) lost()(uint64,error){
 var counts []uint64
 if err:=s.lostMap.Lookup(uint32(0),&counts);err!=nil{return 0,err}
 var sum uint64
 for _,n:=range counts{sum+=n}
 return sum,nil
}

func(s *hostDeviceSource) bind(d hostDeviceViolation,hz uint64)hostDeviceEvent{
 e:=bindHostDenial(hostKernelDenial{PIDTGID:d.PIDTGID,CgroupID:d.CgroupID,BootNS:d.BootNS},hz)
 return hostDeviceEvent{Kind:"kernel_device_policy_denial",Policy:s.rule.policyID(),ScopeCgroupID:s.scope,Violation:&d,Identity:e.Identity,Attribution:e.Attribution}
}

func observeHostDeviceRule(ctx context.Context,cg string,r hostDeviceRule,output io.Writer)error{
 hz,err:=hostClockTicks();if err!=nil{return err}
 s,err:=openHostDeviceSource(cg,r);if err!=nil{return err}
 defer s.close()
 enc:=json.NewEncoder(output)
 // The counter is cumulative for this pinned policy, including loss before
 // this reader started. A reader exit does not remove the enforcement link.
 var previous uint64
 next:=time.Now()
 for ctx.Err()==nil{
  if !time.Now().Before(next){
   n,err:=s.lost();if err!=nil{return err}
   if n!=previous{
    if err:=enc.Encode(hostDeviceEvent{Kind:"device_telemetry_loss",Policy:r.policyID(),ScopeCgroupID:s.scope,Lost:n-previous});err!=nil{return err}
    previous=n
   }
   next=time.Now().Add(time.Second)
  }
  s.reader.SetDeadline(next)
  record,err:=s.reader.Read()
  if errors.Is(err,os.ErrDeadlineExceeded){continue}
  if err!=nil{return err}
  d,err:=decodeHostDeviceViolation(record.RawSample,r);if err!=nil{return err}
  if err:=enc.Encode(s.bind(d,hz));err!=nil{return err}
 }
 return nil
}

func verifyHostDeviceMaps(program ebpf.ProgramID,events,lost *ebpf.Map,r hostDeviceRule)error{
 p,err:=ebpf.NewProgramFromID(program);if err!=nil{return err}
 defer p.Close()
 pi,err:=p.Info();if err!=nil{return err}
 if pi.Type!=ebpf.CGroupDevice{return fmt.Errorf("device program type mismatch")}
 if err:=verifyHostDeviceProgramTag(r,pi.Tag);err!=nil{return err}
 ids,ok:=pi.MapIDs();if !ok{return fmt.Errorf("device program map identities unavailable")}
 ei,err:=events.Info();if err!=nil{return err}
 li,err:=lost.Info();if err!=nil{return err}
 eventID,eok:=ei.ID();lostID,lok:=li.ID()
 if !eok||!lok||ei.Type!=ebpf.RingBuf||ei.MaxEntries!=1<<16||li.Type!=ebpf.PerCPUArray||li.KeySize!=4||li.ValueSize!=8||li.MaxEntries!=1{return fmt.Errorf("device telemetry map metadata mismatch")}
 return matchHostDeviceMapIDs(ids,eventID,lostID)
}

func matchHostDeviceMapIDs(ids []ebpf.MapID,events,lost ebpf.MapID)error{
 if events==0||lost==0||events==lost||len(ids)!=2{return fmt.Errorf("device program map identity mismatch")}
 if !((ids[0]==events&&ids[1]==lost)||(ids[0]==lost&&ids[1]==events)){return fmt.Errorf("device program map identity mismatch")}
 return nil
}

// Compare the kernel tag against the locally generated exact policy instruction
// stream. Resolve symbolic jumps before hashing; map FDs are normalized by
// cilium. This is a scoped fingerprint check, not cryptographic attestation.
// cilium's register encoder accepts only the concrete LittleEndian and
// BigEndian values, not binary.NativeEndian's distinct wrapper type.
func hostDeviceInstructionByteOrder(native binary.ByteOrder) binary.ByteOrder {
 if native.Uint16([]byte{1,0})==1{return binary.LittleEndian}
 return binary.BigEndian
}

func verifyHostDeviceProgramTag(r hostDeviceRule,tag string)error{
 if err:=r.validate();err!=nil{return err}
 if tag==""||tag=="0000000000000000"{return fmt.Errorf("device program tag unavailable")}
 ins:=hostDeviceInstructions(r)
 order:=hostDeviceInstructionByteOrder(binary.NativeEndian)
 var encoded bytes.Buffer
 if err:=ins.Marshal(&encoded,order);err!=nil{return fmt.Errorf("encode expected device program: %w",err)}
 match,err:=ins.HasTag(tag,order)
 if err!=nil{return fmt.Errorf("hash expected device program: %w",err)}
 if !match{return fmt.Errorf("device program tag mismatch")}
 return nil
}
