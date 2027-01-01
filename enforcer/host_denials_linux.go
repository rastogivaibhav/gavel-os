//go:build linux

package main

import (
 "context"
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "strings"
 "time"

 "github.com/cilium/ebpf"
 "github.com/cilium/ebpf/asm"
 "github.com/cilium/ebpf/link"
 "github.com/cilium/ebpf/ringbuf"
 "golang.org/x/sys/unix"
)

// Raw syscall exit evidence: permission errors are kernel-originated but
// may come from DAC, LSM, seccomp, or ordinary application behavior. Never
// label every such event a Gavel policy violation or grant response authority.
type hostKernelDenial struct {
 PIDTGID uint64
 CgroupID uint64
 BootNS uint64
 Syscall uint64
 Result int64
}

type hostDenialEvent struct {
 Kind string `json:"kind"`
 Kernel hostKernelDenial `json:"kernel"`
 Identity *HostProcessIdentity `json:"identity,omitempty"`
 Attribution string `json:"attribution,omitempty"`
 Lost uint64 `json:"lost,omitempty"`
}

func hostDenialInstructions()asm.Instructions{
 // raw_syscalls/sys_exit: common header, native long id, native long ret.
 // Supported 64-bit architectures only; no user memory or syscall arguments.
 return asm.Instructions{
  asm.LoadMem(asm.R2,asm.R1,16,asm.DWord),
  asm.JEq.Imm(asm.R2,-int32(unix.EACCES),"capture"),
  asm.JNE.Imm(asm.R2,-int32(unix.EPERM),"done"),
  asm.StoreMem(asm.RFP,-8,asm.R2,asm.DWord).WithSymbol("capture"),
  asm.LoadMem(asm.R2,asm.R1,8,asm.DWord),
  asm.StoreMem(asm.RFP,-16,asm.R2,asm.DWord),
  asm.FnGetCurrentPidTgid.Call(),
  asm.StoreMem(asm.RFP,-40,asm.R0,asm.DWord),
  asm.FnGetCurrentCgroupId.Call(),
  asm.StoreMem(asm.RFP,-32,asm.R0,asm.DWord),
  asm.FnKtimeGetBootNs.Call(),
  asm.StoreMem(asm.RFP,-24,asm.R0,asm.DWord),
  asm.LoadMapPtr(asm.R1,0).WithReference("denial_events"),
  asm.Mov.Reg(asm.R2,asm.RFP),
  asm.Add.Imm(asm.R2,-40),
  asm.Mov.Imm(asm.R3,40),
  asm.Mov.Imm(asm.R4,0),
  asm.FnRingbufOutput.Call(),
  asm.JEq.Imm(asm.R0,0,"done"),
  asm.StoreImm(asm.RFP,-48,0,asm.Word),
  asm.LoadMapPtr(asm.R1,0).WithReference("denial_lost"),
  asm.Mov.Reg(asm.R2,asm.RFP),
  asm.Add.Imm(asm.R2,-48),
  asm.FnMapLookupElem.Call(),
  asm.JEq.Imm(asm.R0,0,"done"),
  asm.Mov.Imm(asm.R1,1),
  asm.StoreXAdd(asm.R0,asm.R1,asm.DWord),
  asm.Mov.Imm(asm.R0,0).WithSymbol("done"),
  asm.Return(),
 }
}

type hostDenialSource struct{
 collection *ebpf.Collection
 attached link.Link
 reader *ringbuf.Reader
}

func openHostDenialSource()(*hostDenialSource,error){
 if os.Geteuid()!=0{return nil,fmt.Errorf("kernel denial observer requires privileged operator")}
 if runtime.GOARCH!="amd64"&&runtime.GOARCH!="arm64"{return nil,fmt.Errorf("unsupported kernel tracepoint ABI")}
 spec:=&ebpf.CollectionSpec{
  Maps:map[string]*ebpf.MapSpec{
   "denial_events":{Type:ebpf.RingBuf,MaxEntries:1<<20},
   "denial_lost":{Type:ebpf.PerCPUArray,KeySize:4,ValueSize:8,MaxEntries:1},
  },
  Programs:map[string]*ebpf.ProgramSpec{
   "denial_exit":{Type:ebpf.TracePoint,License:"GPL",Instructions:hostDenialInstructions()},
  },
 }
 collection,err:=ebpf.NewCollection(spec);if err!=nil{return nil,err}
 source:=&hostDenialSource{collection:collection}
 source.reader,err=ringbuf.NewReader(collection.Maps["denial_events"])
 if err!=nil{source.close();return nil,err}
 source.attached,err=link.Tracepoint("raw_syscalls","sys_exit",collection.Programs["denial_exit"],nil)
 if err!=nil{source.close();return nil,err}
 return source,nil
}

func(s *hostDenialSource) close(){
 if s.attached!=nil{_ = s.attached.Close()}
 if s.reader!=nil{_ = s.reader.Close()}
 if s.collection!=nil{s.collection.Close()}
}

func(s *hostDenialSource) lost()(uint64,error){
 var counts []uint64
 if err:=s.collection.Maps["denial_lost"].Lookup(uint32(0),&counts);err!=nil{return 0,err}
 var sum uint64
 for _,count:=range counts{sum+=count}
 return sum,nil
}

func decodeHostDenial(raw []byte)(hostKernelDenial,error){
 if len(raw)!=40{return hostKernelDenial{},fmt.Errorf("invalid kernel denial record length")}
 d:=hostKernelDenial{binary.NativeEndian.Uint64(raw),binary.NativeEndian.Uint64(raw[8:]),binary.NativeEndian.Uint64(raw[16:]),binary.NativeEndian.Uint64(raw[24:]),int64(binary.NativeEndian.Uint64(raw[32:]))}
 if d.PIDTGID>>32==0||d.CgroupID==0||d.BootNS==0||(d.Result!=-int64(unix.EACCES)&&d.Result!=-int64(unix.EPERM)){return hostKernelDenial{},fmt.Errorf("invalid kernel denial record")}
 return d,nil
}

// Read the actual process accounting tick rate, not an assumed HZ value.
func hostClockTicks()(uint64,error){
 raw,err:=os.ReadFile("/proc/self/auxv");if err!=nil{return 0,err}
 for i:=0;i+16<=len(raw);i+=16{
  if binary.NativeEndian.Uint64(raw[i:])==17{
   hz:=binary.NativeEndian.Uint64(raw[i+8:])
   if hz!=0&&hz<=1000000&&1000000000%hz==0{return hz,nil}
  }
 }
 return 0,fmt.Errorf("unsupported host process clock ticks")
}

// Require the process to have started before the event's entire tick,
// rejecting same-tick ambiguity and potential PID reuse. Observation of
// cgroup membership is additionally checked twice against kernel cgroup ID.
func denialIdentityTimeValid(d hostKernelDenial,id HostProcessIdentity,hz uint64)bool{
 return id.valid()&&hz>0&&hz<=1000000&&1000000000%hz==0&&uint64(id.HostPID)==d.PIDTGID>>32&&id.StartTicks<d.BootNS/(1000000000/hz)
}

func observedDenialCgroup(path string)(uint64,error){
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return 0,fmt.Errorf("invalid observed cgroup")}
 cg:=filepath.Join("/sys/fs/cgroup",strings.TrimPrefix(path,"/"))
 var fs unix.Statfs_t
 if err:=unix.Statfs(cg,&fs);err!=nil||fs.Type!=unix.CGROUP2_SUPER_MAGIC{return 0,fmt.Errorf("unavailable unified cgroup")}
 var st unix.Stat_t
 if err:=unix.Stat(cg,&st);err!=nil{return 0,err}
 return st.Ino,nil
}

func bindHostDenial(d hostKernelDenial,hz uint64)hostDenialEvent{
 event:=hostDenialEvent{Kind:"kernel_permission_denial",Kernel:d,Attribution:"unresolved"}
 fd,boot,err:=openHostProc();if err!=nil{return event}
 defer unix.Close(fd)
 pid:=uint32(d.PIDTGID>>32)
 first,err:=observeHostProcessAt(fd,boot,pid);if err!=nil||!denialIdentityTimeValid(d,first.Identity,hz){return event}
 cg,err:=observedDenialCgroup(first.Cgroup);if err!=nil||cg!=d.CgroupID{return event}
 again,err:=observeHostProcessAt(fd,boot,pid);if err!=nil||first!=again{return event}
 cg,err=observedDenialCgroup(again.Cgroup);if err!=nil||cg!=d.CgroupID{return event}
 id:=again.Identity
 event.Identity=&id;event.Attribution="live_identity_correlated"
 return event
}

func hostDenialsCommand(ctx context.Context,output io.Writer)error{
 hz,err:=hostClockTicks();if err!=nil{return err}
 source,err:=openHostDenialSource();if err!=nil{return fmt.Errorf("kernel denial attachment failed: %w",err)}
 defer source.close()
 encoder:=json.NewEncoder(output)
 var previous uint64
 nextLoss:=time.Now()
 for ctx.Err()==nil{
  if !time.Now().Before(nextLoss){
   lost,err:=source.lost();if err!=nil{return err}
   if lost!=previous{
    if err:=encoder.Encode(hostDenialEvent{Kind:"kernel_telemetry_loss",Lost:lost-previous});err!=nil{return err}
    previous=lost
   }
   nextLoss=time.Now().Add(time.Second)
  }
  source.reader.SetDeadline(nextLoss)
  record,err:=source.reader.Read()
  if errors.Is(err,os.ErrDeadlineExceeded){continue}
  if err!=nil{return err}
  d,err:=decodeHostDenial(record.RawSample);if err!=nil{return err}
  if err:=encoder.Encode(bindHostDenial(d,hz));err!=nil{return err}
 }
 return nil
}
