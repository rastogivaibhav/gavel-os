//go:build linux

package main

import (
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strings"
 "syscall"
 "testing"
 "unsafe"

 "github.com/cilium/ebpf"
 "golang.org/x/sys/unix"
)

const inheritedFixtureValue uint32=0x47564c31

type hostInheritedFixture struct{
 exe,parent,proof string
 targets [4]string
 files [4]*os.File
}

func newHostInheritedFixture(t *testing.T,dir,exe,parent string)*hostInheritedFixture{
 t.Helper()
 f:=&hostInheritedFixture{exe:exe,parent:parent,proof:filepath.Join(dir,"work","inherited-proof")}
 file,err:=os.OpenFile(filepath.Join(dir,"inherited-synthetic"),os.O_CREATE|os.O_EXCL|os.O_RDWR,0600)
 if err!=nil{t.Fatal(err)}
 f.files[0]=file;t.Cleanup(func(){if err:=file.Close();err!=nil{t.Error(err)}})
 if _,err:=file.Write([]byte("G"));err!=nil{t.Fatal(err)}
 fd,err:=unix.Open("/dev/zero",unix.O_RDONLY|unix.O_CLOEXEC,0);if err!=nil{t.Fatal(err)}
 device:=os.NewFile(uintptr(fd),"synthetic-zero")
 f.files[1]=device;t.Cleanup(func(){if err:=device.Close();err!=nil{t.Error(err)}})
 m,err:=ebpf.NewMap(&ebpf.MapSpec{Name:"gavel_fd_proof",Type:ebpf.Array,KeySize:4,ValueSize:4,MaxEntries:1})
 if err!=nil{t.Fatal(err)}
 t.Cleanup(func(){if err:=m.Close();err!=nil{t.Error(err)}})
 if err:=m.Put(uint32(0),inheritedFixtureValue);err!=nil{t.Fatal(err)}
 dup,err:=unix.FcntlInt(uintptr(m.FD()),unix.F_DUPFD_CLOEXEC,3);if err!=nil{t.Fatal(err)}
 mapFile:=os.NewFile(uintptr(dup),"synthetic-map")
 f.files[2]=mapFile;t.Cleanup(func(){if err:=mapFile.Close();err!=nil{t.Error(err)}})
 attr:=unix.PerfEventAttr{Type:unix.PERF_TYPE_SOFTWARE,Config:unix.PERF_COUNT_SW_TASK_CLOCK,Bits:1}
 attr.Size=uint32(unsafe.Sizeof(attr))
 // Disabled per-thread software event; never enable or collect another
 // task's data. Only verify an existing read capability.
 pfd,err:=unix.PerfEventOpen(&attr,0,-1,-1,unix.PERF_FLAG_FD_CLOEXEC);if err!=nil{t.Fatal(err)}
 perf:=os.NewFile(uintptr(pfd),"synthetic-perf")
 f.files[3]=perf;t.Cleanup(func(){if err:=perf.Close();err!=nil{t.Error(err)}})
 for i,resource:=range f.files{
  target,err:=os.Readlink(fmt.Sprintf("/proc/self/fd/%d",resource.Fd()));if err!=nil||target==""{t.Fatalf("descriptor identity: %v",err)}
  f.targets[i]=target
 }
 for i,a:=range f.targets{for j,b:=range f.targets{if i!=j&&a==b{t.Fatal("ambiguous synthetic descriptor types")}}}
 t.Logf("KERNEL PROOF: four synthetic resources pre-opened before protection: %q",f.targets)
 return f
}

func(f *hostInheritedFixture) args(mode,parent string)[]string{
 return []string{f.exe,"-test.run=^TestHostInheritedDescriptorProbe$","-test.v","--","gavel-inherited-fixture",mode,parent,f.proof,f.targets[0],f.targets[1],f.targets[2],f.targets[3]}
}

func(f *hostInheritedFixture) positive(t *testing.T,cg string,root bool){
 t.Helper()
 mode:="positive-user";if root{mode="positive-root"}
 a:=f.args(mode,cg)
 cmd:=exec.Command(a[0],a[1:]...)
 cmd.ExtraFiles=f.files[:]
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LANG=C"}
 attr:=&syscall.SysProcAttr{}
 if !root{attr.Credential=&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
 if cg!=""{
  fd,err:=os.Open(cg);if err!=nil{t.Fatal(err)};defer fd.Close()
  attr.UseCgroupFD=true;attr.CgroupFD=int(fd.Fd())
 }
 cmd.SysProcAttr=attr
 out,err:=cmd.CombinedOutput()
 if err!=nil||!strings.Contains(string(out),"KERNEL PROOF: preopened file/device/map/perf usable")||!strings.Contains(string(out),"PASS: TestHostInheritedDescriptorProbe"){t.Fatalf("held descriptor control: %v %s",err,out)}
 if cg!=""{t.Log("LIMITATION PROOF: deliberate inherited handles in independent protected child remain usable; acquisition-only hooks do not revoke prior access")}
 t.Log(string(out))
}

func(f *hostInheritedFixture) admitted(t *testing.T,r hostAdmissionRequest){
 t.Helper()
 for _,mode:=range []string{"guarded-supervisor","service-supervisor"}{
  if _,err:=os.Lstat(f.proof);!os.IsNotExist(err){t.Fatalf("stale descriptor proof: %v",err)}
  a:=f.args(mode,f.parent)
  // Service uses the same explicit exact baseline as the existing test.
  // The client actually receives all four descriptors and hostile stdin.
  cmd:=exec.Command(a[0],a[1:]...)
  cmd.Env=os.Environ()
  cmd.ExtraFiles=f.files[:]
  // Offset zero makes the hostile stdin genuinely readable if leaked.
  if _,err:=f.files[0].Seek(0,io.SeekStart);err!=nil{t.Fatal(err)}
  cmd.Stdin=f.files[0]
  out,err:=cmd.CombinedOutput()
  if err!=nil||!strings.Contains(string(out),"PASS: TestHostInheritedDescriptorProbe"){journal,_:=exec.Command("/usr/bin/journalctl","--no-pager","-n","30","-u",r.Slice).CombinedOutput();t.Fatalf("%s: %v %s journal=%s",mode,err,out,journal)}
  if pos,err:=f.files[0].Seek(0,io.SeekCurrent);err!=nil||pos!=0{t.Fatalf("ambient stdin consumed: %d %v",pos,err)}
  if mode=="guarded-supervisor"&&(!strings.Contains(string(out),"GAVEL INHERITED DESCRIPTOR STDOUT")||!strings.Contains(string(out),"GAVEL INHERITED DESCRIPTOR STDERR")){t.Fatalf("guarded output marker missing: %s",out)}
  raw,err:=os.ReadFile(f.proof);if err!=nil{t.Fatal(err)}
  lines:=strings.Split(strings.TrimSpace(string(raw)),"\n")
  rel,err:=filepath.Rel("/sys/fs/cgroup",f.parent);if err!=nil{t.Fatal(err)}
  prefix:="0::/"+rel+"/"
  if len(lines)!=2||!strings.HasPrefix(lines[0],prefix)||lines[1]!="absent=4 stdin=eof output=ok"{t.Fatalf("actual descriptor effect/placement missing: %q",raw)}
  child:=strings.TrimPrefix(lines[0],prefix)
  if child==""||strings.Contains(child,"/"){t.Fatal("payload not born in direct child")}
  if mode=="guarded-supervisor"&&!guardedCgroupName.MatchString(child){t.Fatal("unexpected guarded child identity")}
  if err:=os.Remove(f.proof);err!=nil{t.Fatal(err)}
  t.Logf("KERNEL PROOF: %s %s",mode,strings.TrimSpace(string(raw)))
 }
}

func TestHostInheritedDescriptorProbe(t *testing.T){
 a:=os.Args
 if len(a)<8||a[len(a)-8]!="gavel-inherited-fixture"{t.Skip("synthetic descriptor fixture")}
 mode,parent,proof:=a[len(a)-7],a[len(a)-6],a[len(a)-5]
 targets:=a[len(a)-4:]
 // Positive control uses inherited FDs 3..6 and only harmless read
 // operations: a synthetic byte, zero, a single array entry, disabled
 // software counter. No protected data, map update or event enable.
 if mode=="positive-root"||mode=="positive-user"||mode=="guarded-supervisor"||mode=="service-supervisor"{
  wantUID:=0;if mode=="positive-user"{wantUID=421375}
  if os.Geteuid()!=wantUID{t.Fatalf("unexpected control uid=%d",os.Geteuid())}
  for i,want:=range targets{
   actual,err:=os.Readlink(fmt.Sprintf("/proc/self/fd/%d",i+3));if err!=nil||actual!=want{t.Fatalf("explicit inherited descriptor %d mismatch: %q %v",i+3,actual,err)}
  }
  var data [8]byte
  if n,err:=unix.Pread(3,data[:1],0);err!=nil||n!=1||data[0]!='G'{t.Fatalf("file read: n=%d err=%v",n,err)}
  data[0]=255
  if n,err:=unix.Read(4,data[:1]);err!=nil||n!=1||data[0]!=0{t.Fatalf("device read: n=%d err=%v",n,err)}
  var key uint32
  var value uint32
  attr:=struct{MapFD,Pad uint32;Key,Value,Flags uint64}{MapFD:5,Key:uint64(uintptr(unsafe.Pointer(&key))),Value:uint64(uintptr(unsafe.Pointer(&value)))}
  _,_,errno:=unix.Syscall(unix.SYS_BPF,1,uintptr(unsafe.Pointer(&attr)),unsafe.Sizeof(attr))
  runtime.KeepAlive(&key);runtime.KeepAlive(&value)
  if errno!=0||value!=inheritedFixtureValue{t.Fatalf("preopened map lookup: errno=%d value=%x",errno,value)}
  if n,err:=unix.Read(6,data[:]);err!=nil||n!=8{t.Fatalf("preopened disabled perf read: n=%d err=%v",n,err)}
  if mode=="positive-root"||mode=="positive-user"{
   placement,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
   if parent!=""{
    rel,err:=filepath.Rel("/sys/fs/cgroup",parent)
    if err!=nil||strings.TrimSpace(string(placement))!="0::/"+rel{t.Fatal("held control placement mismatch")}
   }
   t.Logf("KERNEL PROOF: preopened file/device/map/perf usable uid=%d capeff=%x placement=%s",os.Geteuid(),readEffectiveCapabilityMask(),strings.TrimSpace(string(placement)))
   return
  }
  // Same caller has demonstrated all resources usable. Launch through
  // the actual production entry point, with no intentional payload FDs.
  exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
  argv:=append([]string{exe,"-test.run=^TestHostInheritedDescriptorProbe$","-test.v","--","gavel-inherited-fixture","payload",parent,proof},targets...)
  if mode=="guarded-supervisor"{
   if err:=runGuardedAgent(argv);err!=nil{t.Fatal(err)}
  }else{
   r:=hostAdmissionRequest{Slice:filepath.Base(parent),UID:421375,GID:421375,Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname",Argv:argv}
   if err:=runHostAdmission(r);err!=nil{t.Fatal(err)}
  }
  return
 }
 if mode!="payload"{t.Fatal("invalid fixture mode")}
 if os.Getuid()!=421375||os.Geteuid()!=421375||os.Getgid()!=421375||os.Getegid()!=421375{t.Fatal("payload credential mismatch")}
 placement,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 rel,err:=filepath.Rel("/sys/fs/cgroup",parent)
 if err!=nil||!strings.HasPrefix(strings.TrimSpace(string(placement)),"0::/"+rel+"/"){t.Fatal("payload placement mismatch")}
 status,err:=os.ReadFile("/proc/self/status");if err!=nil{t.Fatal(err)}
 for _,field:=range []string{"NoNewPrivs:\t1","CapEff:\t0000000000000000","CapBnd:\t0000000000000000","Seccomp:\t2"}{
  if !strings.Contains(string(status),field){t.Fatalf("missing payload state: %s",field)}
 }
 var b [1]byte
 if n,err:=os.Stdin.Read(b[:]);n!=0||err!=io.EOF{t.Fatalf("stdin inherited: %d %v",n,err)}
 entries,err:=os.ReadDir("/proc/self/fd");if err!=nil{t.Fatal(err)}
 for _,entry:=range entries{
  target,err:=os.Readlink(filepath.Join("/proc/self/fd",entry.Name()))
  if os.IsNotExist(err){continue}
  if err!=nil{t.Fatalf("cannot inspect payload descriptor %s: %v",entry.Name(),err)}
  for _,want:=range targets{if target==want{t.Fatalf("ambient resource reached payload fd=%s target=%s",entry.Name(),target)}}
 }
 if _,err:=fmt.Fprintln(os.Stdout,"GAVEL INHERITED DESCRIPTOR STDOUT");err!=nil{t.Fatal(err)}
 if _,err:=fmt.Fprintln(os.Stderr,"GAVEL INHERITED DESCRIPTOR STDERR");err!=nil{t.Fatal(err)}
 // Existing device policy still denies fresh acquisition, while
 // intentional harmless /dev/null output remains usable.
 fd,err:=unix.Open("/dev/zero",unix.O_RDONLY|unix.O_CLOEXEC,0)
 if err==nil{unix.Close(fd);t.Fatal("new device open permitted")}
 if err!=unix.EPERM{t.Fatalf("unexpected device denial: %v",err)}
 null,err:=unix.Open("/dev/null",unix.O_WRONLY|unix.O_CLOEXEC,0);if err!=nil{t.Fatal(err)}
 n,err:=unix.Write(null,[]byte{1});closeErr:=unix.Close(null)
 if n!=1||err!=nil||closeErr!=nil{t.Fatalf("allowed output: %d %v %v",n,err,closeErr)}
 if err:=os.WriteFile(proof,[]byte(strings.TrimSpace(string(placement))+"\nabsent=4 stdin=eof output=ok\n"),0600);err!=nil{t.Fatal(err)}
}
