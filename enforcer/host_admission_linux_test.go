//go:build linux

package main

import (
 "errors"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "testing"

 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

func TestHostAdmissionValidation(t *testing.T){
 good:=[]string{"gavelproof.slice","421375","421375","char","1","5","kernel/hostname","--","/usr/bin/true"}
 if _,err:=parseHostAdmission(good);err!=nil{t.Fatal(err)}
 for _,idx:=range []int{0,1,2,7,8}{
  bad:=append([]string(nil),good...);bad[idx]="0"
  if _,err:=parseHostAdmission(bad);err==nil{t.Fatalf("invalid admission accepted: %v",bad)}
 }
}

func TestHostAdmissionProbe(t *testing.T){
 a:=os.Args
 if len(a)<5||a[len(a)-4]!="host-admission-fixture"{t.Skip("synthetic fixture")}
 mode,proof,inodeRaw:=a[len(a)-3],a[len(a)-2],a[len(a)-1]
 if os.Geteuid()!=421375{t.Fatal("unexpected fixture UID")}
 inode,err:=strconv.ParseUint(inodeRaw,10,64);if err!=nil{t.Fatal(err)}
 inherited:=false
 inheritedDevice:=false
 entries,err:=os.ReadDir("/proc/self/fd");if err!=nil{t.Fatal(err)}
 for _,entry:=range entries{
  n,e:=strconv.Atoi(entry.Name());if e!=nil{continue}
  var st unix.Stat_t
  if unix.Fstat(n,&st)==nil{
   if st.Ino==inode&&st.Mode&unix.S_IFMT==unix.S_IFREG{inherited=true}
   if st.Mode&unix.S_IFMT==unix.S_IFCHR&&unix.Major(uint64(st.Rdev))==1&&unix.Minor(uint64(st.Rdev))==5{inheritedDevice=true}
  }
 }
 if mode=="fd-control"{
  if !inherited||!inheritedDevice{t.Fatal("inherited file/device descriptor positive control absent")}
  return
 }
 if inherited||inheritedDevice{t.Fatal("caller file/device descriptor leaked into service")}
 // Harmless invalid arguments: do not create BPF objects, perf events or
 // namespaces in the control. EACCES is the explicit seccomp marker.
 for _,nr:=range []uintptr{unix.SYS_BPF,unix.SYS_PERF_EVENT_OPEN,unix.SYS_UNSHARE,unix.SYS_SETNS}{
  _,_,errno:=unix.Syscall6(nr,^uintptr(0),0,0,0,0,0)
  if mode=="deny"&&errno!=unix.EACCES{t.Fatalf("syscall %d: expected profile EACCES, got %v",nr,errno)}
  if mode=="allow"&&errno==unix.EACCES{t.Fatalf("control already returns profile marker for syscall %d",nr)}
 }
 if mode!="deny"{return}
 if _,err:=os.ReadFile("/proc/sys/kernel/hostname");!errors.Is(err,syscall.EPERM){t.Fatalf("sysctl baseline: %v",err)}
 if fd,err:=unix.Open("/dev/zero",unix.O_RDONLY|unix.O_CLOEXEC,0);!errors.Is(err,syscall.EPERM){if err==nil{unix.Close(fd)};t.Fatalf("device baseline: %v",err)}
 if _,err:=os.ReadFile(filepath.Join(filepath.Dir(proof),"sysctl-alias"));!errors.Is(err,syscall.EPERM){t.Fatalf("sysctl alias baseline: %v",err)}
 if fd,err:=unix.Open(filepath.Join(filepath.Dir(proof),"device-alias"),unix.O_RDONLY|unix.O_CLOEXEC,0);!errors.Is(err,syscall.EPERM){if err==nil{unix.Close(fd)};t.Fatalf("device alias baseline: %v",err)}
 if data,err:=os.ReadFile("/proc/sys/kernel/osrelease");err!=nil||len(data)==0{t.Fatalf("allowed kernel read: %v",err)}
 if fd,err:=unix.Open("/dev/null",unix.O_RDONLY|unix.O_CLOEXEC,0);err!=nil{t.Fatal(err)}else{unix.Close(fd)}
 status,err:=os.ReadFile("/proc/self/status");if err!=nil{t.Fatal(err)}
 for _,key:=range []string{"CapEff:\t0000000000000000","CapBnd:\t0000000000000000","NoNewPrivs:\t1","Seccomp:\t2"}{
  if !strings.Contains(string(status),key){t.Fatalf("missing kernel state: %s",key)}
 }
 cg,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(proof,cg,0600);err!=nil{t.Fatal(err)}
}

func TestKernelHostServiceAdmission(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 slice:=fmt.Sprintf("gavelproof%d.slice",os.Getpid())
 // Allocate an isolated transient service-manager slice; do not alter
 // system.slice, user.slice or any global policy.
 if out,err:=exec.Command("/usr/bin/systemd-run","--quiet","--wait","--collect","--slice="+slice,"/usr/bin/true").CombinedOutput();err!=nil{t.Fatalf("systemd fixture: %v %s",err,out)}
 defer func(){if out,err:=exec.Command("/usr/bin/systemctl","stop",slice).CombinedOutput();err!=nil{t.Errorf("slice cleanup: %v %s",err,out)}}()
 cg,err:=admissionSlicePath(slice);if err!=nil{t.Fatal(err)}
 dir,err:=os.MkdirTemp("/mnt","gavel-admission-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 source,err:=os.Open(os.Args[0]);if err!=nil{t.Fatal(err)}
 exe:=filepath.Join(dir,"probe")
 target,err:=os.OpenFile(exe,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0755);if err!=nil{source.Close();t.Fatal(err)}
 _,copyErr:=io.Copy(target,source);source.Close();closeErr:=target.Close()
 if copyErr!=nil||closeErr!=nil{t.Fatal(copyErr,closeErr)}
 work:=filepath.Join(dir,"work")
 if err:=os.Mkdir(work,0700);err!=nil{t.Fatal(err)}
 if err:=os.Chown(work,421375,421375);err!=nil{t.Fatal(err)}
 proof:=filepath.Join(work,"proof")
 if err:=os.Symlink("/dev/zero",filepath.Join(work,"device-alias"));err!=nil{t.Fatal(err)}
 if err:=os.Symlink("/proc/sys/kernel/hostname",filepath.Join(work,"sysctl-alias"));err!=nil{t.Fatal(err)}
 sentinel:=filepath.Join(dir,"protected")
 if err:=os.WriteFile(sentinel,[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
 inherited,err:=os.Open(sentinel);if err!=nil{t.Fatal(err)}
 defer inherited.Close()
 inheritedDevice,err:=os.Open("/dev/zero");if err!=nil{t.Fatal(err)}
 defer inheritedDevice.Close()
 var st unix.Stat_t
 if err:=unix.Fstat(int(inherited.Fd()),&st);err!=nil{t.Fatal(err)}
 argv:=func(mode string)[]string{return []string{exe,"-test.run=^TestHostAdmissionProbe$","-test.v","--","host-admission-fixture",mode,proof,strconv.FormatUint(st.Ino,10)}}
 control:=func(mode string,passFD bool){
  a:=argv(mode);c:=exec.Command(a[0],a[1:]...)
  c.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
  if passFD{c.ExtraFiles=[]*os.File{inherited,inheritedDevice}}
  if out,err:=c.CombinedOutput();err!=nil{t.Fatalf("control %s: %v %s",mode,err,out)}
 }
 control("allow",false);control("fd-control",true)
 r:=hostAdmissionRequest{Slice:slice,UID:421375,GID:421375,Device:hostDeviceRule{2,1,5},Sysctl:"kernel/hostname",Argv:argv("deny")}
 if _,err:=hostAdmissionCommand(r);err==nil{t.Fatal("admitted without required policy")}
 if err:=installHostDeviceRule(cg,r.Device);err!=nil{t.Fatal(err)}
 pins,_,err:=hostDevicePins(cg,r.Device);if err!=nil{t.Fatal(err)}
 defer func(){for _,name:=range []string{"link","events","lost"}{if err:=os.Remove(filepath.Join(pins,name));err!=nil{t.Error(err)}};if err:=os.Remove(pins);err!=nil{t.Error(err)}}()
 if _,err:=hostAdmissionCommand(r);err==nil{t.Fatal("admitted without sysctl policy")}
 if err:=installHostSysctlRule(cg,r.Sysctl);err!=nil{t.Fatal(err)}
 pin,_,err:=hostSysctlPin(cg,r.Sysctl);if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(pin);err!=nil{t.Error(err)}}()
 cmd,err:=hostAdmissionCommand(r);if err!=nil{t.Fatal(err)}
 // Even a descriptor supplied to the systemd-run client must not reach
 // the independent service-manager-created workload.
 cmd.ExtraFiles=[]*os.File{inherited,inheritedDevice}
 if out,err:=cmd.CombinedOutput();err!=nil{t.Fatalf("service admission: %v %s",err,out)}
 raw,err:=os.ReadFile(proof);if err!=nil||!strings.HasPrefix(string(raw),"0::/"+slice+"/"){t.Fatalf("no protected hierarchy proof: %q %v",raw,err)}
 t.Log("KERNEL PROOF: independent systemd admission refused missing policies; BPF/perf/unshare/setns blocked by seccomp, device/sysctl denied, device/sysctl aliases denied, no inherited caller file/device descriptors, workload born in protected slice")
}
