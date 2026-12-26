//go:build linux

package main

import (
 "bytes"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "regexp"
 "strings"
 "syscall"
 "testing"
 "time"

 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

func TestHostBlockFixtureProbe(t *testing.T){
 a:=os.Args
 if len(a)<4||a[len(a)-3]!="block-fixture"{t.Skip("synthetic fixture")}
 if os.Geteuid()!=421375{t.Fatal("unexpected fixture identity")}
 mode,path:=a[len(a)-2],a[len(a)-1]
 time.Sleep(200*time.Millisecond)
 fd,err:=unix.Open(path,unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW,0)
 if mode=="deny"{
  if err==nil{unix.Close(fd);t.Fatal("protected block device opened")}
  if !errors.Is(err,syscall.EPERM){t.Fatalf("expected device policy EPERM: %v",err)}
  time.Sleep(time.Second)
  return
 }
 if mode!="allow"||err!=nil{t.Fatalf("read-only control: %v",err)}
 defer unix.Close(fd)
 data:=make([]byte,4096)
 n,err:=unix.Pread(fd,data,0)
 if err!=nil||n!=len(data)||!bytes.Equal(data,bytes.Repeat([]byte{0x53},4096)){t.Fatal("loop fixture sentinel mismatch")}
}

// Only a newly allocated read-only loop over a synthetic regular file.
// Never read or modify a pre-existing physical device or write raw blocks.
func TestKernelHostBlockDevicePolicy(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 hz,err:=hostClockTicks();if err!=nil{t.Fatal(err)}
 dir,err:=os.MkdirTemp("/mnt","gavel-loop-proof-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 backing:=filepath.Join(dir,"backing")
 if err:=os.WriteFile(backing,bytes.Repeat([]byte{0x53},1<<20),0600);err!=nil{t.Fatal(err)}
 out,err:=exec.Command("losetup","--find","--show","--read-only","--",backing).CombinedOutput()
 if err!=nil{t.Fatalf("disposable read-only loop unavailable: %v %s",err,out)}
 device:=strings.TrimSpace(string(out))
 if !regexp.MustCompile(`^/dev/loop[0-9]+$`).MatchString(device){t.Fatalf("unexpected allocated loop name: %q",device)}
 defer func(){if out,err:=exec.Command("losetup","--detach","--",device).CombinedOutput();err!=nil{t.Errorf("loop cleanup: %v %s",err,out)}}()
 // Validate backing identity and read-only status before creating any alias.
 raw,err:=os.ReadFile(filepath.Join("/sys/class/block",filepath.Base(device),"loop/backing_file"))
 if err!=nil||strings.TrimSpace(string(raw))!=backing{t.Fatalf("loop backing identity mismatch: %q %v",raw,err)}
 raw,err=os.ReadFile(filepath.Join("/sys/class/block",filepath.Base(device),"ro"))
 if err!=nil||strings.TrimSpace(string(raw))!="1"{t.Fatal("loop is not read-only")}
 var st unix.Stat_t
 if err:=unix.Stat(device,&st);err!=nil||st.Mode&unix.S_IFMT!=unix.S_IFBLK{t.Fatal("allocated device is not block")}
 r:=hostDeviceRule{1,unix.Major(uint64(st.Rdev)),unix.Minor(uint64(st.Rdev))}
 alias:=filepath.Join(dir,"alias")
 if err:=unix.Mknod(alias,unix.S_IFBLK|0644,int(st.Rdev));err!=nil{t.Fatal(err)}
 if err:=os.Chmod(alias,0644);err!=nil{t.Fatal(err)}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 command:=func(mode string,fd *os.File)*exec.Cmd{
  c:=exec.Command(exe,"-test.run=^TestHostBlockFixtureProbe$","-test.v","--","block-fixture",mode,alias)
  c.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
  if fd!=nil{c.SysProcAttr.UseCgroupFD=true;c.SysProcAttr.CgroupFD=int(fd.Fd())}
  return c
 }
 if out,err:=command("allow",nil).CombinedOutput();err!=nil{t.Fatalf("outside scope control: %v %s",err,out)}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
 cg,err:=os.MkdirTemp(parent,"gavel-block-proof-");if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}}()
 if err:=installHostDeviceRule(cg,r);err!=nil{t.Fatal(err)}
 pins,scope,err:=hostDevicePins(cg,r);if err!=nil{t.Fatal(err)}
 defer func(){for _,name:=range []string{"link","events","lost"}{if err:=os.Remove(filepath.Join(pins,name));err!=nil{t.Error(err)}};if err:=os.Remove(pins);err!=nil{t.Error(err)}}()
 fd,err:=os.Open(cg);if err!=nil{t.Fatal(err)}
 defer fd.Close()
 // The first independent attempt occurs with no live observer.
 if out,err:=command("deny",fd).CombinedOutput();err!=nil{t.Fatalf("observer-independent denial: %v %s",err,out)}
 source,err:=openHostDeviceSource(cg,r);if err!=nil{t.Fatal(err)}
 defer source.close()
 child:=command("deny",fd);if err:=child.Start();err!=nil{t.Fatal(err)}
 defer func(){if child.ProcessState==nil{_ = child.Process.Kill();_ = child.Wait()}}()
 id,err:=observeHostProcess(uint32(child.Process.Pid));if err!=nil{t.Fatal(err)}
 source.reader.SetDeadline(time.Now().Add(time.Second))
 for{
  rec,err:=source.reader.Read();if err!=nil{t.Fatal(err)}
  d,err:=decodeHostDeviceViolation(rec.RawSample,r);if err!=nil{t.Fatal(err)}
  if uint32(d.PIDTGID>>32)!=id.HostPID{continue}
  e:=source.bind(d,hz)
  if e.Identity==nil||*e.Identity!=id||d.CgroupID!=scope||d.AccessType>>16&2==0{t.Fatalf("invalid block denial attribution: %+v",e)}
  break
 }
 if err:=child.Wait();err!=nil{t.Fatal(err)}
 if out,err:=command("allow",nil).CombinedOutput();err!=nil{t.Fatalf("outside scope recovery: %v %s",err,out)}
 data,err:=os.ReadFile(backing);if err!=nil||!bytes.Equal(data,bytes.Repeat([]byte{0x53},1<<20)){t.Fatal("backing changed")}
 t.Log(fmt.Sprintf("KERNEL PROOF: read-only synthetic loop %d:%d denied by exact block policy before observer startup; independent permitted reads and live identity-correlated denial verified",r.Major,r.Minor))
}
