//go:build linux

package main

import (
 "encoding/binary"
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "testing"
 "time"

 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

func TestHostDenialIdentityTime(t *testing.T){
 id:=HostProcessIdentity{"boot",42,100}
 d:=hostKernelDenial{PIDTGID:42<<32|42,CgroupID:1,BootNS:1010000000,Syscall:1,Result:-13}
 if !denialIdentityTimeValid(d,id,100){t.Fatal("valid prior process rejected")}
 for _,ticks:=range []uint64{101,102}{id.StartTicks=ticks;if denialIdentityTimeValid(d,id,100){t.Fatal("ambiguous or later process attributed")}}
 raw:=make([]byte,40)
 for i,n:=range []uint64{d.PIDTGID,d.CgroupID,d.BootNS,d.Syscall,uint64(d.Result)}{binary.NativeEndian.PutUint64(raw[i*8:],n)}
 if got,err:=decodeHostDenial(raw);err!=nil||got!=d{t.Fatalf("decode: %+v %v",got,err)}
 if _,err:=decodeHostDenial(raw[:39]);err==nil{t.Fatal("truncated record accepted")}
 binary.NativeEndian.PutUint64(raw[32:],0)
 if _,err:=decodeHostDenial(raw);err==nil{t.Fatal("successful operation classified as denial")}
}

func TestHostKernelDenialProbe(t *testing.T){
 a:=os.Args
 if len(a)<3||a[len(a)-2]!="kernel-denial-probe"{t.Skip("synthetic fixture")}
 if os.Geteuid()!=421375{t.Fatal("unexpected UID")}
 // Leave a full process accounting tick before making the denied operation.
 time.Sleep(200*time.Millisecond)
 if _,err:=os.ReadFile(a[len(a)-1]);!errors.Is(err,syscall.EACCES){t.Fatalf("expected kernel access denial: %v",err)}
 time.Sleep(3*time.Second)
}

func TestKernelHostDenialTelemetry(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 hz,err:=hostClockTicks();if err!=nil{t.Fatal(err)}
 source,err:=openHostDenialSource();if err!=nil{t.Fatal(err)}
 defer source.close()
 dir,err:=os.MkdirTemp("/mnt","gavel-denial-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,"protected")
 if err:=os.WriteFile(path,[]byte("synthetic"),0600);err!=nil{t.Fatal(err)}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 cmd:=exec.Command(exe,"-test.run=^TestHostKernelDenialProbe$","-test.v","--","kernel-denial-probe",path)
 cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
 if err:=cmd.Start();err!=nil{t.Fatal(err)}
 defer func(){_ = cmd.Process.Kill();_ = cmd.Wait()}()
 expected,err:=observeHostProcess(uint32(cmd.Process.Pid));if err!=nil{t.Fatal(err)}
 source.reader.SetDeadline(time.Now().Add(2*time.Second))
 for{
  record,err:=source.reader.Read();if err!=nil{t.Fatal(err)}
  d,err:=decodeHostDenial(record.RawSample);if err!=nil{t.Fatal(err)}
  if uint32(d.PIDTGID>>32)!=expected.HostPID||d.Result!=-int64(unix.EACCES){continue}
  event:=bindHostDenial(d,hz)
  if event.Identity==nil||*event.Identity!=expected{continue}
  // Negative control: a fabricated later identity cannot match the timestamp.
  later:=expected;later.StartTicks=d.BootNS/(1000000000/hz)
  if denialIdentityTimeValid(d,later,hz){t.Fatal("same-tick ambiguity accepted")}
  if lost,err:=source.lost();err!=nil||lost!=0{t.Fatalf("kernel record loss: %d %v",lost,err)}
  t.Logf("KERNEL PROOF: raw syscall permission denial correlated with boot/PID/start identity and cgroup ID; syscall=%d",d.Syscall)
  return
 }
}
