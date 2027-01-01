//go:build linux

package main

import (
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "testing"

 "github.com/cilium/ebpf/rlimit"
)

func TestHostSysctlValidation(t *testing.T){
 for _,name:=range []string{"","/kernel/hostname","kernel/../hostname","kernel.hostname","kernel/*","kernel//hostname","kernel/hostname\x00"}{if err:=validateHostSysctl(name);err==nil{t.Fatalf("invalid sysctl accepted: %q",name)}}
 if err:=validateHostSysctl("kernel/hostname");err!=nil{t.Fatal(err)}
}

func TestHostSysctlProbe(t *testing.T){
 a:=os.Args
 if len(a)<3||a[len(a)-2]!="sysctl-fixture"{t.Skip("synthetic fixture")}
 if os.Geteuid()!=421375{t.Fatal("unexpected fixture UID")}
 if data,err:=os.ReadFile("/proc/sys/kernel/osrelease");err!=nil||len(data)==0{t.Fatalf("permitted kernel resource: %v",err)}
 data,err:=os.ReadFile("/proc/sys/kernel/hostname")
 if a[len(a)-1]=="deny"{
  if !errors.Is(err,syscall.EPERM){t.Fatalf("expected sysctl policy denial: %v",err)}
 }else if err!=nil||len(data)==0{t.Fatalf("unrestricted positive control: %v",err)}
}

// Read-only proof. Never change a real host sysctl value.
func TestKernelHostSysctlPolicy(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
 cg,err:=os.MkdirTemp(parent,"gavel-sysctl-proof-");if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}}()
 nested:=filepath.Join(cg,"independent")
 if err:=os.Mkdir(nested,0755);err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(nested);err!=nil{t.Error(err)}}()
 const name="kernel/hostname"
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 command:=func(mode string,fd *os.File)*exec.Cmd{
  c:=exec.Command(exe,"-test.run=^TestHostSysctlProbe$","-test.v","--","sysctl-fixture",mode)
  c.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
  if fd!=nil{c.SysProcAttr.UseCgroupFD=true;c.SysProcAttr.CgroupFD=int(fd.Fd())}
  return c
 }
 if out,err:=command("allow",nil).CombinedOutput();err!=nil{t.Fatalf("outside scope control: %v %s",err,out)}
 if err:=installHostSysctlRule(cg,name);err!=nil{t.Fatal(err)}
 pin,_,err:=hostSysctlPin(cg,name);if err!=nil{t.Fatal(err)}
 defer func(){if err:=os.Remove(pin);err!=nil{t.Error(err)}}()
 if err:=verifyHostSysctlRule(cg,name);err!=nil{t.Fatal(err)}
 if err:=installHostSysctlRule(cg,name);err==nil{t.Fatal("policy overwrite accepted")}
 fd,err:=os.Open(nested);if err!=nil{t.Fatal(err)}
 defer fd.Close()
 if out,err:=command("deny",fd).CombinedOutput();err!=nil{t.Fatalf("independent descendant: %v %s",err,out)}
 if out,err:=command("allow",nil).CombinedOutput();err!=nil{t.Fatalf("unaffected control: %v %s",err,out)}
 if err:=verifyHostSysctlRule(cg,name);err!=nil{t.Fatal(err)}
 t.Log("KERNEL PROOF: persistent exact sysctl rule denied independent unregistered descendant read while permitted kernel resource and outside-scope controls succeeded")
}
