//go:build linux

package main

import (
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "testing"
 "time"

 "github.com/cilium/ebpf/rlimit"
 "golang.org/x/sys/unix"
)

func TestHostResponseExplicitAuthorization(t *testing.T){
 for _,args:=range [][]string{
  {},{"observe","gavel-agent-1","boot","1","42","100"},
  {"revoke","../gavel-agent-1","boot","1","42","100"},
  {"quarantine","gavel-agent-1","boot","0","42","100"},
  {"quarantine","gavel-agent-1","boot","1","1","100"},
  {"quarantine","gavel-agent-1","boot","1","42","0"},
 }{if _,err:=parseHostResponse(args);err==nil{t.Fatalf("invalid response accepted: %v",args)}}
 if _,err:=parseHostResponse([]string{"quarantine","gavel-agent-1","boot","1","42","100"});err!=nil{t.Fatal(err)}
}

func TestKernelHostAuthorizedResponse(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 if err:=rlimit.RemoveMemlock();err!=nil{t.Fatal(err)}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no cgroup parent")}
 cg,err:=os.MkdirTemp(parent,"gavel-agent-");if err!=nil{t.Fatal(err)}
 name:=filepath.Base(cg)
 defer func(){if err:=os.Remove(cg);err!=nil{t.Error(err)}}()
 if _,err:=attachPinnedGuardedEnforcer(cg,LinuxEnforcerConfig{ProtectAll:true,TCPOnly:true});err!=nil{t.Fatal(err)}
 defer func(){if err:=unpinGuardedEnforcer(name);err!=nil{t.Error(err)}}()
 fd,err:=os.Open(cg);if err!=nil{t.Fatal(err)}
 defer fd.Close()
 child:=exec.Command("/bin/sleep","15")
 child.SysProcAttr=&syscall.SysProcAttr{UseCgroupFD:true,CgroupFD:int(fd.Fd()),Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
 if err:=child.Start();err!=nil{t.Fatal(err)}
 defer func(){if child.ProcessState==nil{_ = killProtectedCgroup(cg);_ = child.Wait()}}()
 identity,err:=observeHostProcess(uint32(child.Process.Pid));if err!=nil{t.Fatal(err)}
 cgIdentity,err:=guardedRecoveryIdentity(parent,name);if err!=nil{t.Fatal(err)}
 request:=hostResponseRequest{Action:"revoke",Name:name,CgroupID:cgIdentity.Inode,Identity:identity}
 if err:=executeHostResponse(parent,request);err==nil{t.Fatal("unquarantined revoke accepted")}
 request.Action="quarantine"
 stale:=request;stale.Identity.StartTicks++
 if err:=executeHostResponse(parent,stale);err==nil{t.Fatal("stale identity accepted")}
 stale=request;stale.CgroupID++
 if err:=executeHostResponse(parent,stale);err==nil{t.Fatal("wrong cgroup identity accepted")}
 if err:=child.Process.Signal(unix.Signal(0));err!=nil{t.Fatal("negative control stopped workload")}
 if frozen,err:=responseState(int(fd.Fd()),"frozen","1");err!=nil||frozen{t.Fatal("negative control froze workload")}
 if err:=executeHostResponse(parent,request);err!=nil{t.Fatal(err)}
 if err:=child.Process.Signal(unix.Signal(0));err!=nil{t.Fatal("quarantine terminated workload")}
 if err:=verifyGuardedRecoveryTarget(parent,name);err!=nil{t.Fatalf("quarantine removed policy: %v",err)}
 request.Action="revoke"
 if err:=executeHostResponse(parent,request);err!=nil{t.Fatal(err)}
 done:=make(chan error,1);go func(){done<-child.Wait()}()
 select{case err:=<-done:if err==nil{t.Fatal("revoked process exited normally")};case <-time.After(3*time.Second):t.Fatal("revoked process remained live")}
 if err:=verifyGuardedRecoveryTarget(parent,name);err!=nil{t.Fatalf("revocation removed policy: %v",err)}
 t.Log("KERNEL PROOF: stale and unfrozen response refused; explicit quarantine froze exact cgroup; separate revoke emptied it; all policy pins retained")
}
