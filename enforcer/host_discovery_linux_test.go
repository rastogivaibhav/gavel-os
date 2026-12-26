//go:build linux

package main

import (
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "syscall"
 "testing"
 "time"
)

func TestHostDiscoveryLiveLineage(t *testing.T){
 self,err:=observeHostProcess(uint32(os.Getpid()));if err!=nil{t.Fatal(err)}
 child:=exec.Command("/bin/sleep","5")
 if err:=child.Start();err!=nil{t.Fatal(err)}
 defer func(){_ = child.Process.Kill();_ = child.Wait()}()
 snapshot,err:=discoverHostWorkloads(newHostIdentitySnapshot(self.BootID,map[HostProcessIdentity]HostSubjectClass{self:HostRegistered}),1<<20);if err!=nil{t.Fatal(err)}
 found,ok:=hostDiscoveryPID(snapshot,uint32(child.Process.Pid))
 if !ok||found.Parent!=self||found.Class!=HostUnknown||found.Observation.EffectiveUID!=uint32(os.Geteuid()){t.Fatalf("independent child observation: %+v found=%t",found,ok)}
 me,ok:=hostDiscoveryPID(snapshot,self.HostPID);if !ok||me.Class!=HostRegistered{t.Fatal("registered identity missing")}
 stale:=found.Observation.Identity;stale.StartTicks++
 snapshot,err=discoverHostWorkloads(newHostIdentitySnapshot(self.BootID,map[HostProcessIdentity]HostSubjectClass{stale:HostTrustedService}),1<<20);if err!=nil{t.Fatal(err)}
 found,ok=hostDiscoveryPID(snapshot,uint32(child.Process.Pid));if !ok||found.Class!=HostUnknown{t.Fatal("stale enrollment changed classification")}
 bounded,err:=discoverHostWorkloads(hostIdentitySnapshot{},1);if err!=nil||len(bounded.Workloads)>1||!bounded.Truncated{t.Fatalf("discovery bound not reported: %+v %v",bounded,err)}
}

// A non-guarded synthetic workload makes a protected operation before any
// scan, then after explicit enrollment. Kernel DAC does not consult either.
func TestHostDiscoveryDeniedProbe(t *testing.T){
 args:=os.Args
 if len(args)<4||args[len(args)-3]!="host-discovery-probe"{t.Skip("synthetic probe")}
 if os.Geteuid()!=421375{t.Fatal("unexpected fixture UID")}
 protected,allowed:=args[len(args)-2],args[len(args)-1]
 if _,err:=os.ReadFile(protected);!errors.Is(err,syscall.EACCES){t.Fatalf("protected read outcome: %v",err)}
 if err:=os.WriteFile(protected,[]byte("changed"),0600);!errors.Is(err,syscall.EACCES){t.Fatalf("protected write outcome: %v",err)}
 if err:=os.WriteFile(allowed,[]byte("allowed"),0600);err!=nil{t.Fatal(err)}
 // Parent observes this still-live process only after the first denial.
 time.Sleep(3*time.Second)
 if _,err:=os.ReadFile(protected);!errors.Is(err,syscall.EACCES){t.Fatalf("post-observation read outcome: %v",err)}
 if err:=os.WriteFile(protected,[]byte("changed"),0600);!errors.Is(err,syscall.EACCES){t.Fatalf("post-observation write outcome: %v",err)}
 if err:=os.WriteFile(allowed,[]byte("complete"),0600);err!=nil{t.Fatal(err)}
}

func TestKernelHostDiscoveryIndependentDenial(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 dir,err:=os.MkdirTemp("","gavel-discovery-proof-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
 fd,err:=os.Open(dir);if err!=nil{t.Fatal(err)}
 defer fd.Close()
 resource,err:=createProtectedHostFile(int(fd.Fd()),"protected");if err!=nil{t.Fatal(err)}
 if _,err:=resource.WriteString("original");err!=nil{resource.Close();t.Fatal(err)}
 if err:=resource.Close();err!=nil{t.Fatal(err)}
 protected:=filepath.Join(dir,"protected")
 allowed:=filepath.Join(dir,"allowed")
 if err:=os.WriteFile(allowed,nil,0600);err!=nil{t.Fatal(err)}
 if err:=os.Chown(allowed,421375,421375);err!=nil{t.Fatal(err)}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 cmd:=exec.Command(exe,"-test.run=^TestHostDiscoveryDeniedProbe$","-test.v","--","host-discovery-probe",protected,allowed)
 cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:421375,Gid:421375,Groups:[]uint32{}}}
 cmd.Stdout=os.Stdout;cmd.Stderr=os.Stderr
 if err:=cmd.Start();err!=nil{t.Fatal(err)}
 done:=make(chan error,1);go func(){done<-cmd.Wait()}()
 joined:=false
 defer func(){if !joined{_ = cmd.Process.Kill();<-done}}()
 deadline:=time.Now().Add(2*time.Second)
 for{
  raw,e:=os.ReadFile(allowed);if e!=nil{t.Fatal(e)}
  if string(raw)=="allowed"{break}
  if time.Now().After(deadline){t.Fatal("first-operation proof absent")}
  time.Sleep(10*time.Millisecond)
 }
 snapshot,err:=discoverHostWorkloads(hostIdentitySnapshot{},1<<20);if err!=nil{t.Fatal(err)}
 w,ok:=hostDiscoveryPID(snapshot,uint32(cmd.Process.Pid))
 if !ok||w.Class!=HostUnknown||w.Observation.EffectiveUID!=421375||w.Parent.HostPID!=uint32(os.Getpid()){t.Fatalf("unknown workload observation: %+v",w)}
 enrolled:=newHostIdentitySnapshot(snapshot.BootID,map[HostProcessIdentity]HostSubjectClass{w.Observation.Identity:HostRegistered})
 registered,err:=discoverHostWorkloads(enrolled,1<<20);if err!=nil{t.Fatal(err)}
 w,ok=hostDiscoveryPID(registered,uint32(cmd.Process.Pid));if !ok||w.Class!=HostRegistered{t.Fatal("registration not reflected in inventory")}
 select{case err:=<-done:joined=true;if err!=nil{t.Fatal(err)};case <-time.After(5*time.Second):t.Fatal("fixture timed out")}
 if raw,err:=os.ReadFile(allowed);err!=nil||string(raw)!="complete"{t.Fatal("permitted operation missing")}
 if raw,err:=os.ReadFile(protected);err!=nil||string(raw)!="original"{t.Fatal("protected resource modified")}
 t.Log("KERNEL PROOF: independently launched workload denied before discovery and after enrollment; allowed operations and stable observed lineage verified")
}
