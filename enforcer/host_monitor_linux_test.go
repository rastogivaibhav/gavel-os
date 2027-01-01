//go:build linux

package main

import (
 "context"
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "reflect"
 "testing"
 "time"

 "golang.org/x/sys/unix"
)

func monitorFixture(pid uint32,ticks uint64)hostDiscoveredWorkload{
 return hostDiscoveredWorkload{Observation:hostProcessObservation{Identity:HostProcessIdentity{"boot",pid,ticks},Cgroup:"/fixture",EffectiveUID:421375},Class:HostUnknown}
}

func TestHostMonitorDeterministicTransitions(t *testing.T){
 a,b:=monitorFixture(42,1),monitorFixture(17,2)
 s:=hostMonitorState{}
 first:=s.reconcile(hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{a,b}},nil)
 other:=hostMonitorState{}
 reversed:=other.reconcile(hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{b,a}},nil)
 if !reflect.DeepEqual(first,reversed)||len(first)!=2||first[0].Identity.HostPID!=17||first[1].Sequence!=2{t.Fatal("nondeterministic discovery events")}
 if got:=s.reconcile(hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{a,b}},nil);len(got)!=0{t.Fatal("duplicate observation")}
 got:=s.reconcile(hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{a},Truncated:true},nil)
 if len(got)!=1||got[0].Kind!="observation_degraded"||len(s.known)!=2{t.Fatal("incomplete scan invented exit")}
 if got=s.reconcile(hostDiscoverySnapshot{},errors.New("fixture scan error"));len(got)!=0||len(s.known)!=2{t.Fatal("failed scan changed inventory")}
 reused:=monitorFixture(17,3)
 got=s.reconcile(hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{a,reused}},nil)
 if len(got)!=3||got[0].Kind!="observation_restored"||got[1].Kind!="workload_not_observed"||*got[1].Identity!=b.Observation.Identity||got[2].Kind!="workload_observed"||*got[2].Identity!=reused.Observation.Identity{t.Fatalf("PID reuse: %+v",got)}
 reused.Class=HostRegistered
 got=s.reconcile(hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{a,reused}},nil)
 if len(got)!=1||got[0].Kind!="workload_changed"{t.Fatal("classification change missing")}
 got=s.reconcile(hostDiscoverySnapshot{BootID:"new-boot"},nil)
 if len(got)!=1||got[0].Kind!="observation_reset"||len(s.known)!=0{t.Fatal("boot reset missing")}
}

func TestHostMonitorSinkFailure(t *testing.T){
 sentinel:=errors.New("sink unavailable")
 err:=runHostObservation(context.Background(),100*time.Millisecond,func()(hostDiscoverySnapshot,error){
  return hostDiscoverySnapshot{BootID:"boot",Workloads:[]hostDiscoveredWorkload{monitorFixture(42,1)}},nil
 },nil,func(hostMonitorEvent)error{return sentinel})
 if !errors.Is(err,sentinel){t.Fatalf("sink failure swallowed: %v",err)}
}

func TestKernelHostContinuousObservation(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 // /tmp is world writable, so use a private root-owned directory under /mnt.
 dir,err:=os.MkdirTemp("/mnt","gavel-monitor-");if err!=nil{t.Fatal(err)}
 defer os.RemoveAll(dir)
 parent,err:=os.Open(dir);if err!=nil{t.Fatal(err)}
 defer parent.Close()
 file,err:=createProtectedHostFile(int(parent.Fd()),"protected");if err!=nil{t.Fatal(err)}
 if err:=file.Close();err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,"protected")
 w,err:=openHostProtectedWatch(path);if err!=nil{t.Fatal(err)}
 defer unix.Close(w.fd)
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
 events:=make(chan hostMonitorEvent,4096)
 started:=make(chan struct{})
 finished:=make(chan error,1)
 go func(){
  first:=true
  finished<-runHostObservation(ctx,100*time.Millisecond,func()(hostDiscoverySnapshot,error){
   snapshot,err:=discoverHostWorkloads(hostIdentitySnapshot{},32768)
   if first{first=false;close(started)}
   return snapshot,err
  },[]hostProtectedWatch{w},func(e hostMonitorEvent)error{
   select{case events<-e:return nil;case <-ctx.Done():return ctx.Err()}
  })
 }()
 defer func(){cancel();if err:=<-finished;err!=nil&&!errors.Is(err,context.Canceled){t.Error(err)}}()
 select{case <-started:case <-ctx.Done():t.Fatal("monitor did not scan")}
 child:=exec.Command("/bin/sleep","8")
 if err:=child.Start();err!=nil{t.Fatal(err)}
 defer func(){_ = child.Process.Kill();_ = child.Wait()}()
 id,err:=observeHostProcess(uint32(child.Process.Pid));if err!=nil{t.Fatal(err)}
 wait:=func(kind,reason string,identity *HostProcessIdentity){
  t.Helper()
  for{select{
  case e:=<-events:
   if e.Kind!=kind||e.Reason!=reason{continue}
   if identity!=nil&&(e.Identity==nil||*e.Identity!=*identity){continue}
   if identity!=nil&&e.Class!=HostUnknown{t.Fatal("unknown process misclassified")}
   return
  case <-ctx.Done():t.Fatalf("missing event %s/%s",kind,reason)
  }}
 }
 wait("workload_observed","",&id)
 // Deliberately alter only the synthetic resource in disposable CI.
 if err:=os.Chmod(path,0644);err!=nil{t.Fatal(err)}
 wait("policy_violation","protected_metadata_drift",nil)
 if err:=os.Chmod(path,0600);err!=nil{t.Fatal(err)}
 wait("policy_restored","",nil)
 if err:=os.Rename(path,path+".old");err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(path,nil,0600);err!=nil{t.Fatal(err)}
 wait("policy_violation","protected_identity_changed",nil)
 // Replacement with equally restrictive permissions is still drift.
 if err:=os.Remove(path);err!=nil{t.Fatal(err)}
 if err:=os.Rename(path+".old",path);err!=nil{t.Fatal(err)}
 wait("policy_restored","",nil)
 // No automatic termination or migration; independently launched child lives.
 if err:=child.Process.Signal(unix.Signal(0));err!=nil{t.Fatal("observer interfered with workload")}
 t.Log("KERNEL PROOF: continuous discovery observed new workload; metadata and inode drift detected and restored; no automatic containment")
}
