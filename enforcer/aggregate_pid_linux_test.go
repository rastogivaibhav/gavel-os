//go:build linux

package main

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "errors"
 "strconv"
 "strings"
 "syscall"
 "testing"
 "time"
 "runtime"
 "golang.org/x/sys/unix"

)

// Bounded synthetic task demand, only in the authorized disposable VM.
const aggregatePIDChildren = 32
type aggregatePIDObservation struct {
 Started int
 Denied bool
 Start, End, DeniedAt int64
}

func TestAggregatePIDWorker(t *testing.T) {
 a:=os.Args
 if len(a)<5||a[len(a)-4]!="aggregate-pid-worker"{t.Skip("synthetic fixture")}
 if os.Geteuid()!=421369&&os.Geteuid()!=421370{t.Fatal("unexpected fixture identity")}
 start,err:=strconv.ParseInt(a[len(a)-3],10,64);if err!=nil{t.Fatal(err)}
 marker:=a[len(a)-2]
 if a[len(a)-1]!="bounded"{t.Fatal("invalid fixture")}
 at:=time.Unix(0,start)
 if wait:=time.Until(at);wait>0{if wait>5*time.Second{t.Fatal("invalid start window")};time.Sleep(wait)}
 if time.Since(at)>500*time.Millisecond{t.Fatal("missed synchronized start")}
 obs:=aggregatePIDObservation{Start:time.Now().UnixNano()}
 var children []*exec.Cmd
 cleanup:=func(){for _,c:=range children{_ = c.Process.Kill();_ = c.Wait()};children=nil}
 defer cleanup()
 for i:=0;i<aggregatePIDChildren;i++{
  c:=exec.Command("/usr/bin/sleep","4")
  // Reuse the guarded launcher-provided descriptors. Nil streams make
  // os/exec open /dev/null, which the isolated filesystem denies.
  c.Stdin,c.Stdout,c.Stderr=os.Stdin,os.Stdout,os.Stderr
  if err:=c.Start();err!=nil{
   if !errors.Is(err,syscall.EAGAIN){t.Fatalf("unexpected task creation failure: %v",err)}
   obs.Denied=true;obs.DeniedAt=time.Now().UnixNano();break
  }
  children=append(children,c)
 }
 obs.Started=len(children)
 if wait:=time.Until(at.Add(2500*time.Millisecond));wait>0{time.Sleep(wait)}
 obs.End=time.Now().UnixNano()
 cleanup()
 raw,err:=json.Marshal(obs);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
}

func TestAggregatePIDSupervisor(t *testing.T){
 a:=os.Args
 if len(a)<4||a[len(a)-4]!="aggregate-pid-supervisor"{t.Skip("synthetic supervisor fixture")}
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"||os.Geteuid()!=0{t.Fatal("requires authorized disposable VM")}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 argv:=artexFixtureArgv(t,[]string{exe,"-test.run=^TestAggregatePIDWorker$","-test.v","--","aggregate-pid-worker",a[len(a)-3],a[len(a)-2],a[len(a)-1]})
 if err:=runGuardedAgent(argv);err!=nil{t.Fatal(err)}
}

// This synthetic essential service runs in the reserved sibling, not the
// workload aggregate. Each heartbeat follows an observed successful exec.
func TestAggregateReservedService(t *testing.T){
 if os.Getenv("GAVEL_TEST_RESERVED_SERVICE")!="1"{t.Skip("synthetic service fixture")}
 if os.Geteuid()!=421366{t.Fatal("unexpected service identity")}
 raw,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 fmt.Printf("service-cgroup=%s",raw)
 pressure:=os.Getenv("GAVEL_TEST_PRESSURE")
 var key string
 switch pressure{
 case "cpu":key="nr_throttled"
 case "memory":key="oom"
 case "pids":key="max"
 default:t.Fatal("invalid pressure mode")
 }
 counterFD:=os.NewFile(3,"pressure-counter")
 memoryFD:=os.NewFile(4,"essential-memory-current")
 defer counterFD.Close();defer memoryFD.Close()
 // Do not propagate even read-only fixture telemetry to spawned children.
 syscall.CloseOnExec(3);syscall.CloseOnExec(4)
 data,err:=unix.Mmap(-1,0,24<<20,unix.PROT_READ|unix.PROT_WRITE,unix.MAP_PRIVATE|unix.MAP_ANONYMOUS);if err!=nil{t.Fatal(err)}
 defer unix.Munmap(data)
 for i:=0;i<len(data);i+=os.Getpagesize(){data[i]=0x5a}
 for i:=0;i<51;i++{
  c:=exec.Command("/usr/bin/true")
  if err:=c.Run();err!=nil{t.Fatalf("essential child creation: %v",err)}
  for j:=0;j<len(data);j+=os.Getpagesize(){if data[j]!=0x5a{t.Fatal("essential memory sentinel changed")}}
  runtime.KeepAlive(data)
  tick:=time.Now().UnixNano()
  raw,e:=readReserveTelemetry(counterFD);if e!=nil{t.Fatal(e)}
  count,e:=parseReserveCounter(raw,key);if e!=nil{t.Fatal(e)}
  raw,e=readReserveTelemetry(memoryFD);if e!=nil{t.Fatal(e)}
  charged,e:=strconv.ParseUint(strings.TrimSpace(string(raw)),10,64);if e!=nil||charged<24<<20{t.Fatalf("essential charge missing: %q %v",raw,e)}
  fmt.Printf("service-observation=%d %d %d\n",tick,count,charged)
  fmt.Printf("service-heartbeat=%d\n",tick)
  if i!=50{time.Sleep(100*time.Millisecond)}
 }
}

func TestKernelAggregatePIDConcurrent(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no parent")}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 type fixture struct{uid int;root,work string;policy []byte}
 fixtures:=make([]fixture,2)
 for i:=range fixtures{
  uid:=421369+i
  root,err:=os.MkdirTemp("/mnt","gavel-aggregate-pid-work-");if err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(root);err!=nil{t.Errorf("storage cleanup: %v",err)}})
  mountStorageFixture(t,root,uid)
  work:=filepath.Join(root,"work")
  read,execute:=[]string{work,exe,"/usr/bin/sleep"},[]string{exe,"/usr/bin/sleep"}
  for _,path:=range []string{"/usr/lib","/lib","/lib64","/etc/ld.so.cache"}{
   if _,err:=os.Stat(path);err!=nil{continue}
   read=append(read,path);if path!="/etc/ld.so.cache"{execute=append(execute,path)}
  }
  read,execute=artexFixturePaths(t,read,execute)
  policy,err:=json.Marshal(guardedFilesystemPolicy{Read:read,Write:[]string{work},Execute:execute});if err!=nil{t.Fatal(err)}
  fixtures[i]=fixture{uid,root,work,policy}
 }
 // Nonbinding parent is the positive guarded control: local ceilings and
 // all other security policy are unchanged across the two rounds.
 for _,mode:=range []string{"nonbinding","aggregate"}{
  t.Run(mode,func(t *testing.T){
   envelope,err:=os.MkdirTemp(parent,"gavel-reserved-envelope-");if err!=nil{t.Fatal(err)}
   defer func(){if err:=os.Remove(envelope);err!=nil{t.Errorf("envelope cleanup: %v",err)}}()
   cg:=filepath.Join(envelope,"aggregate")
   essential:=filepath.Join(envelope,"essential")
   // Enable only a private synthetic envelope, never the host root.
   put:=func(dir,name,value string){t.Helper();if err:=os.WriteFile(filepath.Join(dir,name),[]byte(value),0);err!=nil{t.Fatal(err)}}
   put(envelope,"cgroup.subtree_control","+cpu +memory +pids")
   for _,dir:=range []string{cg,essential}{
    if err:=os.Mkdir(dir,0755);err!=nil{t.Fatal(err)}
    defer func(){if err:=os.Remove(dir);err!=nil{t.Errorf("child cleanup: %v",err)}}()
   }
   ceiling:=uint64(128);if mode=="aggregate"{ceiling=64}
   p:=&aggregateParentPolicy{Path:cg,CPUMillicores:2000,MemoryBytes:320<<20,PidsMax:ceiling,EssentialPath:essential,ReserveCPU:500,ReserveMemory:64<<20,ReservePids:32}
   write:=func(name,value string){t.Helper();if err:=os.WriteFile(filepath.Join(cg,name),[]byte(value),0);err!=nil{t.Fatal(err)}}
   outer,service:=p.reserveLimits()
   for _,item:=range []struct{dir string;limits []guardedLimit}{{envelope,outer},{essential,service}}{
    for _,l:=range item.limits{put(item.dir,l.name,l.value)}
    if _,err:=os.Stat(filepath.Join(item.dir,"cpu.max.burst"));err==nil{put(item.dir,"cpu.max.burst","0")}
   }
   for _,l:=range p.limits(){write(l.name,l.value)}
   if _,err:=os.Stat(filepath.Join(cg,"cpu.max.burst"));err==nil{write("cpu.max.burst","0")}
   write("cgroup.subtree_control","+cpu +memory +pids")
   b:=&guardedResourceBudget{CPUMillicores:1000,MemoryBytes:128<<20,PidsMax:64}
   if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
   // An envelope that cannot leave the requested task reserve must deny
   // admission. Restore only the synthetic fixture before starting work.
   put(envelope,"pids.max",strconv.FormatUint(ceiling+31,10))
   if err:=p.verify(cg,b);err==nil{t.Fatal("insufficient essential task capacity accepted")}
   put(envelope,"pids.max",strconv.FormatUint(ceiling+32,10))
   if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
   contract,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
   ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
   start:=time.Now().Add(1500*time.Millisecond).UnixNano()
   type result struct{label string;out []byte;err error}
   done:=make(chan result,3)
   for i,f:=range fixtures{
    id:=strconv.Itoa(f.uid)
    marker:=filepath.Join(f.work,mode)
    cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestAggregatePIDSupervisor$","-test.v","--","aggregate-pid-supervisor",strconv.FormatInt(start,10),marker,"bounded")
    cmd.Env=append(os.Environ(),"GOMAXPROCS=1",
     "GAVEL_CGROUP_PATH="+cg,aggregateParentEnv+"="+string(contract),
     "GAVEL_AGENT_UID="+id,"GAVEL_AGENT_GID="+id,
     "GAVEL_MACHINE_KEY=","GAVEL_POLICY_AUTHORITY=","GAVEL_BLOCKED_IPS=","GAVEL_BLOCKED_IPV6=","GAVEL_MONITORED_PIDS=","GAVEL_PROXY_IPV4=","GAVEL_PROXY_PORT=",
     guardedHostProfileEnv+"=strict",guardedFilesystemProfileEnv+"=isolated",guardedFilesystemEnv+"="+string(f.policy),
     guardedNetProfileEnv+"=tcp-services",guardedTCPAllowEnv+"=[]",
     guardedCPUBudgetEnv+"=1000",guardedMemoryBudgetEnv+"=134217728",guardedPidsBudgetEnv+"=64",
     guardedStorageRootEnv+"="+f.root,guardedStorageBytesEnv+"=8388608",guardedStorageInodesEnv+"=128")
    label:=strconv.Itoa(i)
    go func(){out,err:=cmd.CombinedOutput();done<-result{label,out,err}}()
   }
   svc,serviceFD:=reservedFixtureCommand(t,ctx,exe,p,"pids")
   defer serviceFD.Close()
   go func(){out,err:=svc.CombinedOutput();done<-result{"service",out,err}}()
   var ticks []int64
   var serviceOutput string
   for i:=0;i<3;i++{
    r:=<-done
    if r.label=="service"{
     serviceOutput=string(r.out)
     if r.err!=nil{t.Errorf("service: %v %s",r.err,r.out)}
     for _,line:=range strings.Split(string(r.out),"\n"){
      if strings.HasPrefix(line,"service-cgroup=")&&!strings.HasSuffix(line,"/"+filepath.Base(envelope)+"/essential"){t.Error("service outside reserved sibling")}
      if strings.HasPrefix(line,"service-heartbeat="){v,e:=strconv.ParseInt(strings.TrimPrefix(line,"service-heartbeat="),10,64);if e!=nil{t.Error(e)}else{ticks=append(ticks,v)}}
     }
     if !strings.Contains(string(r.out),"service-cgroup=0::"){t.Error("missing service cgroup evidence")}
    }else{
     t.Logf("worker %s: %v %s",r.label,r.err,r.out)
     if r.err!=nil{t.Errorf("worker failed: %v %s",r.err,r.out)}
    }
   }
   if ctx.Err()!=nil{t.Fatal(ctx.Err())}
   verifyReservedFixtureEffects(t,p,start,start+int64(2500*time.Millisecond),serviceOutput,mode=="aggregate")
   if len(ticks)!=51||ticks[0]>start||ticks[len(ticks)-1]<start+int64(2500*time.Millisecond){t.Fatal("service did not span pressure interval")}
   var worst int64
   for i:=1;i<len(ticks);i++{gap:=ticks[i]-ticks[i-1];if gap<=0||gap>int64(500*time.Millisecond){t.Fatalf("service heartbeat gap: %s",time.Duration(gap))};worst=max(worst,gap)}
   readObservation:=func(marker string)aggregatePIDObservation{
    t.Helper()
    raw,e:=os.ReadFile(marker);if e!=nil{t.Fatal(e)}
    var o aggregatePIDObservation
    if e=json.Unmarshal(raw,&o);e!=nil{t.Fatal(e)}
    if o.Started<0||o.Started>aggregatePIDChildren||o.Denied!=(o.Started<aggregatePIDChildren)||o.End<o.Start{t.Fatalf("invalid observation: %+v",o)}
    return o
   }
   first:=readObservation(filepath.Join(fixtures[0].work,mode))
   second:=readObservation(filepath.Join(fixtures[1].work,mode))
   if first.Start<start||second.Start<start||first.End<start+int64(2500*time.Millisecond)||second.End<start+int64(2500*time.Millisecond)||max(first.Start,second.Start)>=min(first.End,second.End){t.Fatal("missing concurrent workload evidence")}
   readCounter:=func(file,key string)uint64{
    t.Helper()
    path,e:=guardedLimitFile(cg,file);if e!=nil{t.Fatal(e)}
    raw,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)}
    for _,line:=range strings.Split(string(raw),"\n"){f:=strings.Fields(line);if len(f)==2&&f[0]==key{v,e:=strconv.ParseUint(f[1],10,64);if e!=nil{t.Fatal(e)};return v}}
    t.Fatalf("missing counter %s.%s",file,key);return 0
   }
   pids:=readCounter("pids.events","max")
   if readCounter("memory.events","oom_kill")!=0||readCounter("memory.events.local","oom")!=0{t.Fatal("unrelated memory exhaustion")}
   if mode=="nonbinding"{
    if first.Denied||second.Denied||pids!=0{t.Fatalf("nonbinding control failed: %+v %+v events=%d",first,second,pids)}
   }else{
    if (!first.Denied&&!second.Denied)||pids==0||first.Started+second.Started>=2*aggregatePIDChildren{t.Fatalf("aggregate task limit not demonstrated: %+v %+v events=%d",first,second,pids)}
    deniedAt:=first.DeniedAt
    if deniedAt==0||(second.DeniedAt!=0&&second.DeniedAt<deniedAt){deniedAt=second.DeniedAt}
    observed:=0
    for _,tick:=range ticks{if tick>deniedAt&&tick<min(first.End,second.End){observed++}}
    if deniedAt==0||observed==0{t.Fatal("no essential child completion while task pressure held")}
    t.Logf("KERNEL PROOF: essential sibling completed %d process creations after aggregate rejection and before worker release",observed)
   }
   if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
   if mode=="aggregate"{
    f:=fixtures[0]
    marker:=filepath.Join(f.work,"recovery")
    id:=strconv.Itoa(f.uid)
    cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestAggregatePIDSupervisor$","-test.v","--","aggregate-pid-supervisor",strconv.FormatInt(time.Now().Add(1000*time.Millisecond).UnixNano(),10),marker,"bounded")
    cmd.Env=append(os.Environ(),"GOMAXPROCS=1","GAVEL_CGROUP_PATH="+cg,aggregateParentEnv+"="+string(contract),"GAVEL_AGENT_UID="+id,"GAVEL_AGENT_GID="+id,"GAVEL_MACHINE_KEY=","GAVEL_POLICY_AUTHORITY=","GAVEL_BLOCKED_IPS=","GAVEL_BLOCKED_IPV6=","GAVEL_MONITORED_PIDS=","GAVEL_PROXY_IPV4=","GAVEL_PROXY_PORT=",guardedHostProfileEnv+"=strict",guardedFilesystemProfileEnv+"=isolated",guardedFilesystemEnv+"="+string(f.policy),guardedNetProfileEnv+"=tcp-services",guardedTCPAllowEnv+"=[]",guardedCPUBudgetEnv+"=1000",guardedMemoryBudgetEnv+"=134217728",guardedPidsBudgetEnv+"=64",guardedStorageRootEnv+"="+f.root,guardedStorageBytesEnv+"=8388608",guardedStorageInodesEnv+"=128")
    if out,e:=cmd.CombinedOutput();e!=nil{t.Fatalf("post-pressure recovery: %v %s",e,out)}
    if recovered:=readObservation(marker);recovered.Denied||recovered.Started!=aggregatePIDChildren{t.Fatalf("recovery incomplete: %+v",recovered)}
    if readCounter("pids.events","max")!=pids{t.Fatal("new task denial during recovery")}
    if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
   }
   raw,err:=os.ReadFile(filepath.Join(cg,"pids.current"));if err!=nil||strings.TrimSpace(string(raw))!="0"{t.Fatalf("residual aggregate tasks: %q %v",raw,err)}
   entries,err:=os.ReadDir(cg);if err!=nil{t.Fatal(err)}
   for _,e:=range entries{if e.IsDir(){t.Fatalf("residual child cgroup: %s",e.Name())}}
   t.Logf("KERNEL PROOF: %s parent_tasks=%d workers=%+v %+v pids_events=%d service_heartbeats=%d max_gap=%s",mode,ceiling,first,second,pids,len(ticks),time.Duration(worst))
  })
 }
}
