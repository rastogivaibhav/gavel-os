//go:build linux

package main

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "strings"
 "syscall"
 "testing"
 "time"
)

// Finite benign compute fixture. A scheduled common start proves overlap.
type aggregateCPUObservation struct {
 Start, End int64
 CPUUsec int64
 Iterations uint64
}

func TestAggregateCPUWorker(t *testing.T){
 a:=os.Args
 if len(a)<5||a[len(a)-4]!="aggregate-cpu-worker"{t.Skip("synthetic fixture")}
 if os.Geteuid()!=421364&&os.Geteuid()!=421365{t.Fatal("unexpected fixture identity")}
 start,err:=strconv.ParseInt(a[len(a)-3],10,64);if err!=nil{t.Fatal(err)}
 marker:=a[len(a)-2]
 if a[len(a)-1]!="bounded"{t.Fatal("invalid fixture")}
 at:=time.Unix(0,start)
 if wait:=time.Until(at);wait>0 {
  if wait>5*time.Second{t.Fatal("invalid start window")}
  time.Sleep(wait)
 }
 if time.Since(at)>500*time.Millisecond{t.Fatal("missed synchronized start")}
 runtime.GOMAXPROCS(1)
 o:=aggregateCPUObservation{Start:time.Now().UnixNano()}
 var value uint64=1
 end:=at.Add(2500*time.Millisecond)
 for time.Now().Before(end){value=value*1664525+1013904223;o.Iterations++}
 runtime.KeepAlive(value)
 o.End=time.Now().UnixNano()
 var ru syscall.Rusage
 if err:=syscall.Getrusage(syscall.RUSAGE_SELF,&ru);err!=nil{t.Fatal(err)}
 o.CPUUsec=ru.Utime.Sec*1000000+ru.Utime.Usec+ru.Stime.Sec*1000000+ru.Stime.Usec
 raw,err:=json.Marshal(o);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(marker,raw,0600);err!=nil{t.Fatal(err)}
}

func TestAggregateCPUSupervisor(t *testing.T){
 a:=os.Args
 if len(a)<4||a[len(a)-4]!="aggregate-cpu-supervisor"{t.Skip("synthetic supervisor fixture")}
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"||os.Geteuid()!=0{t.Fatal("requires authorized disposable VM")}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 argv:=artexFixtureArgv(t,[]string{exe,"-test.run=^TestAggregateCPUWorker$","-test.v","--","aggregate-cpu-worker",a[len(a)-3],a[len(a)-2],a[len(a)-1]})
 if err:=runGuardedAgent(argv);err!=nil{t.Fatal(err)}
}

// Separate unprivileged process, outside the aggregate. Heartbeats establish
// scheduling progress only, not a production service SLA or CPU reservation.
func TestAggregateCPUService(t *testing.T){
 if os.Getenv("GAVEL_TEST_AGGREGATE_SERVICE")!="1"{t.Skip("synthetic service fixture")}
 if os.Geteuid()!=421366{t.Fatal("unexpected service identity")}
 raw,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{t.Fatal(err)}
 fmt.Printf("service-cgroup=%s",raw)
 for i:=0;i<51;i++{
  fmt.Printf("service-heartbeat=%d\n",time.Now().UnixNano())
  if i!=50{time.Sleep(100*time.Millisecond)}
 }
}

func TestKernelAggregateCPUConcurrent(t *testing.T){
 if os.Getenv("GAVEL_RUN_KERNEL_TESTS")!="1"{t.Skip("authorized disposable VM only")}
 if os.Geteuid()!=0{t.Fatal("requires root")}
 parent,ok:=resolveLinuxCgroupPath();if !ok{t.Fatal("no parent")}
 p:=&aggregateParentPolicy{CPUMillicores:250,MemoryBytes:256<<20,PidsMax:128}
 provisionReservedFixture(t,parent,p)
 cg:=p.Path
 b:=&guardedResourceBudget{CPUMillicores:250,MemoryBytes:64<<20,PidsMax:32}
 if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
 // Negative controls: insufficient CPU or memory envelope, unexpected sibling.
 outer,_:=p.reserveLimits()
 envelope:=filepath.Dir(cg)
 for _,tc:=range []struct{name,bad,good string}{{"cpu.max","25000 100000",outer[0].value},{"memory.max",strconv.FormatUint(p.MemoryBytes,10),outer[1].value}}{
  path:=filepath.Join(envelope,tc.name)
  if err:=os.WriteFile(path,[]byte(tc.bad),0);err!=nil{t.Fatal(err)}
  if err:=p.verify(cg,b);err==nil{t.Fatalf("insufficient reserve accepted: %s",tc.name)}
  if err:=os.WriteFile(path,[]byte(tc.good),0);err!=nil{t.Fatal(err)}
 }
 extra:=filepath.Join(envelope,"unexpected")
 if err:=os.Mkdir(extra,0755);err!=nil{t.Fatal(err)}
 if err:=p.verify(cg,b);err==nil{t.Error("unexpected sibling accepted")}
 if err:=os.Remove(extra);err!=nil{t.Fatal(err)}
 if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
 contract,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
 exe,err:=os.Executable();if err!=nil{t.Fatal(err)}
 type fixture struct{uid int;root,work string;env []string}
 fixtures:=make([]fixture,2)
 for i:=range fixtures{
  uid:=421364+i
  root,err:=os.MkdirTemp("/mnt","gavel-aggregate-cpu-work-");if err!=nil{t.Fatal(err)}
  t.Cleanup(func(){if err:=os.Remove(root);err!=nil{t.Errorf("storage cleanup: %v",err)}})
  mountStorageFixture(t,root,uid)
  work:=filepath.Join(root,"work")
  read,execute:=[]string{work,exe},[]string{exe}
  for _,path:=range []string{"/usr/lib","/lib","/lib64","/etc/ld.so.cache"}{
   if _,err:=os.Stat(path);err!=nil{continue}
   read=append(read,path);if path!="/etc/ld.so.cache"{execute=append(execute,path)}
  }
  read,execute=artexFixturePaths(t,read,execute)
  policy,err:=json.Marshal(guardedFilesystemPolicy{Read:read,Write:[]string{work},Execute:execute});if err!=nil{t.Fatal(err)}
  id:=strconv.Itoa(uid)
  env:=append(os.Environ(),
   "GAVEL_CGROUP_PATH="+cg,aggregateParentEnv+"="+string(contract),
   "GAVEL_AGENT_UID="+id,"GAVEL_AGENT_GID="+id,
   "GAVEL_MACHINE_KEY=","GAVEL_POLICY_AUTHORITY=","GAVEL_BLOCKED_IPS=","GAVEL_BLOCKED_IPV6=","GAVEL_MONITORED_PIDS=","GAVEL_PROXY_IPV4=","GAVEL_PROXY_PORT=",
   guardedHostProfileEnv+"=strict",guardedFilesystemProfileEnv+"=isolated",guardedFilesystemEnv+"="+string(policy),
   guardedNetProfileEnv+"=tcp-services",guardedTCPAllowEnv+"=[]",
   guardedCPUBudgetEnv+"=250",guardedMemoryBudgetEnv+"=67108864",guardedPidsBudgetEnv+"=32",
   guardedStorageRootEnv+"="+root,guardedStorageBytesEnv+"=8388608",guardedStorageInodesEnv+"=128")
  fixtures[i]=fixture{uid:uid,root:root,work:work,env:env}
 }
 type result struct{label string;out []byte;err error}
 round:=func(guarded bool)([]aggregateCPUObservation,[]int64){
  t.Helper()
  ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
  start:=time.Now().Add(1500*time.Millisecond).UnixNano()
  done:=make(chan result,3)
  mode:="control";if guarded{mode="guarded"}
  for i,f:=range fixtures{
   marker:=filepath.Join(f.work,mode)
   args:=[]string{exe,"-test.run=^TestAggregateCPUWorker$","-test.v","--","aggregate-cpu-worker",strconv.FormatInt(start,10),marker,"bounded"}
   if guarded{args=[]string{exe,"-test.run=^TestAggregateCPUSupervisor$","-test.v","--","aggregate-cpu-supervisor",strconv.FormatInt(start,10),marker,"bounded"}}else{args=artexFixtureArgv(t,args)}
   cmd:=exec.CommandContext(ctx,args[0],args[1:]...)
   if guarded{cmd.Env=f.env}else{
    cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uint32(f.uid),Gid:uint32(f.uid)}}
   }
   label:=fmt.Sprintf("%s-%d",mode,i)
   go func(){out,err:=cmd.CombinedOutput();done<-result{label,out,err}}()
  }
  svc,serviceFD:=reservedFixtureCommand(t,ctx,exe,p,"cpu")
  defer serviceFD.Close()
  go func(){out,err:=svc.CombinedOutput();done<-result{"service",out,err}}()
  var ticks []int64
  var serviceOutput string
  failed:=false
  for i:=0;i<3;i++{
   r:=<-done
   if r.err!=nil{t.Errorf("%s: %v\n%s",r.label,r.err,r.out);failed=true}
   if r.label=="service"{
    serviceOutput=string(r.out)
    for _,line:=range strings.Split(string(r.out),"\n"){
     if strings.HasPrefix(line,"service-cgroup=")&&!strings.HasSuffix(line,"/"+filepath.Base(filepath.Dir(cg))+"/essential"){t.Error("service inside aggregate");failed=true}
     if strings.HasPrefix(line,"service-heartbeat="){v,err:=strconv.ParseInt(strings.TrimPrefix(line,"service-heartbeat="),10,64);if err!=nil{t.Error(err);failed=true}else{ticks=append(ticks,v)}}
    }
    if !strings.Contains(string(r.out),"service-cgroup=0::"){t.Error("missing service cgroup evidence");failed=true}
   }else{t.Logf("%s: %s",r.label,r.out)}
  }
  if failed{t.FailNow()}
  verifyReservedFixtureEffects(t,p,start,start+int64(2500*time.Millisecond),serviceOutput,guarded)
  var obs []aggregateCPUObservation
  for _,f:=range fixtures{
   raw,err:=os.ReadFile(filepath.Join(f.work,mode));if err!=nil{t.Fatal(err)}
   var o aggregateCPUObservation
   if err:=json.Unmarshal(raw,&o);err!=nil{t.Fatal(err)}
   if o.Iterations==0||o.CPUUsec<=0||o.Start<start||o.End<start+int64(2500*time.Millisecond){t.Fatalf("incomplete worker: %+v",o)}
   obs=append(obs,o)
  }
  if max(obs[0].Start,obs[1].Start)>=min(obs[0].End,obs[1].End){t.Fatal("no simultaneous work")}
  if len(ticks)!=51||ticks[0]>min(obs[0].Start,obs[1].Start)||ticks[len(ticks)-1]<max(obs[0].End,obs[1].End){t.Fatal("service did not span workload interval")}
  var worst int64
  for i:=1;i<len(ticks);i++{gap:=ticks[i]-ticks[i-1];if gap<=0||gap>int64(500*time.Millisecond){t.Fatalf("service heartbeat gap: %s",time.Duration(gap))};worst=max(worst,gap)}
  t.Logf("%s workers: %+v; independent service heartbeats=%d max_gap=%s",mode,obs,len(ticks),time.Duration(worst))
  return obs,ticks
 }
 control,_:=round(false)
 guarded,_:=round(true)
 counters,err:=guardedResourceCounters(cg);if err!=nil{t.Fatal(err)}
 values:=map[string]uint64{}
 for _,field:=range strings.Fields(counters){k,v,ok:=strings.Cut(field,"=");if !ok{t.Fatal("counter format")};n,err:=strconv.ParseUint(v,10,64);if err!=nil{t.Fatal(err)};values[k]=n}
 usage:=values["cpu.stat.usage_usec"]
 // 2.5 seconds at 0.25 core, plus fixed 275ms headroom for
 // initialization, scheduler boundary and fixture accounting.
 if usage==0||usage>900000||values["cpu.stat.nr_throttled"]==0{t.Fatalf("aggregate CPU ceiling evidence: %s",counters)}
 if values["memory.events.oom_kill"]!=0||values["pids.events.max"]!=0{t.Fatalf("unrelated resource limit hit: %s",counters)}
 if uint64(control[0].CPUUsec+control[1].CPUUsec)<=usage{t.Fatal("control did not demonstrate greater demand than enforced aggregate")}
 if err:=p.verify(cg,b);err!=nil{t.Fatal(err)}
 entries,err:=os.ReadDir(cg);if err!=nil{t.Fatal(err)}
 for _,e:=range entries{if e.IsDir(){t.Fatalf("residual child cgroup: %s",e.Name())}}
 t.Logf("KERNEL PROOF: concurrent guarded CPU aggregate %s; control worker CPU usec=%d; guarded worker CPU usec=%d; service remained responsive",counters,control[0].CPUUsec+control[1].CPUUsec,guarded[0].CPUUsec+guarded[1].CPUUsec)
}
